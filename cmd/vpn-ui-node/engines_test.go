package main

// Engine supervision tests (fix section 3): the manager's lifecycle
// contract — apply is idempotent by hash, a changed payload restarts
// only its own engine, an emptied set stops it, and one engine's
// failure never blocks the others. Process execution is faked through
// the manager's seams (a `sleep` stands in for every engine binary).

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func fakeEngineManager(t *testing.T) (*engineManager, *int) {
	t.Helper()
	binDir := t.TempDir()
	for _, e := range []string{engineSingbox, engineMieru, engineTrustTunnel} {
		if err := os.WriteFile(filepath.Join(binDir, engineBinaryName(e)), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m := newEngineManager(binDir)
	m.runCheck = func(bin, cfgPath, dir string) error { return nil }
	starts := 0
	m.startProc = func(spec procSpec) (*bgProc, error) {
		starts++
		cmd := exec.Command("sleep", "30")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		p := &bgProc{cmd: cmd}
		go func() { _ = cmd.Wait() }()
		return p, nil
	}
	t.Cleanup(func() {
		_, _ = m.ApplyEngines(&enginesDoc{})
	})
	return m, &starts
}

func singboxPayload(cfg string) *singboxDoc {
	return &singboxDoc{Config: json.RawMessage(cfg)}
}

const testSingboxCfg = `{"inbounds":[{"type":"shadowtls","tag":"in-1","listen_port":8443}]}`

func TestApplyEnginesSingboxIdempotentChangeStop(t *testing.T) {
	m, starts := fakeEngineManager(t)
	doc := &enginesDoc{Singbox: singboxPayload(testSingboxCfg)}

	if _, err := m.ApplyEngines(doc); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if *starts != 1 || !m.SingboxRunning() {
		t.Fatalf("after first apply: starts=%d running=%v, want 1/true", *starts, m.SingboxRunning())
	}
	// Same document again: no restart, no reload-driven change.
	res, err := m.ApplyEngines(doc)
	if err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	if *starts != 1 {
		t.Fatalf("idempotent re-apply restarted the engine: starts=%d", *starts)
	}
	_ = res
	// The config persisted for boot recovery.
	if _, err := os.Stat(m.singboxConfigPath()); err != nil {
		t.Fatalf("persisted config missing: %v", err)
	}
	// Empty document: the engine stops and the persisted config goes.
	if _, err := m.ApplyEngines(&enginesDoc{}); err != nil {
		t.Fatalf("apply empty: %v", err)
	}
	if m.SingboxRunning() {
		t.Fatal("engine still running after the empty document")
	}
	if _, err := os.Stat(m.singboxConfigPath()); !os.IsNotExist(err) {
		t.Fatalf("persisted config should be removed, stat err=%v", err)
	}
}

func TestApplyEnginesDaemonLifecycle(t *testing.T) {
	m, starts := fakeEngineManager(t)
	mk := func(pass string) *enginesDoc {
		return &enginesDoc{Mieru: &daemonDoc{Inbounds: []daemonInbound{
			{Id: 7, Config: json.RawMessage(`{"portBindings":[{"port":2023}],"users":[{"name":"a@x","password":"` + pass + `"}]}`)},
		}}}
	}
	if _, err := m.ApplyEngines(mk("p1")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if *starts != 1 {
		t.Fatalf("starts=%d, want 1", *starts)
	}
	if _, err := m.ApplyEngines(mk("p1")); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	if *starts != 1 {
		t.Fatalf("same payload restarted the daemon: starts=%d", *starts)
	}
	if _, err := m.ApplyEngines(mk("p2")); err != nil {
		t.Fatalf("apply changed: %v", err)
	}
	if *starts != 2 {
		t.Fatalf("changed payload did not restart the daemon: starts=%d", *starts)
	}
	// The daemon document persisted for boot recovery.
	if _, err := os.Stat(m.daemonDocPath(engineMieru)); err != nil {
		t.Fatalf("persisted mieru doc missing: %v", err)
	}
	if _, err := m.ApplyEngines(&enginesDoc{}); err != nil {
		t.Fatalf("apply empty: %v", err)
	}
	m.mu.Lock()
	left := len(m.mitaProcs)
	m.mu.Unlock()
	if left != 0 {
		t.Fatalf("daemon still tracked after the empty document: %d", left)
	}
}

func TestApplyEnginesOneFailureDoesNotBlockOthers(t *testing.T) {
	m, _ := fakeEngineManager(t)
	// Remove the sing-box binary: its apply must fail while mieru's
	// daemon still starts.
	if err := os.Remove(m.binPath(engineSingbox)); err != nil {
		t.Fatal(err)
	}
	doc := &enginesDoc{
		Singbox: singboxPayload(testSingboxCfg),
		Mieru:   &daemonDoc{Inbounds: []daemonInbound{{Id: 3, Config: json.RawMessage(`{"users":[]}`)}}},
	}
	res, err := m.ApplyEngines(doc)
	if err == nil {
		t.Fatal("expected the sing-box failure to be reported")
	}
	m.mu.Lock()
	mieruUp := len(m.mitaProcs) == 1
	m.mu.Unlock()
	if !mieruUp {
		t.Fatalf("mieru daemon did not start behind the sing-box failure (res=%+v)", res)
	}
	if m.SingboxRunning() {
		t.Fatal("sing-box reported running without its binary")
	}
}

func TestAvailableEngines(t *testing.T) {
	dir := t.TempDir()
	if got := availableEngines(dir); len(got) != 0 {
		t.Fatalf("empty bin dir: got %v", got)
	}
	for _, e := range []string{engineSingbox, engineTrustTunnel} {
		if err := os.WriteFile(filepath.Join(dir, engineBinaryName(e)), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := availableEngines(dir)
	if len(got) != 2 || got[0] != engineSingbox || got[1] != engineTrustTunnel {
		t.Fatalf("availableEngines = %v", got)
	}
}

func TestEnginesRecoverReappliesPersistedDocs(t *testing.T) {
	m, starts := fakeEngineManager(t)
	doc := &enginesDoc{
		Singbox: singboxPayload(testSingboxCfg),
		Mieru:   &daemonDoc{Inbounds: []daemonInbound{{Id: 5, Config: json.RawMessage(`{"users":[]}`)}}},
	}
	if _, err := m.ApplyEngines(doc); err != nil {
		t.Fatalf("apply: %v", err)
	}
	before := *starts
	// A fresh manager over the same binDir (a reboot) recovers both.
	m2 := newEngineManager(m.binDir)
	m2.runCheck = m.runCheck
	m2.startProc = m.startProc
	m2.Recover()
	if *starts != before+2 {
		t.Fatalf("recover started %d processes, want 2 more (sing-box + mita)", *starts-before)
	}
	if !m2.SingboxRunning() {
		t.Fatal("recovered sing-box not running")
	}
	_, _ = m2.ApplyEngines(&enginesDoc{})
}
