package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Regression (deployed-panel bug): the mita and trusttunnel daemons
// could NEVER start when VPNUI_BIN_FOLDER was unset. GetBinFolderPath
// then returns the RELATIVE "bin", both services built the daemon
// binary path from it and set cmd.Dir to the per-inbound work dir, so
// exec resolved the binary against the work dir and failed with
// "fork/exec bin/mita-linux-amd64: no such file or directory" on every
// sync tick. The same relative work dir was also baked into the
// daemons' own inputs (mita's config/socket env, the endpoint's TOML
// arguments and the paths inside vpn.toml/hosts.toml).
//
// These tests pin the fix with the bin folder at its default relative
// spelling, from a scratch cwd standing in for the install root: every
// path the two services hand to a child process must be absolute, must
// resolve to the real file, and a child spawned exactly the way
// startLocked spawns it (binary + cmd.Dir = work dir) must start.

func daemonBinTestRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Chdir(root)
	// Empty env → GetBinFolderPath falls back to the relative "bin",
	// exactly the deployed systemd unit's configuration.
	t.Setenv("VPNUI_BIN_FOLDER", "")
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func writeDummyDaemon(t *testing.T, root, name string) string {
	t.Helper()
	p := filepath.Join(root, "bin", name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMieruDaemonPathsAbsoluteWithDefaultBinFolder(t *testing.T) {
	root := daemonBinTestRoot(t)
	want := writeDummyDaemon(t, root, "mita-"+runtime.GOOS+"-"+runtime.GOARCH)

	bin := MieruBinaryPath()
	if !filepath.IsAbs(bin) {
		t.Fatalf("MieruBinaryPath = %q, want absolute (cmd.Dir would resolve it against the work dir)", bin)
	}
	if bin != want {
		t.Fatalf("MieruBinaryPath = %q, want the bundled binary %q", bin, want)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("MieruBinaryPath does not resolve to a file: %v", err)
	}
	for name, p := range map[string]string{
		"workDir":    mieruWorkDir(7),
		"configPath": mieruConfigPath(7),
		"sockPath":   mieruSockPath(7),
	} {
		if !filepath.IsAbs(p) {
			t.Errorf("mieru %s = %q, want absolute", name, p)
		}
	}

	// Spawn exactly as startLocked does: binary + Dir = work dir. The
	// dummy daemon exits 0; before the fix Start failed with ENOENT.
	dir := mieruWorkDir(7)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"MITA_CONFIG_JSON_FILE="+mieruConfigPath(7),
		"MITA_UDS_PATH="+mieruSockPath(7),
	)
	if err := cmd.Run(); err != nil {
		t.Fatalf("mita spawn from work dir failed: %v", err)
	}
}

func TestTrustTunnelDaemonPathsAbsoluteWithDefaultBinFolder(t *testing.T) {
	root := daemonBinTestRoot(t)
	want := writeDummyDaemon(t, root, "trusttunnel-endpoint-"+runtime.GOOS+"-"+runtime.GOARCH)

	bin := TrustTunnelBinaryPath()
	if !filepath.IsAbs(bin) {
		t.Fatalf("TrustTunnelBinaryPath = %q, want absolute (cmd.Dir would resolve it against the work dir)", bin)
	}
	if bin != want {
		t.Fatalf("TrustTunnelBinaryPath = %q, want the bundled binary %q", bin, want)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("TrustTunnelBinaryPath does not resolve to a file: %v", err)
	}
	dir := trusttunnelWorkDir(22) // trusttunnelInbound's id
	if !filepath.IsAbs(dir) {
		t.Fatalf("trusttunnelWorkDir = %q, want absolute", dir)
	}

	// The render bakes the work dir into vpn.toml (credentials_file) and
	// hosts.toml (cert/key paths), which the endpoint resolves against
	// its own cwd: they must be absolute too.
	ib := trusttunnelInbound("tt.example.com")
	files, _, err := RenderTrustTunnelConfigs(ib, trusttunnelClients(t, ib), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(files["vpn.toml"]); !strings.Contains(got, `credentials_file = "`+dir+`/credentials.toml"`) {
		t.Errorf("vpn.toml credentials_file is not the absolute work-dir path:\n%s", got)
	}
	if got := string(files["hosts.toml"]); !strings.Contains(got, `cert_chain_path = "`+dir+`/cert.pem"`) {
		t.Errorf("hosts.toml cert_chain_path is not the absolute work-dir path:\n%s", got)
	}

	// Spawn exactly as startLocked does: binary + the two TOML paths as
	// arguments + Dir = work dir.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, filepath.Join(dir, "vpn.toml"), filepath.Join(dir, "hosts.toml"))
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		t.Fatalf("endpoint spawn from work dir failed: %v", err)
	}
}
