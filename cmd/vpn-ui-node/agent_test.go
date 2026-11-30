package main

// agent_test.go — the three behaviours the node plan's acceptance section
// names for the agent: apply idempotence, bearer auth, and "the plain token
// never reaches disk". All run against a fake coreRunner, so no Xray binary
// is needed.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

// fakeRunner counts core starts: that count is what apply idempotence is
// measured in.
type fakeRunner struct {
	mu      sync.Mutex
	starts  int
	running bool
	apiPort int
}

func (f *fakeRunner) Start(cfg *xray.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	f.running = true
	f.apiPort = 10085
	return nil
}

func (f *fakeRunner) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
	f.apiPort = 0
	return nil
}

func (f *fakeRunner) IsRunning() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

func (f *fakeRunner) APIPort() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.apiPort
}

func (f *fakeRunner) startCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts
}

const testToken = "test-token-0123456789abcdef"

// newTestAgent builds an agent with a fake core and a temp config path, and
// serves its real handler (auth included) over plain HTTP via httptest —
// the TLS layer is transport only and is exercised by ListenAndServeTLS in
// production, not by these tests.
func newTestAgent(t *testing.T) (*httptest.Server, *fakeRunner) {
	t.Helper()
	runner := &fakeRunner{}
	mgr := newCoreManager(runner, filepath.Join(t.TempDir(), "config.json"), "")
	a := &agent{
		cfg:     &nodeConfig{Port: defaultPort, TokenHash: hashToken(testToken)},
		mgr:     mgr,
		started: time.Now(),
	}
	srv := httptest.NewServer(a.handler())
	t.Cleanup(srv.Close)
	return srv, runner
}

func doApply(t *testing.T, srv *httptest.Server, body string) (int, applyResponse) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/node/v1/apply", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out applyResponse
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode apply response: %v (body %s)", err, raw)
		}
	}
	return resp.StatusCode, out
}

// TestApplyIdempotence: the same config bytes twice must start the core
// exactly once; a changed config must start it a second time. This is the
// property that keeps panel-side edits from dropping every live connection
// on the node when nothing actually changed.
func TestApplyIdempotence(t *testing.T) {
	srv, runner := newTestAgent(t)

	cfgA := `{"inbounds":[{"tag":"in-a","port":443,"protocol":"vless"}]}`
	cfgB := `{"inbounds":[{"tag":"in-b","port":8443,"protocol":"vless"}]}`

	code, res := doApply(t, srv, cfgA)
	if code != http.StatusOK || !res.Applied {
		t.Fatalf("first apply: code=%d applied=%v, want 200/true", code, res.Applied)
	}
	if got := runner.startCount(); got != 1 {
		t.Fatalf("after first apply: starts=%d, want 1", got)
	}

	code, res = doApply(t, srv, cfgA)
	if code != http.StatusOK || res.Applied {
		t.Fatalf("identical re-apply: code=%d applied=%v, want 200/false", code, res.Applied)
	}
	if got := runner.startCount(); got != 1 {
		t.Fatalf("after identical re-apply: starts=%d, want 1 (no restart)", got)
	}

	code, res = doApply(t, srv, cfgB)
	if code != http.StatusOK || !res.Applied {
		t.Fatalf("changed apply: code=%d applied=%v, want 200/true", code, res.Applied)
	}
	if got := runner.startCount(); got != 2 {
		t.Fatalf("after changed apply: starts=%d, want 2", got)
	}
}

// TestAuth: no token and a wrong token are 401; the right token passes.
func TestAuth(t *testing.T) {
	srv, _ := newTestAgent(t)

	cases := []struct {
		name   string
		header string
		want   int
	}{
		{"missing header", "", http.StatusUnauthorized},
		{"wrong token", "Bearer not-the-token", http.StatusUnauthorized},
		{"no bearer scheme", testToken, http.StatusUnauthorized},
		{"correct token", "Bearer " + testToken, http.StatusOK},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/node/v1/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status=%d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}
}

// TestNodeJSONNeverContainsPlainToken: whatever install persists, the plain
// token must not be in it — only its SHA-256 hash. This mirrors what
// cmdInstall writes (same struct, same save path).
func TestNodeJSONNeverContainsPlainToken(t *testing.T) {
	home := t.TempDir()
	token, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &nodeConfig{
		Port:      defaultPort,
		TokenHash: hashToken(token),
		CertFile:  filepath.Join(home, "cert.pem"),
		KeyFile:   filepath.Join(home, "key.pem"),
		Host:      "192.0.2.10",
	}
	if err := saveNodeConfig(home, cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(nodeJSONPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), token) {
		t.Fatal("node.json contains the plain token")
	}
	if !strings.Contains(string(raw), hashToken(token)) {
		t.Fatal("node.json does not contain the token hash")
	}

	// And the round-trip: what loadNodeConfig reads back must authenticate
	// the original token (hash of presented == stored hash).
	loaded, err := loadNodeConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.TokenHash != hashToken(token) {
		t.Fatal("loaded tokenHash does not match the generated token")
	}
}
