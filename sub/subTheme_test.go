package sub

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/gin-gonic/gin"
	"github.com/op/go-logging"
)

func writeThemeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func executeTheme(t *testing.T, loader *subThemeLoader, dir string, ctx map[string]any) string {
	t.Helper()
	tmpl, err := loader.load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if tmpl == nil {
		t.Fatal("load returned no template")
	}
	var sb strings.Builder
	if err := tmpl.Execute(&sb, ctx); err != nil {
		t.Fatalf("execute: %v", err)
	}
	return sb.String()
}

// A missing directory is not an error: it is the "no usable template" signal
// the controller falls back on.
func TestSubThemeLoaderMissingDirFallsBack(t *testing.T) {
	loader := &subThemeLoader{}
	tmpl, err := loader.load(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil {
		t.Fatalf("missing dir must not error, got %v", err)
	}
	if tmpl != nil {
		t.Fatal("missing dir must yield no template")
	}
}

// A directory without index.html/sub.html likewise yields no template.
func TestSubThemeLoaderEmptyDirFallsBack(t *testing.T) {
	loader := &subThemeLoader{}
	tmpl, err := loader.load(t.TempDir())
	if err != nil {
		t.Fatalf("empty dir must not error, got %v", err)
	}
	if tmpl != nil {
		t.Fatal("empty dir must yield no template")
	}
}

func TestSubThemeLoaderIndexOnly(t *testing.T) {
	dir := t.TempDir()
	writeThemeFile(t, dir, "index.html", "index:{{ .subTitle }}")
	loader := &subThemeLoader{}
	got := executeTheme(t, loader, dir, map[string]any{"subTitle": "T"})
	if got != "index:T" {
		t.Fatalf("got %q", got)
	}
}

// sub.html is preferred over index.html when both exist (upstream behavior).
func TestSubThemeLoaderPrefersSubHtml(t *testing.T) {
	dir := t.TempDir()
	writeThemeFile(t, dir, "index.html", "from-index")
	writeThemeFile(t, dir, "sub.html", "from-sub")
	loader := &subThemeLoader{}
	got := executeTheme(t, loader, dir, map[string]any{})
	if got != "from-sub" {
		t.Fatalf("sub.html must win, got %q", got)
	}
}

// A template file that exists but does not parse surfaces an error (the
// controller logs it and falls back); it must not be mistaken for "no
// template".
func TestSubThemeLoaderParseError(t *testing.T) {
	dir := t.TempDir()
	writeThemeFile(t, dir, "sub.html", "{{ .subTitle ")
	loader := &subThemeLoader{}
	tmpl, err := loader.load(dir)
	if err == nil {
		t.Fatal("parse failure must return an error")
	}
	if tmpl != nil {
		t.Fatal("parse failure must yield no template")
	}
}

// The cache is keyed by file mtime: an unchanged file returns the very same
// parsed template, and an edit (new mtime) is picked up without a restart.
func TestSubThemeLoaderMtimeCache(t *testing.T) {
	dir := t.TempDir()
	path := writeThemeFile(t, dir, "sub.html", "v1")
	loader := &subThemeLoader{}

	first, err := loader.load(dir)
	if err != nil || first == nil {
		t.Fatalf("first load: tmpl=%v err=%v", first, err)
	}
	again, err := loader.load(dir)
	if err != nil || again == nil {
		t.Fatalf("second load: tmpl=%v err=%v", again, err)
	}
	if again != first {
		t.Fatal("unchanged file must be served from cache (same template)")
	}

	if err := os.WriteFile(path, []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	got := executeTheme(t, loader, dir, map[string]any{})
	if got != "v2" {
		t.Fatalf("edited template must be re-parsed, got %q", got)
	}
}

// The context handed to a custom theme carries the upstream alias names with
// the fork's real values, so a theme written for 3x-ui works unchanged.
func TestSubPageContextAliases(t *testing.T) {
	a := &SUBController{
		subAnnounce:    "scheduled maintenance tonight",
		updateInterval: "12",
		subService:     NewSubService(true, "-ieo"),
	}
	links := []string{
		"vless://uuid@host:443#My%20Remark",
		"trojan://pass@host:443#second",
		"ss://method:pass@host:8388",
	}
	page := PageData{
		SId:        "sub-id-1",
		SubTitle:   "Reseller Brand",
		SupportUrl: "https://t.me/support",
		Result:     links,
	}

	ctx := a.subPageContext(page, "user@example.com", true, false)

	if got := ctx["links"]; got == nil || len(got.([]string)) != 3 {
		t.Fatalf("links alias = %v", got)
	}
	if ctx["subSupportUrl"] != "https://t.me/support" {
		t.Fatalf("subSupportUrl alias = %v", ctx["subSupportUrl"])
	}
	if ctx["supportUrl"] != "https://t.me/support" || ctx["subTitle"] != "Reseller Brand" {
		t.Fatal("native keys must stay populated")
	}
	if ctx["announce"] != "scheduled maintenance tonight" {
		t.Fatalf("announce = %v", ctx["announce"])
	}
	if ctx["enabled"] != true {
		t.Fatalf("enabled = %v", ctx["enabled"])
	}
	if ctx["isOnline"] != false {
		t.Fatalf("isOnline with no core running = %v", ctx["isOnline"])
	}
	emails, ok := ctx["emails"].([]string)
	if !ok || len(emails) != 3 {
		t.Fatalf("emails = %v", ctx["emails"])
	}
	for _, e := range emails {
		if e != "user@example.com" {
			t.Fatalf("emails must be the account email per link, got %q", e)
		}
	}
	remarks, ok := ctx["linkRemarks"].([]string)
	if !ok || len(remarks) != 3 || remarks[0] != "My Remark" || remarks[1] != "second" || remarks[2] != "" {
		t.Fatalf("linkRemarks = %v", ctx["linkRemarks"])
	}
	if ctx["subFormat"] != "raw" {
		t.Fatalf("subFormat = %v", ctx["subFormat"])
	}
	if ctx["subUpdates"] != 12 {
		t.Fatalf("subUpdates = %v", ctx["subUpdates"])
	}
}

// The ?format=info view drops the link list under both names and deduplicates
// emails, matching upstream's shape.
func TestSubInfoContextShape(t *testing.T) {
	ctx := map[string]any{
		"links":  []string{"a", "b"},
		"result": []string{"a", "b"},
		"emails": []string{"u@x", "u@x", "v@y"},
		"sId":    "abc",
	}
	info := subInfoContext(ctx)
	if _, ok := info["links"]; ok {
		t.Fatal("info view must not carry links")
	}
	if _, ok := info["result"]; ok {
		t.Fatal("info view must not carry result (the same links)")
	}
	emails := info["emails"].([]string)
	if len(emails) != 2 || emails[0] != "u@x" || emails[1] != "v@y" {
		t.Fatalf("emails must be deduplicated, got %v", emails)
	}
	if info["sId"] != "abc" {
		t.Fatal("other keys must pass through")
	}
}

// renderCustomTheme: a good theme renders with real values; a broken theme
// and a theme-less directory both report not-ok so the caller falls back to
// the built-in page instead of breaking the subscription.
func TestRenderCustomThemeFallbacks(t *testing.T) {
	// The fallback paths log through the package logger, which is nil until
	// initialized (the shared test helper's once-guard does it).
	subTestLoggerOnce.Do(func() { logger.InitLogger(logging.ERROR) })
	ctx := gin.H{"subTitle": "Hello"}

	good := t.TempDir()
	writeThemeFile(t, good, "sub.html", "title={{ .subTitle }}")
	a := &SUBController{subThemeDir: good}
	body, ok := a.renderCustomTheme(ctx)
	if !ok || string(body) != "title=Hello" {
		t.Fatalf("good theme: ok=%v body=%q", ok, body)
	}

	broken := t.TempDir()
	writeThemeFile(t, broken, "sub.html", "{{ .missing.")
	a = &SUBController{subThemeDir: broken}
	if _, ok := a.renderCustomTheme(ctx); ok {
		t.Fatal("broken theme must report not-ok (fallback)")
	}

	execBroken := t.TempDir()
	writeThemeFile(t, execBroken, "sub.html", "{{ index .links 5 }}")
	a = &SUBController{subThemeDir: execBroken}
	if _, ok := a.renderCustomTheme(ctx); ok {
		t.Fatal("theme failing at execution must report not-ok (fallback)")
	}

	a = &SUBController{subThemeDir: t.TempDir()}
	if _, ok := a.renderCustomTheme(ctx); ok {
		t.Fatal("directory without a template must report not-ok (fallback)")
	}
}
