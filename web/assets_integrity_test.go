package web

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/pelletier/go-toml/v2"
)

// TestNoRedactedPlaceholdersInWebAssets guards against a class of corruption
// that shipped once and silently killed the panel UI: an editing tool replaced
// a live expression in web/assets/js/model/inbound.js (the Mieru client's
// `password: this.password,`) with the literal text "<redacted>", producing a
// SyntaxError that prevented the whole file from parsing in the browser.
// Inbound and Clients pages both load that file and their Vue apps reference
// the Inbound.* classes at startup, so neither app mounted: the pages rendered
// as inert server-side shells (the "Add Inbound" button did nothing) and felt
// permanently stuck. Production serves these files without any validation, so
// — like TestAllTemplatesParseAndProtocolFormsDefined — this test fails where
// production would silently serve the broken bytes.
func TestNoRedactedPlaceholdersInWebAssets(t *testing.T) {
	for _, root := range []struct {
		name string
		fsys fs.FS
		dir  string
	}{
		{"assets", assetsFS, "assets"},
		{"html", htmlFS, "html"},
	} {
		err := fs.WalkDir(root.fsys, root.dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			data, err := fs.ReadFile(root.fsys, path)
			if err != nil {
				return err
			}
			if bytes.Contains(data, []byte("<redacted>")) {
				t.Errorf("%s: file contains a literal <redacted> placeholder (corrupted source, would break the page in the browser)", path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", root.name, err)
		}
	}
}

// boundI18nAttrRe matches a Vue-bound attribute whose value is a raw i18n
// render, e.g. :message='{{ i18n "pages.inbounds.masquePausedHint" }}'. The Go
// template splices the TRANSLATED TEXT into the attribute, and Vue then parses
// that text as a JavaScript expression.
var boundI18nAttrRe = regexp.MustCompile(`:[a-zA-Z-]+='\{\{\s*i18n\s+"([^"]+)"\s*\}\}'|:[a-zA-Z-]+="\{\{\s*i18n\s+"([^"]+)"\s*\}\}"`)

// isLoneJSValue reports whether s survives being parsed as a JavaScript
// expression in a generated render function: a lone identifier or a number.
// JS identifiers are Unicode-wide (a single Persian word is a valid
// identifier, ZWNJ included), so this is a rune-class check, not ASCII.
// Lone identifiers still evaluate to undefined at runtime — a separate
// cosmetic wart — but they COMPILE; anything else (spaces, punctuation,
// parentheses) is a SyntaxError that empties the whole component.
func isLoneJSValue(s string) bool {
	if s == "" {
		return false
	}
	allDigits := true
	for _, r := range s {
		if !unicode.IsDigit(r) {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	for i, r := range s {
		switch {
		case r == '_' || r == '$' || unicode.IsLetter(r):
		case i > 0 && (unicode.IsDigit(r) || r == '\u200c' || r == '\u200d'):
		default:
			return false
		}
	}
	return true
}

// TestBoundI18nAttributesCompile guards the second half of the dead
// "Add Inbound" bug: several templates bound raw i18n text into Vue props
// (:message='{{ i18n "..." }}'). Any translation that is not a lone JS
// identifier — a two-word label, a sentence with punctuation — makes the
// generated render function a SyntaxError, Vue's compileToFunctions silently
// substitutes an empty render (production build: no console output), and the
// ENTIRE Vue instance for that template renders nothing, forever, in every
// browser. The inbound modal died this way (MASQUE-paused hint, gecko hint,
// gecko packet-size labels, hosts "Client settings" header), as did the
// apikeys and admins templates. The fix is a static attribute
// (message="{{ i18n "..." }}"); this test fails on any bound-i18n attribute
// whose en_US or fa_IR text would break compilation again.
func TestBoundI18nAttributesCompile(t *testing.T) {
	locales := map[string]map[string]any{}
	for _, name := range []string{"translate.en_US.toml", "translate.fa_IR.toml"} {
		data, err := i18nFS.ReadFile("translation/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var m map[string]any
		if err := toml.Unmarshal(data, &m); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		locales[name] = m
	}
	lookup := func(m map[string]any, key string) (string, bool) {
		cur := m
		parts := strings.Split(key, ".")
		for i, p := range parts {
			v, ok := cur[p]
			if !ok {
				return "", false
			}
			if i == len(parts)-1 {
				s, ok := v.(string)
				return s, ok
			}
			cur, ok = v.(map[string]any)
			if !ok {
				return "", false
			}
		}
		return "", false
	}
	err := fs.WalkDir(htmlFS, "html", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".html") {
			return nil
		}
		data, err := fs.ReadFile(htmlFS, path)
		if err != nil {
			return err
		}
		for _, match := range boundI18nAttrRe.FindAllSubmatch(data, -1) {
			key := string(match[1])
			if key == "" {
				key = string(match[2])
			}
			for name, m := range locales {
				text, ok := lookup(m, key)
				if !ok {
					continue
				}
				if !isLoneJSValue(strings.TrimSpace(text)) {
					t.Errorf("%s: bound i18n attribute for key %q renders %s text %q, which is not a valid lone JS expression — Vue compilation of the containing template would fail and the whole component would render nothing. Use a static attribute (attr=\"{{ i18n \\\"%s\\\" }}\") instead.", path, key, name, text, key)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking html: %v", err)
	}
}

// TestFirstPartyJSParses syntax-checks every first-party script under
// assets/js with node's parser when node is available (it is a dev/CI tool,
// never a runtime dependency, so the test skips cleanly without it). A single
// unparseable file disables every page that loads it, with no server-side
// symptom at all — this is the check that would have caught the inbound.js
// corruption above before it shipped. Vendored libraries live outside
// assets/js and are not covered here.
func TestFirstPartyJSParses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH; skipping JS syntax check")
	}
	var files []string
	err = fs.WalkDir(assetsFS, "assets/js", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".js") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking assets/js: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no first-party JS files found under assets/js")
	}
	for _, path := range files {
		data, err := fs.ReadFile(assetsFS, path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		tmp := t.TempDir() + "/check.js"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			t.Fatalf("writing temp file for %s: %v", path, err)
		}
		out, err := exec.Command(node, "--check", tmp).CombinedOutput()
		if err != nil {
			t.Errorf("%s: node --check failed: %v\n%s", path, err, out)
		}
	}
}
