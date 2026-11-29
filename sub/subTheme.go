package sub

import (
	"html/template"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Custom subscription page templates ("Sub Theme Directory").
//
// When the admin points the subThemeDir setting at a folder holding an
// index.html or sub.html, the subscription info page is rendered from that
// file instead of the built-in page. The mechanics mirror upstream 3x-ui:
// sub.html wins over index.html, the parsed template is cached keyed by the
// file's modification time (so theme edits apply without a restart), and ANY
// failure — missing folder, missing file, parse error, execution error —
// falls back to the built-in page. A broken theme must never break
// subscriptions; the fallback discipline is the feature.

// resolveSubThemeFile returns the template file to use inside dir, preferring
// sub.html over index.html. It returns "" when dir is not a usable directory
// or holds neither file.
func resolveSubThemeFile(dir string) string {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return ""
	}
	if _, err := os.Stat(filepath.Join(dir, "sub.html")); err == nil {
		return filepath.Join(dir, "sub.html")
	}
	if _, err := os.Stat(filepath.Join(dir, "index.html")); err == nil {
		return filepath.Join(dir, "index.html")
	}
	return ""
}

type subThemeCacheEntry struct {
	path    string
	modTime time.Time
	tmpl    *template.Template
}

// subThemeLoader parses and caches one custom theme template at a time.
type subThemeLoader struct {
	mu     sync.Mutex
	cached *subThemeCacheEntry
}

// load returns the parsed template for dir. It returns (nil, nil) when dir
// holds no usable template file — the caller should fall back to the default
// page. A non-nil error means a template file exists but failed to parse.
func (l *subThemeLoader) load(dir string) (*template.Template, error) {
	path := resolveSubThemeFile(dir)
	if path == "" {
		return nil, nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil
	}
	modTime := fi.ModTime()

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cached != nil && l.cached.path == path && l.cached.modTime.Equal(modTime) {
		return l.cached.tmpl, nil
	}
	tmpl, err := template.ParseFiles(path)
	if err != nil {
		return nil, err
	}
	l.cached = &subThemeCacheEntry{path: path, modTime: modTime, tmpl: tmpl}
	return tmpl, nil
}
