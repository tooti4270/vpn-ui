package corebundle

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestExtractXray verifies the embedded core (when built by build/core/build.sh)
// extracts to a runnable binary. It is a no-op assertion when no core is bundled
// in this build (a plain checkout without the build step).
func TestExtractXray(t *testing.T) {
	if !HasXray() {
		t.Skip("no core embedded in this build (run build/core/build.sh)")
	}
	dir := t.TempDir()
	path, err := ExtractXray(dir)
	if err != nil {
		t.Fatalf("ExtractXray: %v", err)
	}
	if path == "" {
		t.Fatal("ExtractXray returned empty path despite HasXray")
	}
	if filepath.Base(path) != XrayBinaryName() {
		t.Fatalf("unexpected binary name: %s", path)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat extracted core: %v", err)
	}
	if fi.Mode()&0o111 == 0 {
		t.Fatalf("extracted core is not executable: %v", fi.Mode())
	}
	// Only exec on the native architecture — a cross-built bundle won't run here.
	if runtime.GOARCH == "amd64" {
		out, err := exec.Command(path, "-version").CombinedOutput()
		if err != nil {
			t.Fatalf("core -version failed: %v\n%s", err, out)
		}
		if !strings.Contains(strings.ToLower(string(out)), "xray") {
			t.Fatalf("core -version did not identify as Xray: %s", out)
		}
		t.Logf("bundled core: %s", strings.SplitN(string(out), "\n", 2)[0])
	}
}

// TestCoreChoiceRoundTrip pins the choice file's contract: default is the new
// core, only the exact legacy version string selects the legacy core, unknown
// values (a choice written by a newer panel) fall back to the new core, and
// WriteCoreChoice refuses versions this panel does not ship.
func TestCoreChoiceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if got := ReadCoreChoice(dir); got != NewCoreVersion {
		t.Fatalf("no choice file: got %q, want %q", got, NewCoreVersion)
	}
	if err := WriteCoreChoice(dir, LegacyCoreVersion); err != nil {
		t.Fatalf("WriteCoreChoice(legacy): %v", err)
	}
	if got := ReadCoreChoice(dir); got != LegacyCoreVersion {
		t.Fatalf("after legacy write: got %q, want %q", got, LegacyCoreVersion)
	}
	if err := WriteCoreChoice(dir, NewCoreVersion); err != nil {
		t.Fatalf("WriteCoreChoice(new): %v", err)
	}
	if got := ReadCoreChoice(dir); got != NewCoreVersion {
		t.Fatalf("after new write: got %q, want %q", got, NewCoreVersion)
	}
	if err := WriteCoreChoice(dir, "99.0.0"); err == nil {
		t.Fatal("WriteCoreChoice accepted an unshipped version")
	}
	if err := os.WriteFile(filepath.Join(dir, coreChoiceFileName), []byte("99.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ReadCoreChoice(dir); got != NewCoreVersion {
		t.Fatalf("unknown choice on disk: got %q, want fallback %q", got, NewCoreVersion)
	}
}

// TestEmbeddedXrayPathForChoice pins the choice resolution: legacy only when
// chosen AND bundled.
func TestResolveBinDir(t *testing.T) {
	if got := ResolveBinDir("/abs/bin"); got != "/abs/bin" {
		t.Errorf("absolute path changed: %q", got)
	}
	// A relative folder that does not exist beside the test binary keeps
	// its plain meaning (the go-test working directory's own bin).
	missing := "definitely-not-a-real-bin-dir-xyz"
	if got := ResolveBinDir(missing); got != missing {
		t.Errorf("missing relative folder should pass through, got %q", got)
	}
}

func TestEmbeddedXrayPathForChoice(t *testing.T) {
	if got := embeddedXrayPathForChoice(LegacyCoreVersion, true); got != archLegacyXrayPath() {
		t.Errorf("legacy+bundled = %q, want %q", got, archLegacyXrayPath())
	}
	if got := embeddedXrayPathForChoice(LegacyCoreVersion, false); got != archXrayPath() {
		t.Errorf("legacy+unbundled = %q, want %q", got, archXrayPath())
	}
	if got := embeddedXrayPathForChoice(NewCoreVersion, true); got != archXrayPath() {
		t.Errorf("new = %q, want %q", got, archXrayPath())
	}
}

// TestExtractXrayHonoursChoice verifies the switch end to end at the bundle
// layer: with the legacy choice recorded, the ACTIVE binary is the legacy
// core's bytes, both versioned copies sit beside it, and switching back
// restores the new core's bytes.
func TestExtractXrayHonoursChoice(t *testing.T) {
	if !HasXray() || !HasLegacyXray() {
		t.Skip("both cores must be embedded (run build/core/build.sh)")
	}
	newData, err := bundleFS.ReadFile(archXrayPath())
	if err != nil {
		t.Fatal(err)
	}
	legacyData, err := bundleFS.ReadFile(archLegacyXrayPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(newData) == string(legacyData) {
		t.Fatal("the two bundled cores are identical bytes; the switch would be a no-op")
	}
	dir := t.TempDir()

	active, err := ApplyCoreChoice(dir, LegacyCoreVersion)
	if err != nil {
		t.Fatalf("ApplyCoreChoice(legacy): %v", err)
	}
	got, err := os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(legacyData) {
		t.Fatal("active binary is not the legacy core after switching to it")
	}
	for _, v := range []string{NewCoreVersion, LegacyCoreVersion} {
		p := filepath.Join(dir, VersionedXrayBinaryName(v))
		if _, err := os.Stat(p); err != nil {
			t.Errorf("versioned copy %s missing: %v", p, err)
		}
	}

	if _, err := ApplyCoreChoice(dir, NewCoreVersion); err != nil {
		t.Fatalf("ApplyCoreChoice(new): %v", err)
	}
	got, err = os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(newData) {
		t.Fatal("active binary is not the new core after switching back")
	}
}

// TestExtractGeofiles verifies geo files extract only when missing, so dashboard
// updates survive a restart.
func TestExtractGeofiles(t *testing.T) {
	dir := t.TempDir()
	written, err := ExtractGeofiles(dir)
	if err != nil {
		t.Fatalf("ExtractGeofiles: %v", err)
	}
	if len(written) == 0 {
		t.Skip("no geo files embedded in this build")
	}
	// A second run must NOT overwrite the existing files (write-if-missing).
	sentinel := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(sentinel, []byte("USER-EDITED"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractGeofiles(dir); err != nil {
		t.Fatalf("ExtractGeofiles rerun: %v", err)
	}
	got, _ := os.ReadFile(sentinel)
	if string(got) != "USER-EDITED" {
		t.Fatal("ExtractGeofiles clobbered an existing geo file on rerun")
	}
}

// TestExtractedGeofilesAreDatedByTheirData guards the panel's geo updater.
//
// The updater asks upstream `If-Modified-Since: <local mtime>`. A file left
// stamped with the moment it was unpacked claims to be newer than every upstream
// release published between the build and the install, so the server answers 304,
// the dashboard reports success, and the stale copy stays. It cannot self-correct
// either: a 304 from GitHub carries an ETag but no Last-Modified, so there is
// nothing to re-stamp from. Dating each extracted file by its DATA is what keeps
// the update button honest.
func TestExtractedGeofilesAreDatedByTheirData(t *testing.T) {
	stamps := geoStamps()
	if len(stamps) == 0 {
		t.Skip("no geo.stamp manifest embedded in this build")
	}
	dir := t.TempDir()
	before := time.Now()
	written, err := ExtractGeofiles(dir)
	if err != nil {
		t.Fatalf("ExtractGeofiles: %v", err)
	}
	if len(written) == 0 {
		t.Skip("no geo files embedded in this build")
	}
	for _, path := range written {
		name := filepath.Base(path)
		want, ok := stamps[name]
		if !ok {
			t.Errorf("%s: extracted but absent from geo.stamp, so it will be dated by install time", name)
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if !info.ModTime().Equal(want) {
			t.Errorf("%s: mtime %v, want the upstream date %v", name, info.ModTime(), want)
		}
		if !info.ModTime().Before(before) {
			t.Errorf("%s: dated at extraction time (%v), not by its data", name, info.ModTime())
		}
	}
}
