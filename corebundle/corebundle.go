// Package corebundle bakes the project's pinned Xray core binaries and the
// base geo data files (geoip.dat / geosite.dat) into the panel executable via
// go:embed and extracts them at runtime.
//
// The panel ships TWO patched Xray cores: the current one (upstream v26.11.9
// plus the local patch set — build/core/PORTING.md) and the previous stable
// one (the patched Sir-MmD fork build on v26.4.17 the panel ran before it).
// An operator who is not comfortable with the new core can switch the panel
// server's core back from the `vpn-ui` terminal menu (`vpn-ui-amd64 core
// switch`); the choice is recorded in the bin directory (see ReadCoreChoice)
// and ExtractXray honours it on every startup, so a switch survives restarts
// and panel updates. Both cores are also extracted under versioned names
// beside the active one. Switching from the DASHBOARD stays forbidden (see
// ServerService.UpdateXray): the menu is the one sanctioned path, because it
// stops the panel, swaps, verifies and rolls back as one operation. Nodes are
// never affected — a node runs the core its own agent was installed with.
//
// The embedded assets live under core/ and are gitignored (only a .gitkeep is
// tracked) — they are produced at build time by build/core/build.sh, exactly
// like the daemon bundle in the `backend` package. A checkout without them still
// compiles; extraction simply becomes a no-op and the panel falls back to
// whatever core binary is already on disk.
//
// Layout consumed by the go:embed below:
//
//	core/<goarch>/xray          the current core binary for that architecture
//	core/<goarch>/xray-legacy   the previous stable core, same architecture
//	core/geoip.dat              base geo data (architecture-independent)
//	core/geosite.dat
//	core/geo{ip,site}_{IR,RU}.dat   country geo data, absent under GEO_LEAN=1
package corebundle

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// bundleFS holds the pinned core binary + base geo files. The `all:` prefix
// keeps the embed working when only the .gitkeep placeholder is present.
//
//go:embed all:core
var bundleFS embed.FS

// geoFiles are every geo data file that may be embedded and extracted as a
// first-run fallback: the complete set the panel's routing editor can name.
//
// build/core/build.sh fetches all six by default. Under GEO_LEAN=1 it fetches
// only the base pair, and this list is then simply longer than what is embedded:
// ReadFile fails for the absent names and ExtractGeofiles skips them, leaving the
// panel to download a country file the first time a rule needs it
// (web/service/geofile.go).
//
// Updating any of them from the dashboard is allowed, so ExtractGeofiles only
// writes a file when it is missing: it never clobbers a dashboard-updated copy.
var geoFiles = []string{
	"geoip.dat", "geosite.dat",
	"geoip_IR.dat", "geosite_IR.dat",
	"geoip_RU.dat", "geosite_RU.dat",
}

// HasGeofile reports whether this build actually carries the named geo file, so
// the dashboard can distinguish "shipped with the panel" from "downloaded here"
// instead of assuming a fixed pair. Under GEO_LEAN=1 the country files are
// absent and this answers false for them.
func HasGeofile(name string) bool {
	f, err := bundleFS.Open("core/" + name)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// XrayBinaryName is the on-disk core binary name the panel launches. It matches
// the name xray/process.go builds ("xray-<goos>-<goarch>").
func XrayBinaryName() string {
	return "xray-" + runtime.GOOS + "-" + runtime.GOARCH
}

// archXrayPath is the embedded path of the core binary for this architecture.
func archXrayPath() string { return "core/" + runtime.GOARCH + "/xray" }

// HasXray reports whether a core binary is embedded for this architecture.
func HasXray() bool {
	f, err := bundleFS.Open(archXrayPath())
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// The two core versions this panel ships. They are the menu's whole offer:
// NewCoreVersion is the current core (upstream v26.11.9 + the local patch
// set), LegacyCoreVersion the previous stable one (the patched fork build on
// v26.4.17). build/core/build.sh pins the same two versions; a future core
// re-base (build/core/PORTING.md) moves both constants and the pins together.
const (
	NewCoreVersion    = "26.11.9"
	LegacyCoreVersion = "26.4.17"
)

// coreChoiceFileName is the bin-dir file recording the operator's core
// choice. It lives beside the binaries it selects between, so it survives
// panel updates (which replace the panel binary, not the bin directory) and
// is per-server by construction.
const coreChoiceFileName = "xray-core-choice"

// archLegacyXrayPath is the embedded path of the previous stable core.
func archLegacyXrayPath() string { return "core/" + runtime.GOARCH + "/xray-legacy" }

// HasLegacyXray reports whether the previous stable core is embedded for
// this architecture.
func HasLegacyXray() bool {
	f, err := bundleFS.Open(archLegacyXrayPath())
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// ResolveBinDir anchors a RELATIVE bin folder at the executable's own
// directory when that directory actually has one. The panel service runs
// with its install dir as working directory, so the plain relative path
// works there; but the operator-facing commands (`info`, `core …`) are
// typed from arbitrary shells, where "bin" would silently mean some
// other folder. Absolute paths pass through untouched.
func ResolveBinDir(binDir string) string {
	if filepath.IsAbs(binDir) {
		return binDir
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), binDir)
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand
		}
	}
	return binDir
}

// VersionedXrayBinaryName is the on-disk name a shipped core is ALSO
// extracted under, beside the active binary: "xray-linux-amd64-26.4.17".
// The versioned copies are the two the menu switches between; the plain
// XrayBinaryName() is always the active one, the only path anything launches.
func VersionedXrayBinaryName(version string) string {
	return XrayBinaryName() + "-" + version
}

// ReadCoreChoice returns the core version the operator selected for this
// server: LegacyCoreVersion only when the choice file says exactly that,
// NewCoreVersion otherwise (no file, unreadable file, or a value this build
// does not know — a choice recorded by a NEWER panel must not wedge an older
// one that gets rolled back onto the same bin directory).
func ReadCoreChoice(binDir string) string {
	data, err := os.ReadFile(filepath.Join(binDir, coreChoiceFileName))
	if err == nil && strings.TrimSpace(string(data)) == LegacyCoreVersion {
		return LegacyCoreVersion
	}
	return NewCoreVersion
}

// WriteCoreChoice records the operator's core choice in binDir. Only the two
// shipped versions are accepted.
func WriteCoreChoice(binDir string, version string) error {
	if version != NewCoreVersion && version != LegacyCoreVersion {
		return fmt.Errorf("unknown core version %q (this panel ships %s and %s)", version, NewCoreVersion, LegacyCoreVersion)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}
	return writeAtomically(filepath.Join(binDir, coreChoiceFileName), []byte(version+"\n"), 0o644)
}

// embeddedXrayPathForChoice resolves a recorded choice to the embedded core
// that serves it: the legacy binary when legacy was chosen AND is bundled,
// the current core in every other case.
func embeddedXrayPathForChoice(choice string, hasLegacy bool) string {
	if choice == LegacyCoreVersion && hasLegacy {
		return archLegacyXrayPath()
	}
	return archXrayPath()
}

// ExtractXray writes the bundled cores into binDir: each under its versioned
// name, and the CHOSEN one (ReadCoreChoice; the new core unless the operator
// switched) under XrayBinaryName(), the active path everything launches.
// Overwriting on every start is what guarantees the core that runs is a core
// this panel shipped — in the version the operator picked. It is a no-op
// (returns "", nil) when no core is embedded for this arch. Returns the
// active path written.
func ExtractXray(binDir string) (string, error) {
	if !HasXray() {
		return "", nil
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	newData, err := bundleFS.ReadFile(archXrayPath())
	if err != nil {
		return "", err
	}
	if err := writeAtomically(filepath.Join(binDir, VersionedXrayBinaryName(NewCoreVersion)), newData, 0o755); err != nil {
		return "", err
	}
	var legacyData []byte
	if HasLegacyXray() {
		legacyData, err = bundleFS.ReadFile(archLegacyXrayPath())
		if err != nil {
			return "", err
		}
		if err := writeAtomically(filepath.Join(binDir, VersionedXrayBinaryName(LegacyCoreVersion)), legacyData, 0o755); err != nil {
			return "", err
		}
	}
	active := newData
	if embeddedXrayPathForChoice(ReadCoreChoice(binDir), legacyData != nil) == archLegacyXrayPath() {
		active = legacyData
	}
	dest := filepath.Join(binDir, XrayBinaryName())
	if err := writeAtomically(dest, active, 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

// ApplyCoreChoice records a core choice and re-extracts so the chosen core
// is the active binary. It is the whole on-disk half of the menu's switch;
// the caller (the `core switch` CLI) verifies the result by running the
// binary, and restores the previous choice through this same function when
// verification fails. Switching to a core this build does not bundle is an
// error, never a silent fallback.
func ApplyCoreChoice(binDir string, version string) (string, error) {
	if !HasXray() {
		return "", fmt.Errorf("this panel build bundles no Xray core")
	}
	if version == LegacyCoreVersion && !HasLegacyXray() {
		return "", fmt.Errorf("this panel build does not bundle the previous stable core (%s)", LegacyCoreVersion)
	}
	if err := WriteCoreChoice(binDir, version); err != nil {
		return "", err
	}
	return ExtractXray(binDir)
}

// MitaBinaryName is the on-disk mieru server binary name. It matches the
// name web/service/mieru.go launches ("mita-<goos>-<goarch>"). Mieru's
// SERVER binary is `mita` and its CLIENT is `mieru` — note the swap; only
// the server is bundled.
func MitaBinaryName() string {
	return "mita-" + runtime.GOOS + "-" + runtime.GOARCH
}

// archMitaPath is the embedded path of the mita binary for this arch.
func archMitaPath() string { return "core/" + runtime.GOARCH + "/mita" }

// HasMita reports whether a mita binary is embedded for this arch.
func HasMita() bool {
	f, err := bundleFS.Open(archMitaPath())
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// ExtractMita writes the bundled mita binary into binDir as
// MitaBinaryName(), overwriting any existing file so the pinned build is
// always the daemon that runs (same contract as ExtractSingbox). The
// binary is produced by build/mieru/build.sh. It is a no-op (returns "",
// nil) when no mita binary is embedded for this arch; the panel then
// falls back to a `mita` found on PATH (see web/service/mieru.go).
func ExtractMita(binDir string) (string, error) {
	if !HasMita() {
		return "", nil
	}
	data, err := bundleFS.ReadFile(archMitaPath())
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(binDir, MitaBinaryName())
	if err := writeAtomically(dest, data, 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

// TrustTunnelBinaryName is the on-disk TrustTunnel endpoint binary name.
// It matches the name web/service/trusttunnel.go launches
// ("trusttunnel-endpoint-<goos>-<goarch>"). Only the endpoint (server) is
// bundled; the client is a separate upstream project the panel never runs.
func TrustTunnelBinaryName() string {
	return "trusttunnel-endpoint-" + runtime.GOOS + "-" + runtime.GOARCH
}

// archTrustTunnelPath is the embedded path of the endpoint binary for this arch.
func archTrustTunnelPath() string { return "core/" + runtime.GOARCH + "/trusttunnel_endpoint" }

// HasTrustTunnel reports whether an endpoint binary is embedded for this arch.
func HasTrustTunnel() bool {
	f, err := bundleFS.Open(archTrustTunnelPath())
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// ExtractTrustTunnel writes the bundled endpoint binary into binDir as
// TrustTunnelBinaryName(), overwriting any existing file so the pinned
// build is always the daemon that runs (same contract as ExtractMita).
// The binary is produced by build/trusttunnel/build.sh. It is a no-op
// (returns "", nil) when no endpoint binary is embedded for this arch;
// the panel then falls back to a `trusttunnel_endpoint` found on PATH
// (see web/service/trusttunnel.go).
func ExtractTrustTunnel(binDir string) (string, error) {
	if !HasTrustTunnel() {
		return "", nil
	}
	data, err := bundleFS.ReadFile(archTrustTunnelPath())
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(binDir, TrustTunnelBinaryName())
	if err := writeAtomically(dest, data, 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

// SingboxBinaryName is the on-disk sing-box sidecar binary name. It matches
// the name web/service/singbox.go launches ("sing-box-<goos>-<goarch>").
func SingboxBinaryName() string {
	return "sing-box-" + runtime.GOOS + "-" + runtime.GOARCH
}

// archSingboxPath is the embedded path of the sidecar binary for this arch.
func archSingboxPath() string { return "core/" + runtime.GOARCH + "/sing-box" }

// LibcronetName is the on-disk name of the Cronet shared library the
// sing-box sidecar's naive outbound loads at runtime. The sidecar is a
// with_purego build (see build/singbox/build.sh): Cronet is not linked
// in, it is dlopen'ed, and the loader searches the executable's own
// directory first — so the library must sit beside the extracted
// binary, under exactly this name.
func LibcronetName() string { return "libcronet.so" }

// archLibcronetPath is the embedded path of the Cronet library for this arch.
func archLibcronetPath() string { return "core/" + runtime.GOARCH + "/libcronet.so" }

// HasLibcronet reports whether a Cronet library is embedded for this arch.
func HasLibcronet() bool {
	f, err := bundleFS.Open(archLibcronetPath())
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// HasSingbox reports whether a sidecar binary is embedded for this arch.
func HasSingbox() bool {
	f, err := bundleFS.Open(archSingboxPath())
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// ExtractSingbox writes the bundled sing-box sidecar binary into binDir as
// SingboxBinaryName(), overwriting any existing file so the pinned build is
// always the sidecar that runs (same contract as ExtractXray). The binary is
// produced by build/singbox/build.sh. It is a no-op (returns "", nil) when
// no sidecar is embedded for this arch; the panel then falls back to a
// `sing-box` found on PATH (see web/service/singbox.go).
//
// When the build carries a Cronet library (the naive outbound needs it),
// it is written beside the binary as LibcronetName(): the purego loader
// looks in the executable's directory first, so the pair must travel
// together. A build without one simply leaves the file absent.
func ExtractSingbox(binDir string) (string, error) {
	if !HasSingbox() {
		return "", nil
	}
	data, err := bundleFS.ReadFile(archSingboxPath())
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(binDir, SingboxBinaryName())
	if err := writeAtomically(dest, data, 0o755); err != nil {
		return "", err
	}
	if HasLibcronet() {
		lib, err := bundleFS.ReadFile(archLibcronetPath())
		if err != nil {
			return "", err
		}
		if err := writeAtomically(filepath.Join(binDir, LibcronetName()), lib, 0o755); err != nil {
			return "", err
		}
	}
	return dest, nil
}

// ExtractGeofiles writes each bundled base geo file into binDir ONLY IF it is
// missing, so dashboard updates to geoip.dat/geosite.dat survive a restart.
// Files not embedded in this build are silently skipped. Returns the paths
// actually written.
func ExtractGeofiles(binDir string) ([]string, error) {
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return nil, err
	}
	stamps := geoStamps()
	var written []string
	for _, name := range geoFiles {
		data, err := bundleFS.ReadFile("core/" + name)
		if err != nil {
			continue // not bundled in this build
		}
		dest := filepath.Join(binDir, name)
		if _, err := os.Stat(dest); err == nil {
			continue // already present, keep the existing (possibly updated) copy
		}
		if err := writeAtomically(dest, data, 0o644); err != nil {
			return written, err
		}
		// Date the file by its DATA, not by when it was unpacked. The panel's
		// updater asks upstream `If-Modified-Since: <mtime>`, so a file left
		// stamped with the install time claims to be newer than every release
		// published between the build and the install: upstream answers 304, the
		// dashboard reports success, and the stale copy stays. It cannot recover on
		// its own, because a 304 from GitHub carries an ETag but no Last-Modified.
		//
		// Only files written here are stamped. One already on disk belongs to
		// whoever put it there, and its mtime is already the truth about it.
		if when, ok := stamps[name]; ok {
			if err := os.Chtimes(dest, when, when); err != nil {
				// Cosmetic on its own: the file is correct, only its date is not.
				_ = err
			}
		}
		written = append(written, dest)
	}
	return written, nil
}

// geoStamps reads the build-time manifest mapping each embedded geo file to the
// upstream Last-Modified date of its data. Absent on a build that predates the
// manifest, in which case extraction simply skips the dating step.
func geoStamps() map[string]time.Time {
	raw, err := bundleFS.ReadFile("core/geo.stamp")
	if err != nil {
		return nil
	}
	stamps := make(map[string]time.Time)
	for _, line := range strings.Split(string(raw), "\n") {
		name, epoch, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok || name == "" {
			continue
		}
		secs, err := strconv.ParseInt(strings.TrimSpace(epoch), 10, 64)
		if err != nil || secs <= 0 {
			continue
		}
		stamps[name] = time.Unix(secs, 0)
	}
	return stamps
}

// writeAtomically writes data to dest via a temp file + rename. The rename swaps
// the directory entry to a fresh inode, which avoids ETXTBSY ("text file busy")
// when overwriting a core binary that is currently mapped by a running process.
func writeAtomically(dest string, data []byte, mode os.FileMode) error {
	tmp := dest + ".new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
