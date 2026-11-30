package xray

import (
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Core versions and the local core's MASQUE capability.
//
// The panel ships TWO cores (see corebundle): the current one and the
// previous stable one, and the operator can switch the panel server's
// core between them from the `vpn-ui` terminal menu. The two differ in
// exactly one config surface this panel renders: MASQUE. Upstream Xray
// first shipped the masque transport in v26.9.30, so the previous stable
// core (26.4.17, the patched Sir-MmD fork build) refuses any config
// containing one — and one refused inbound refuses the WHOLE config,
// every inbound on the box with it. The render therefore has to know
// what the ACTIVE local core supports and leave masque inbounds out of
// the local render while an old core is active (the rows stay in the
// database and resume on the new core; node renders are decided by each
// node's own capability, never by this one).
//
// The capability is DETECTED, never configured: at startup the panel
// runs the extracted core binary's `version` and records what it
// reported (SetLocalCoreVersion, called from main after extraction).
// There is no setting and no flag an operator can set wrong.

// MasqueMinVersion is the first upstream Xray release carrying the
// masque transport (v26.9.30; see build/core/PORTING.md).
const MasqueMinVersion = "26.9.30"

var xrayVersionRe = regexp.MustCompile(`Xray (\d+)\.(\d+)\.(\d+)`)

// ParseVersionOutput extracts the dotted version ("26.11.9") from an
// `xray version` banner ("Xray 26.11.9 (Xray, Penetrates Everything.)
// ..."). Returns "" when the banner carries no version.
func ParseVersionOutput(out string) string {
	m := xrayVersionRe.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return m[1] + "." + m[2] + "." + m[3]
}

// BinaryVersion runs the core binary at path and returns its reported
// version. It is the one way the panel learns what a core on disk
// actually is — file names and settings can lie, the binary cannot.
func BinaryVersion(path string) (string, error) {
	out, err := exec.Command(path, "version").Output()
	if err != nil {
		return "", fmt.Errorf("run %s version: %w", path, err)
	}
	v := ParseVersionOutput(string(out))
	if v == "" {
		return "", fmt.Errorf("%s version printed no recognisable banner", path)
	}
	return v, nil
}

// CompareVersions orders dotted numeric versions ("26.9.30" vs
// "26.11.9"): -1, 0 or +1. A component that is not a number compares
// as 0, and a missing component is 0, so "26.11" == "26.11.0".
func CompareVersions(a, b string) int {
	parse := func(s string) []int {
		parts := strings.Split(strings.TrimSpace(s), ".")
		out := make([]int, len(parts))
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil {
				out[i] = 0
				continue
			}
			out[i] = n
		}
		return out
	}
	x, y := parse(a), parse(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var xv, yv int
		if i < len(x) {
			xv = x[i]
		}
		if i < len(y) {
			yv = y[i]
		}
		if xv != yv {
			if xv < yv {
				return -1
			}
			return 1
		}
	}
	return 0
}

// VersionAtLeast reports whether dotted version v is at least want.
// An empty v is older than everything: a core whose version could not
// be read has proven nothing about itself.
func VersionAtLeast(v, want string) bool {
	if strings.TrimSpace(v) == "" {
		return false
	}
	return CompareVersions(v, want) >= 0
}

// SupportsMasque reports whether a core of the given version carries
// the masque transport.
func SupportsMasque(version string) bool {
	return VersionAtLeast(version, MasqueMinVersion)
}

// The local core's detected state. Written once at panel startup
// (SetLocalCoreVersion) and read by the local render, the subscription
// fan-out and the panel UI. The zero state — never detected — answers
// "supported": detection ALWAYS runs in a real panel start, so the
// zero state only exists in tests and tooling, where assuming the
// current core (the one every test fixture targets) is the honest
// default. A FAILED detection is recorded as an empty version, which
// answers "not supported": a core that cannot even report its version
// must not be handed a config it might refuse wholesale.
var localCore struct {
	sync.RWMutex
	version  string
	detected bool
}

// SetLocalCoreVersion records the local core's detected version. An
// empty string records a failed detection (see above).
func SetLocalCoreVersion(v string) {
	localCore.Lock()
	defer localCore.Unlock()
	localCore.version = v
	localCore.detected = true
}

// LocalCoreVersion returns the detected local core version, or "" when
// detection has not run or failed.
func LocalCoreVersion() string {
	localCore.RLock()
	defer localCore.RUnlock()
	return localCore.version
}

// LocalCoreSupportsMasque reports whether the ACTIVE local core
// carries the masque transport, from the version detected at startup.
func LocalCoreSupportsMasque() bool {
	localCore.RLock()
	defer localCore.RUnlock()
	if !localCore.detected {
		return true
	}
	return SupportsMasque(localCore.version)
}
