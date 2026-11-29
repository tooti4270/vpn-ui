package xray

import "testing"

func TestParseVersionOutput(t *testing.T) {
	cases := map[string]string{
		"Xray 26.11.9 (Xray, Penetrates Everything.) Custom (go1.27.0 linux/amd64)": "26.11.9",
		"Xray 26.4.17 (Xray, Penetrates Everything.) Custom (go1.26.5-X:nodwarf5 linux/amd64)": "26.4.17",
		"":                "",
		"no version here": "",
		"Xray 26.9 (short)": "",
	}
	for in, want := range cases {
		if got := ParseVersionOutput(in); got != want {
			t.Errorf("ParseVersionOutput(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"26.11.9", "26.9.30", 1},
		{"26.9.30", "26.11.9", -1},
		{"26.9.30", "26.9.30", 0},
		{"26.4.17", "26.9.30", -1},
		{"26.11", "26.11.0", 0},
		{"27.0.0", "26.99.99", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// TestSupportsMasqueBoundary pins the one fact the whole switch hinges on:
// MASQUE arrived in v26.9.30, so the previous stable core (26.4.17) is out
// and both the boundary release and the current core (26.11.9) are in. An
// unreadable version supports nothing.
func TestSupportsMasqueBoundary(t *testing.T) {
	if SupportsMasque("26.4.17") {
		t.Error("26.4.17 must not support MASQUE")
	}
	if !SupportsMasque("26.9.30") {
		t.Error("26.9.30 is the first MASQUE release and must support it")
	}
	if !SupportsMasque("26.11.9") {
		t.Error("26.11.9 must support MASQUE")
	}
	if SupportsMasque("") {
		t.Error("an unknown version must not claim MASQUE support")
	}
}

// TestLocalCoreCapabilityStates pins the detection-state semantics: never
// detected (tests, tooling) assumes the current core; a detected old core
// and a failed detection (empty version) both pause MASQUE.
func TestLocalCoreCapabilityStates(t *testing.T) {
	localCore.Lock()
	savedVersion, savedDetected := localCore.version, localCore.detected
	localCore.version, localCore.detected = "", false
	localCore.Unlock()
	defer func() {
		localCore.Lock()
		localCore.version, localCore.detected = savedVersion, savedDetected
		localCore.Unlock()
	}()

	if !LocalCoreSupportsMasque() {
		t.Error("undetected state must assume the current core (MASQUE supported)")
	}
	SetLocalCoreVersion("26.11.9")
	if !LocalCoreSupportsMasque() {
		t.Error("detected 26.11.9 must support MASQUE")
	}
	if got := LocalCoreVersion(); got != "26.11.9" {
		t.Errorf("LocalCoreVersion = %q, want 26.11.9", got)
	}
	SetLocalCoreVersion("26.4.17")
	if LocalCoreSupportsMasque() {
		t.Error("detected 26.4.17 must pause MASQUE")
	}
	SetLocalCoreVersion("")
	if LocalCoreSupportsMasque() {
		t.Error("failed detection (empty version) must pause MASQUE")
	}
}
