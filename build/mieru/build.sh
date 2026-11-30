#!/usr/bin/env bash
#
# build/mieru/build.sh — Fetch the pinned mieru server binary (`mita`) that
# gets embedded into the panel binary (go:embed) alongside the Xray core and
# the sing-box sidecar, and extracted at runtime by the `corebundle` package.
#
# WHY a downloaded binary rather than a self-build (the sing-box pattern):
# mieru is a whole separate daemon (github.com/enfein/mieru, GPL-3.0) whose
# server is `mita` and whose client is `mieru` — note the swap. The panel
# manages one `mita` process per mieru inbound (web/service/mieru.go); it
# does not link mieru code. Upstream publishes per-asset .sha256.txt files
# and GitHub release digests, so the pin below is verified twice over: the
# tarball's sha256 is checked against the value recorded HERE before the
# binary is extracted, exactly like the sing-box pin checks its commit.
#
# Output layout (consumed by corebundle's //go:embed all:core, exactly where
# the Xray and sing-box binaries live):
#   corebundle/core/<goarch>/mita
#
# Usage:
#   build/mieru/build.sh [goarch...]        # default: amd64
#
# Env:
#   CORE_FORCE=1   re-fetch even when the cached binary matches the pin
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_ROOT="$REPO_ROOT/corebundle/core"

# shellcheck source=../lib/log.sh
source "$REPO_ROOT/build/lib/log.sh" 2>/dev/null || { step(){ echo "==> $*"; }; ok(){ echo "  - $*"; }; info(){ echo "  $*"; }; warn(){ echo "  ! $*" >&2; }; err(){ echo "  x $*" >&2; }; hr(){ :; }; }

# --- the pin -------------------------------------------------------------------
# mieru v3.40.0 (GPL-3.0). Tarball sha256 values are upstream's own
# .sha256.txt for the release AND were re-verified by download on
# 2026-11-28 (amd64: the investigation battery's copy on the panel server
# hashes to the same value, and the extracted `mita version` prints 3.40.0).
MIERU_VERSION="v3.40.0"
MIERU_REPO="https://github.com/enfein/mieru"

sha_for_arch() {
    case "$1" in
        amd64) echo "635dc431d5847cbd9567ed525ea55cc924949785617c6a5396bdd694917342a7" ;;
        arm64) echo "98d349cc21ea4d4a79a31c25eabdd39af4a7f6f3cf9f7d7a0a3eebda9ab70d76" ;;
        *) return 1 ;;
    esac
}

ARCHES=("${@:-amd64}")
mkdir -p "$OUT_ROOT"

for goarch in "${ARCHES[@]}"; do
    want_sha="$(sha_for_arch "$goarch")" || { err "no pinned mieru tarball for arch $goarch"; exit 1; }
    outdir="$OUT_ROOT/$goarch"
    mkdir -p "$outdir"
    marker="$outdir/.mita.sha256"
    if [[ "${CORE_FORCE:-0}" != "1" && -x "$outdir/mita" \
          && "$(cat "$marker" 2>/dev/null)" == "$want_sha" ]]; then
        ok "mita ($goarch) already fetched from the pinned tarball — skipping (CORE_FORCE=1 to re-fetch)"
        continue
    fi
    tarball="mita_${MIERU_VERSION#v}_linux_${goarch}.tar.gz"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    step "downloading mieru $MIERU_VERSION mita tarball ($goarch)"
    curl -fsSL -o "$tmp/$tarball" "$MIERU_REPO/releases/download/$MIERU_VERSION/$tarball"
    got_sha="$(sha256sum "$tmp/$tarball" | awk '{print $1}')"
    if [[ "$got_sha" != "$want_sha" ]]; then
        err "mita tarball sha256 mismatch for $goarch: got $got_sha, pinned is $want_sha — refusing to embed an unpinned daemon"
        exit 1
    fi
    ok "tarball sha256 verified: $got_sha"
    tar -xzf "$tmp/$tarball" -C "$tmp"
    install -m 0755 "$tmp/mita" "$outdir/mita"
    echo "$want_sha" > "$marker"
    "$outdir/mita" version || true
    ok "mita: $(ls -lh "$outdir/mita" | awk '{print $5, $9}')"
    rm -rf "$tmp"
    trap - EXIT
done

step "Done. Embed contents:"
ls -lhR "$OUT_ROOT"
