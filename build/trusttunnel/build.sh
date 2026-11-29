#!/usr/bin/env bash
#
# build/trusttunnel/build.sh — Fetch the pinned TrustTunnel endpoint binary
# (`trusttunnel_endpoint`) that gets embedded into the panel binary
# (go:embed) alongside the Xray core, the sing-box sidecar and the mita
# daemon, and extracted at runtime by the `corebundle` package.
#
# WHY a downloaded binary rather than a self-build (the sing-box pattern):
# TrustTunnel is a whole separate daemon (github.com/TrustTunnel/TrustTunnel,
# the AdGuard team's Rust endpoint, Apache-2.0). The panel manages one
# `trusttunnel_endpoint` process per trusttunnel inbound
# (web/service/trusttunnel.go); it does not link TrustTunnel code. Upstream
# publishes GPG-signed releases AND GitHub asset digests, so the pin below
# is verified twice over: the tarball's sha256 is checked against the value
# recorded HERE before the binary is extracted, exactly like the mieru pin.
#
# Output layout (consumed by corebundle's //go:embed all:core, exactly where
# the Xray, sing-box and mita binaries live):
#   corebundle/core/<goarch>/trusttunnel_endpoint
#
# Usage:
#   build/trusttunnel/build.sh [goarch...]        # default: amd64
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
# TrustTunnel endpoint v1.3.1 (Apache-2.0). Tarball sha256 values are the
# GitHub release asset digests of the v1.3.1 release, re-verified by
# download on 2026-11-28 (amd64: the investigation battery's copy on the
# panel server hashes to the same value, and the extracted
# `trusttunnel_endpoint --version` prints 1.3.1).
TT_VERSION="v1.3.1"
TT_REPO="https://github.com/TrustTunnel/TrustTunnel"

sha_for_arch() {
    case "$1" in
        amd64) echo "29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97" ;;
        arm64) echo "b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238" ;;
        *) return 1 ;;
    esac
}

# Upstream names its tarballs by rustc target triple, not GOARCH.
triple_for_arch() {
    case "$1" in
        amd64) echo "x86_64" ;;
        arm64) echo "aarch64" ;;
        *) return 1 ;;
    esac
}

ARCHES=("${@:-amd64}")
mkdir -p "$OUT_ROOT"

for goarch in "${ARCHES[@]}"; do
    want_sha="$(sha_for_arch "$goarch")" || { err "no pinned trusttunnel tarball for arch $goarch"; exit 1; }
    triple="$(triple_for_arch "$goarch")"
    outdir="$OUT_ROOT/$goarch"
    mkdir -p "$outdir"
    marker="$outdir/.trusttunnel_endpoint.sha256"
    if [[ "${CORE_FORCE:-0}" != "1" && -x "$outdir/trusttunnel_endpoint" \
          && "$(cat "$marker" 2>/dev/null)" == "$want_sha" ]]; then
        ok "trusttunnel_endpoint ($goarch) already fetched from the pinned tarball — skipping (CORE_FORCE=1 to re-fetch)"
        continue
    fi
    tarball="trusttunnel-${TT_VERSION}-linux-${triple}.tar.gz"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    step "downloading TrustTunnel $TT_VERSION endpoint tarball ($goarch)"
    curl -fsSL -o "$tmp/$tarball" "$TT_REPO/releases/download/$TT_VERSION/$tarball"
    got_sha="$(sha256sum "$tmp/$tarball" | awk '{print $1}')"
    if [[ "$got_sha" != "$want_sha" ]]; then
        err "trusttunnel tarball sha256 mismatch for $goarch: got $got_sha, pinned is $want_sha — refusing to embed an unpinned daemon"
        exit 1
    fi
    ok "tarball sha256 verified: $got_sha"
    tar -xzf "$tmp/$tarball" -C "$tmp"
    install -m 0755 "$tmp/trusttunnel-${TT_VERSION}-linux-${triple}/trusttunnel_endpoint" "$outdir/trusttunnel_endpoint"
    echo "$want_sha" > "$marker"
    "$outdir/trusttunnel_endpoint" --version || true
    ok "trusttunnel_endpoint: $(ls -lh "$outdir/trusttunnel_endpoint" | awk '{print $5, $9}')"
    rm -rf "$tmp"
    trap - EXIT
done

step "Done. Embed contents:"
ls -lhR "$OUT_ROOT"
