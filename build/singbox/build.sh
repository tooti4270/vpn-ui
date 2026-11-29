#!/usr/bin/env bash
#
# build/singbox/build.sh — Build the pinned sing-box sidecar binary that gets
# embedded into the panel binary (go:embed) alongside the Xray core and
# extracted at runtime by the `corebundle` package.
#
# WHY a sidecar at all: the bundled Xray core REMOVED the QUIC transport
# (core v24.9.7) and the plain HTTP (H2) transport (v24.12.15), and no core
# version carries them together with the panel's other protocols. The
# vless/vmess/trojan inbounds whose stream network is quic/http are therefore
# served by this sing-box process, which the panel renders, supervises and
# accounts itself (web/service/singbox.go). The same sidecar also serves
# the shadowtls and snell protocols outright: Xray has no runtime path
# for either, and sing-box only gained snell in v1.14. It also serves
# Hysteria2 inbounds whose obfs is gecko (fix section 1): the core
# rejects that finalmask type outright, sing-box's hysteria2 speaks it.
#
# WHY self-built rather than the stock release: the stock sing-box binary is
# built WITHOUT the `with_v2ray_api` tag, so it exposes no per-user traffic
# counters and the panel could not bill sidecar traffic. The tag set below is
# the official release set (sing-box Makefile TAGS) PLUS with_v2ray_api.
#
# NAIVE (sing-box coverage follow-up, 2026-11-29): the tag set also carries
# with_naive_outbound + with_purego so the sing-box subscription can
# deliver naive accounts (previously withheld: the engine FATALed on any
# config with a naive outbound, voiding the whole document). Cronet is
# loaded AT RUNTIME from a libcronet.so placed next to the binary — this
# is upstream's own release route (the official v1.14.6 tarball ships
# exactly this pair: a CGO-disabled binary with both tags, plus
# libcronet.so; its sha256 is identical to the one in the pinned
# cronet-go module, which is where the staging step below takes it).
# The loader searches the executable's own directory first, then
# LD_LIBRARY_PATH, then /usr/local/lib and /usr/lib, so corebundle
# extracts the .so into the same bin directory as the binary and no
# install step is needed anywhere. The binary itself stays a static
# CGO_ENABLED=0 Go build, exactly as before; libcronet needs only
# glibc >= 2.31 (cronet-go's documented floor).
#
# The static-CGO route was tried first and is a dead end, on evidence:
# GNU ld refuses libcronet.a's objects outright ("unknown architecture
# of input file ... incompatible with i386:x86-64 output"), and a
# clang/lld link produces a binary that segfaults inside malloc before
# main, on a stock Ubuntu 24.04 host as well as on the build VM —
# libcronet's PartitionAlloc interposes its own malloc/free symbols,
# which a statically linked Go binary resolves before the allocator is
# ever initialized. Do not resurrect it.
#
# Everything else about the build — the pin, the rest of the tag set,
# the clashapi-user patch discipline below — is unchanged. The build
# marker folds in the tag set and the libcronet.so sha256, so changing
# either forces a rebuild.
#
# LOCAL PATCH (fix section 2): clashapi-user.patch adds ONE field to the
# Clash API's connection objects — "user", the authenticated account name
# the engine already tracks in adapter.InboundContext.User but whose
# serializer (experimental/clashapi/connections.go) drops. Without it the
# /connections view can attribute a live connection to an inbound and a
# source address but never to an ACCOUNT, so the panel's per-client IP
# limit could not be enforced on sidecar inbounds at all. The patch is
# applied to the pinned checkout at build time (idempotently) and its
# sha256 is folded into the build marker, so editing the patch forces a
# rebuild exactly like a pin change does. This mirrors the fork's Xray
# core, which is likewise a pinned build carrying the panel's limiter
# patch (see web/service/speedlimit.go).
#
# Output layout (consumed by corebundle's //go:embed all:core, exactly where
# the Xray binary lives):
#   corebundle/core/<goarch>/sing-box
#   corebundle/core/<goarch>/libcronet.so   (runtime-loaded by the naive
#                                            outbound; see the NAIVE note)
#
# Usage:
#   build/singbox/build.sh [goarch...]        # default: amd64
#
# Source of truth is the pinned release below. A checkout at
# third_party/sing-box is used when present (same idiom as
# build/core/build.sh's Xray submodule); otherwise the script clones the
# pinned tag ONCE into a persistent cache and verifies the commit.
#
# Env:
#   SINGBOX_SRC    path to a local sing-box checkout (overrides the above)
#   SINGBOX_CACHE  cache dir for the fallback clone
#   CORE_FORCE=1   rebuild even when the cached binary matches the pin
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_ROOT="$REPO_ROOT/corebundle/core"

# shellcheck source=../lib/log.sh
source "$REPO_ROOT/build/lib/log.sh" 2>/dev/null || { step(){ echo "==> $*"; }; ok(){ echo "  - $*"; }; info(){ echo "  $*"; }; warn(){ echo "  ! $*" >&2; }; err(){ echo "  x $*" >&2; }; hr(){ :; }; }

# --- the pin -------------------------------------------------------------------
# sing-box v1.14.6, tag commit a713aee3058f97f3facc98e85244a3e73c82dca1.
# Bumped from v1.12.12 after the FULL proof battery was re-run against
# this self-build (same tag set) on 2026-11-28: (1) VLESS+QUIC traffic,
# (2) VMess+HTTP traffic, (3) ShadowTLS v3 two-user traffic through a
# users[] detour, (4) v2ray_api per-user StatsService query-and-reset,
# (5) Snell v5 inbound (psk + users[].userkey) with a v4 userkey client
# and per-user stats attribution. v1.14 is also the first line with a
# snell inbound at all, which is what the bump buys; everything the
# v1.12.12 pin was proven for was re-proven, not assumed.
SINGBOX_VERSION="v1.14.6"
SINGBOX_COMMIT="a713aee3058f97f3facc98e85244a3e73c82dca1"
SINGBOX_REPO="https://github.com/SagerNet/sing-box"
# Official release tags (Makefile TAGS) + with_v2ray_api + with_naive_outbound
# + with_purego (see header).
SINGBOX_TAGS="with_quic,with_utls,with_clash_api,with_gvisor,with_wireguard,with_dhcp,with_acme,with_tailscale,with_v2ray_api,with_naive_outbound,with_purego"

ARCHES=("${@:-amd64}")
mkdir -p "$OUT_ROOT"

prepare_src() {
    if [[ -n "${SINGBOX_SRC:-}" ]]; then
        echo "$SINGBOX_SRC"
        return
    fi
    if [[ -f "$REPO_ROOT/third_party/sing-box/go.mod" ]]; then
        echo "$REPO_ROOT/third_party/sing-box"
        return
    fi
    local cache="${SINGBOX_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/vpn-ui-build/sing-box}"
    if [[ -d "$cache/.git" ]]; then
        info "reusing cached sing-box clone ($cache); fetching the pinned tag" >&2
        git -C "$cache" fetch --depth 1 origin "refs/tags/$SINGBOX_VERSION" >&2 2>&1 || true
        git -C "$cache" checkout -q FETCH_HEAD >&2 2>&1 || true
    else
        mkdir -p "$(dirname "$cache")"
        step "cloning sing-box $SINGBOX_VERSION into cache $cache (first time only)" >&2
        git clone --depth 1 --branch "$SINGBOX_VERSION" "$SINGBOX_REPO" "$cache" >&2
    fi
    echo "$cache"
}

build_singbox() {
    local src
    src="$(prepare_src)"
    local srccommit
    srccommit="$(git -C "$src" rev-parse HEAD 2>/dev/null || echo unknown)"
    if [[ "$srccommit" != "$SINGBOX_COMMIT" ]]; then
        err "sing-box source is at $srccommit, pinned is $SINGBOX_COMMIT ($SINGBOX_VERSION) — refusing to build an unpinned sidecar"
        return 1
    fi
    info "pinned sing-box source: $src @ ${srccommit:0:12} ($SINGBOX_VERSION, tags: $SINGBOX_TAGS)"
    # Apply the local clashapi-user patch (see header). Idempotent: a
    # fresh checkout takes the patch, a reused cache that already carries
    # it is detected by the reverse check. Anything else — the patch
    # neither applies nor is present — means the pinned tree drifted, and
    # building anyway would silently ship a sidecar the panel's IP-limit
    # worker cannot attribute connections on, so refuse.
    local patch_file="$REPO_ROOT/build/singbox/clashapi-user.patch"
    local patch_sha
    patch_sha="$(sha256sum "$patch_file" | awk '{print $1}')"
    if git -C "$src" apply --check "$patch_file" 2>/dev/null; then
        git -C "$src" apply "$patch_file"
        info "applied clashapi-user.patch (${patch_sha:0:12})"
    elif git -C "$src" apply -R --check "$patch_file" 2>/dev/null; then
        info "clashapi-user.patch already applied (${patch_sha:0:12})"
    else
        err "clashapi-user.patch neither applies to nor is present in the pinned sing-box tree — refusing to build an unpatched sidecar"
        return 1
    fi
    local tags_sha
    tags_sha="$(printf %s "$SINGBOX_TAGS" | sha256sum | awk '{print $1}')"
    for goarch in "${ARCHES[@]}"; do
        local outdir="$OUT_ROOT/$goarch"
        mkdir -p "$outdir"
        local marker="$outdir/.sing-box.commit"
        # libcronet.so for this arch comes from the cronet-go lib module
        # the pinned sing-box go.mod selects (see header). Its sha folds
        # into the build marker, so a cronet bump forces a rebuild. An
        # unresolvable module is a hard failure: building anyway would
        # silently ship a sidecar whose naive outbound cannot load.
        local libmod="github.com/sagernet/cronet-go/lib/linux_${goarch}"
        local libdir lib_src lib_sha
        libdir="$(cd "$src" && go list -m -f '{{.Dir}}' "$libmod" 2>/dev/null || true)"
        if [[ -z "$libdir" || ! -f "$libdir/libcronet.so" ]]; then
            # `go list -m` never fetches: on a cold module cache (every
            # CI runner) it reports an empty Dir for this graph-only
            # module even though the pin is perfectly fine — a warm
            # developer cache hides this completely. Download the module
            # explicitly, then resolve again.
            info "fetching $libmod into the module cache (go list -m does not download)"
            ( cd "$src" && go mod download "$libmod" ) || true
            libdir="$(cd "$src" && go list -m -f '{{.Dir}}' "$libmod" 2>/dev/null || true)"
        fi
        if [[ -z "$libdir" || ! -f "$libdir/libcronet.so" ]]; then
            err "cannot resolve $libmod from the pinned sing-box module graph — refusing to build a sidecar whose naive outbound cannot load"
            return 1
        fi
        lib_src="$libdir/libcronet.so"
        lib_sha="$(sha256sum "$lib_src" | awk '{print $1}')"
        local build_id="${srccommit}+${patch_sha}+${tags_sha}+${lib_sha}"
        if [[ "${CORE_FORCE:-0}" != "1" && -x "$outdir/sing-box" && -f "$outdir/libcronet.so" \
              && "$(cat "$marker" 2>/dev/null)" == "$build_id" ]]; then
            ok "sing-box ($goarch) already built from ${srccommit:0:12} + patch ${patch_sha:0:12} — skipping (CORE_FORCE=1 to rebuild)"
            continue
        fi
        step "go build sing-box ($goarch, CGO_ENABLED=0, static; naive via purego libcronet)"
        ( cd "$src" && \
          CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
          go build -trimpath -buildvcs=false \
            -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=${SINGBOX_VERSION#v}' -s -w -buildid=" \
            -tags "$SINGBOX_TAGS" -o "$outdir/sing-box" ./cmd/sing-box )
        chmod 0755 "$outdir/sing-box"
        cp "$lib_src" "$outdir/libcronet.so"
        chmod 0755 "$outdir/libcronet.so"
        echo "$build_id" > "$marker"
        file "$outdir/sing-box" || true
        ok "sing-box: $(ls -lh "$outdir/sing-box" | awk '{print $5, $9}') + libcronet.so ${lib_sha:0:12}"
        "$outdir/sing-box" version || true
    done
}

build_singbox
step "Done. Embed contents:"
ls -lhR "$OUT_ROOT"
