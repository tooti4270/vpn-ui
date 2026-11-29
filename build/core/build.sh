#!/usr/bin/env bash
#
# build/core/build.sh — Build the pinned Xray core + fetch the geo data files
# that get embedded into the panel binary (go:embed) and extracted at runtime by
# the `corebundle` package.
#
# The panel ships UPSTREAM Xray-core at a pinned release (XRAY_REF below)
# plus a local patch set, vpn-ui-core.patch, carried in this directory. The
# patch set is what the retired Sir-MmD fork (formerly the third_party
# submodule, a single squashed commit on upstream v26.4.17) added, re-based
# onto the pinned upstream release — see build/core/PORTING.md for the
# inventory and the re-base record. In short the patch adds: the AnyTLS,
# TUIC and Naive protocols/transports, the Shadowsocks per-user cipher
# fallback, the per-account speed/IP limiter (common/speedlimit, driven by
# XRAY_SPEEDLIMIT_FILE), and two upstream-removal reversals this panel
# still depends on (common/singbridge, and the legacy `reverse` config
# staying buildable). This script produces that core, statically linked
# (CGO_ENABLED=0) so it runs on any Linux distro, and drops it, plus every
# geo file the routing editor can name, where the go:embed picks them up.
#
# Output layout (consumed by corebundle's //go:embed all:core):
#   corebundle/core/<goarch>/xray
#   corebundle/core/<goarch>/xray-legacy   the previous stable core (26.4.17,
#                                           the patched fork build; see the
#                                           legacy step at the bottom)
#   corebundle/core/geoip.dat   geosite.dat            (base pair)
#   corebundle/core/geo{ip,site}_{IR,RU}.dat           (unless GEO_LEAN=1)
#
# Usage:
#   build/core/build.sh [goarch...]        # default: amd64
#
# Source of truth is the pinned upstream release (XRAY_REF) cloned into a
# persistent cache, with vpn-ui-core.patch applied on top at build time.
#
# Env:
#   XRAY_SRC   path to a local Xray-core checkout (overrides the cache clone;
#              must already carry the patch set — see PORTING.md)
#   XRAY_REPO  upstream git URL for the cache clone (default: XTLS/Xray-core)
#   XRAY_REF   git ref for the cache clone          (default: v26.11.9)
#   GEO_ONLY=1 only refresh geo files, skip the core build
#   GEO_LEAN=1 embed ONLY geoip.dat + geosite.dat, dropping the ~118MB of country
#              files geo{ip,site}_{IR,RU}.dat. The panel then downloads whichever
#              one a routing rule needs, the first time it needs it.
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_ROOT="$REPO_ROOT/corebundle/core"

# shellcheck source=../lib/log.sh
source "$REPO_ROOT/build/lib/log.sh" 2>/dev/null || { step(){ echo "==> $*"; }; ok(){ echo "  - $*"; }; info(){ echo "  $*"; }; warn(){ echo "  ! $*" >&2; }; err(){ echo "  x $*" >&2; }; hr(){ :; }; }

XRAY_REPO="${XRAY_REPO:-https://github.com/XTLS/Xray-core}"
XRAY_REF="${XRAY_REF:-v26.11.9}"
CORE_PATCH="$REPO_ROOT/build/core/vpn-ui-core.patch"
ARCHES=("${@:-amd64}")

mkdir -p "$OUT_ROOT"

# --- base geo files (architecture-independent) ---------------------------------
# Same source the dashboard's "Update geofiles" uses (Loyalsoldier/v2ray-rules-dat),
# so the bundled fallback matches what a later dashboard update would fetch.
# Download one geo file ONLY when it changed. `-z <cached>` sends a conditional
# request (If-Modified-Since the cached file's mtime); the server answers 304 and
# no body when it's current, so we keep the cache and skip the ~14MB transfer. A
# fetch failure keeps the existing copy (geo is a runtime-updatable fallback).
# GEO_FORCE=1 always re-downloads.
_geo_one() {
    local url="$1" out="$2" tmp rc=0
    if [[ "${GEO_FORCE:-0}" != "1" && -s "$out" ]]; then
        tmp="$(mktemp)"
        curl -fsSL --retry 3 -z "$out" -o "$tmp" "$url" || rc=$?
        if [[ $rc -eq 0 && -s "$tmp" ]]; then
            mv "$tmp" "$out"; ok "$(basename "$out"): updated"
        elif [[ $rc -eq 0 ]]; then
            rm -f "$tmp"; info "$(basename "$out"): up to date (304) — skipped"
        else
            rm -f "$tmp"; warn "$(basename "$out"): check failed (rc=$rc) — keeping cached copy"
        fi
    else
        curl -fL --retry 3 -o "$out" "$url"; ok "$(basename "$out"): fetched"
    fi
}

# Every geo data file the panel's routing editor can name, and the complete set
# `corebundle` embeds. It is exactly the six the Basic Routing lists reference:
# `geoip:`/`geosite:` shorthands resolve to the Loyalsoldier pair, and the
# Iran/Russia entries are explicit `ext:geoip_IR.dat:ir` style references
# (web/html/xray.html settingsData). Keep this list in sync with
# `builtinGeofiles` in web/service/geofile.go, which is what the panel downloads
# from at runtime.
#
# All six are fetched and embedded by DEFAULT. The four country files add ~118MB
# (geosite_RU.dat alone is ~74MB) on top of the ~28MB base pair, which is a
# deliberate trade: the servers this panel runs on are frequently the ones that
# cannot reach GitHub at runtime, and a geo file the core cannot open is a fatal
# config parse error that takes every inbound down, not a degraded rule.
# GEO_LEAN=1 keeps only the base pair for a smaller binary; the panel then
# downloads a country file the first time a rule needs it (web/service/geofile.go).
GEO_BASE_FILES=(
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat|geoip.dat"
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat|geosite.dat"
)
GEO_COUNTRY_FILES=(
    "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat|geoip_IR.dat"
    "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat|geosite_IR.dat"
    "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat|geoip_RU.dat"
    "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat|geosite_RU.dat"
)

_geo_batch() {
    local entry url name
    for entry in "$@"; do
        url="${entry%%|*}"
        name="${entry#*|}"
        _geo_one "$url" "$OUT_ROOT/$name"
        _geo_stamp "$url" "$OUT_ROOT/$name"
    done
}

# Set the local file's mtime to the upstream Last-Modified, rather than leaving it
# at "whenever curl happened to write it".
#
# This is what makes the panel's own updater honest. The panel asks upstream
# `If-Modified-Since: <local mtime>`, and geo files reach a user pre-extracted from
# the binary, where the mtime would otherwise be the INSTALL time. Data built in
# March and installed in June would then look newer than every release in between,
# so the server answers 304, the panel reports "updated successfully", and the
# stale data stays. It never self-corrects either: GitHub's 304 carries an ETag but
# no Last-Modified, so there is nothing for the panel to re-stamp from.
_geo_stamp() {
    local url="$1" out="$2" lm
    [[ -e "$out" ]] || return 0
    lm="$(curl -fsSIL --retry 2 "$url" 2>/dev/null | grep -i '^last-modified:' | tail -1 | sed 's/^[Ll]ast-[Mm]odified:[[:space:]]*//' | tr -d '\r' || true)"
    if [[ -z "$lm" ]]; then
        warn "$(basename "$out"): upstream sent no Last-Modified; leaving mtime as-is"
        return 0
    fi
    if touch -d "$lm" "$out" 2>/dev/null; then
        ok "$(basename "$out"): dated $lm"
    else
        warn "$(basename "$out"): could not parse Last-Modified '$lm'; leaving mtime as-is"
    fi
}

# The embed drops file mtimes, so record them beside the data. corebundle reads
# this back and re-applies each date to the file it extracts, which is the whole
# point of _geo_stamp above.
write_geo_manifest() {
    local f name manifest="$OUT_ROOT/geo.stamp"
    : > "$manifest"
    for f in "$OUT_ROOT"/*.dat; do
        [[ -e "$f" ]] || continue
        name="$(basename "$f")"
        printf '%s\t%s\n' "$name" "$(stat -c %Y "$f")" >> "$manifest"
    done
    info "geo.stamp: $(wc -l < "$manifest") entries"
}

fetch_geo() {
    local entry name stale=()
    step "Checking geo files (conditional; GEO_FORCE=1 to force a refresh)"
    _geo_batch "${GEO_BASE_FILES[@]}"

    if [[ "${GEO_LEAN:-0}" == "1" ]]; then
        # Left behind by an earlier full build. They would still be embedded, so
        # remove them rather than let GEO_LEAN=1 quietly produce a ~118MB-fat binary.
        for entry in "${GEO_COUNTRY_FILES[@]}"; do
            name="${entry#*|}"
            if [[ -e "$OUT_ROOT/$name" ]]; then
                rm -f "$OUT_ROOT/$name"
                stale+=("$name")
            fi
        done
        if (( ${#stale[@]} )); then
            warn "GEO_LEAN=1: removed country geo files from a previous build: ${stale[*]}"
        fi
        info "GEO_LEAN=1: country geo files are NOT embedded; the panel downloads them on demand"
    else
        _geo_batch "${GEO_COUNTRY_FILES[@]}"
    fi

    # `|| true` on both: this script runs under `set -o pipefail`, so if the glob
    # matches nothing (a first run whose downloads all failed) the ls exits non-zero,
    # the pipeline inherits it, and the build dies here instead of at the real
    # failure. Same trap the submodule-status check documents above.
    write_geo_manifest
    info "geo: $(du -ch "$OUT_ROOT"/*.dat 2>/dev/null | tail -1 | awk '{print $1}' || true) across $(ls -1 "$OUT_ROOT"/*.dat 2>/dev/null | wc -l || true) file(s)"
    { ls -lh "$OUT_ROOT"/*.dat 2>/dev/null || true; } | awk '{print "    " $5, $9}'
}

# --- the pinned core -----------------------------------------------------------
prepare_src() {
    if [[ -n "${XRAY_SRC:-}" ]]; then
        # A caller-supplied checkout must already carry the patch set (the
        # speedlimit package is its canary); patching someone else's tree
        # behind their back is how patches get lost.
        if [[ ! -d "$XRAY_SRC/common/speedlimit" ]]; then
            warn "XRAY_SRC=$XRAY_SRC has no common/speedlimit — it does not look like a patched tree (see build/core/PORTING.md)" >&2
        fi
        echo "$XRAY_SRC"
        return
    fi
    # Clone into a PERSISTENT cache (default
    # outside the repo so it survives fresh checkouts too) so we clone ONCE, then
    # only `git fetch` to pick up updates on later runs — never re-clone every
    # build. Override the location with XRAY_CACHE.
    local cache="${XRAY_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/vpn-ui-build/Xray-core}"
    if [[ -d "$cache/.git" ]]; then
        info "reusing cached Xray-core clone ($cache); fetching updates" >&2
        git -C "$cache" remote set-url origin "$XRAY_REPO" >/dev/null 2>&1 || true
        if [[ -n "$XRAY_REF" ]]; then
            git -C "$cache" fetch --depth 1 origin "$XRAY_REF" >&2 2>&1 &&
                git -C "$cache" checkout -q FETCH_HEAD >&2 2>&1 || true
        else
            git -C "$cache" fetch --depth 1 origin >&2 2>&1 &&
                git -C "$cache" checkout -q FETCH_HEAD >&2 2>&1 || true
        fi
    else
        mkdir -p "$(dirname "$cache")"
        step "cloning Xray-core into cache $cache (first time only)" >&2
        if [[ -n "$XRAY_REF" ]]; then
            git clone --depth 1 --branch "$XRAY_REF" "$XRAY_REPO" "$cache" >&2
        else
            git clone --depth 1 "$XRAY_REPO" "$cache" >&2
        fi
    fi
    echo "$cache"
}

build_core() {
    local src
    src="$(prepare_src)"
    # The commit the source is at. If the cached xray was built from this same
    # commit, there is nothing to rebuild — skip the (slow) go build. Bump the
    # submodule/ref to trigger a rebuild, or set CORE_FORCE=1.
    local srccommit
    srccommit="$(git -C "$src" rev-parse HEAD 2>/dev/null || echo unknown)"
    # Apply the local patch set (idempotently) to the cache-clone source and
    # fold its hash into the build marker, so editing the patch forces a
    # rebuild. XRAY_SRC checkouts are the caller's responsibility (see
    # prepare_src). A tree that is neither pristine nor fully patched is a
    # hard error — silently building it would ship a half-patched core.
    local patchsha=""
    if [[ -z "${XRAY_SRC:-}" && -s "$CORE_PATCH" ]]; then
        patchsha="$(sha256sum "$CORE_PATCH" | awk '{print $1}')"
        if git -C "$src" apply --check "$CORE_PATCH" 2>/dev/null; then
            git -C "$src" apply "$CORE_PATCH" || { err "failed to apply $CORE_PATCH"; return 1; }
            info "applied vpn-ui-core.patch (${patchsha:0:12})"
        elif git -C "$src" apply --reverse --check "$CORE_PATCH" 2>/dev/null; then
            info "vpn-ui-core.patch already applied (${patchsha:0:12})"
        else
            err "core source $src is neither pristine $XRAY_REF nor fully patched — refusing to build a half-patched core"
            return 1
        fi
        srccommit="${srccommit}+${patchsha:0:12}"
    fi
    info "pinned Xray core source: $src @ ${srccommit:0:24}"
    for goarch in "${ARCHES[@]}"; do
        local outdir="$OUT_ROOT/$goarch"
        mkdir -p "$outdir"
        local marker="$outdir/.xray.commit"
        if [[ "${CORE_FORCE:-0}" != "1" && -x "$outdir/xray" && "$srccommit" != "unknown" \
              && "$(cat "$marker" 2>/dev/null)" == "$srccommit" ]]; then
            ok "core ($goarch) already built from ${srccommit:0:12} — skipping (CORE_FORCE=1 to rebuild)"
            continue
        fi
        step "go build xray ($goarch, CGO_ENABLED=0, static)"
        ( cd "$src" && \
          CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
          go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -v -o "$outdir/xray" ./main )
        chmod 0755 "$outdir/xray"
        echo "$srccommit" > "$marker"
        file "$outdir/xray" || true
        ok "core: $(ls -lh "$outdir/xray" | awk '{print $5, $9}')"
    done
}

# --- the legacy (previous stable) core -----------------------------------------
#
# The panel ships a SECOND core beside the pinned one: the previous stable
# build, so an operator can switch the panel server back to it from the
# `vpn-ui` menu if the new core misbehaves (see corebundle: the choice file
# and the versioned extractions). It must be the PATCHED 26.4.17 build the
# panel ran until the 26.11.9 re-base — the Sir-MmD fork at its pin — never
# stock v26.4.17, which lacks AnyTLS/TUIC/Naive and the speed limiter and
# would break every account using them.
#
# Provenance, strongest first:
#   1. a pinned artifact (XRAY_LEGACY_BIN, or the build cache at
#      ~/.cache/vpn-ui-build/legacy-core/xray-<ver>-<arch>) whose sha256
#      MUST equal the reference pin below — a mismatch is a hard failure;
#   2. a source build of the fork pin, used only when no artifact exists.
#      The reference binary was produced with an experimental toolchain
#      (its banner reads go1.26.5-X:nodwarf5), so a source build is the
#      same source but not the same bytes; the step says so loudly.
#
# The amd64 pin is the production binary itself, recovered from the Sweden
# node's xray-linux-amd64.bak-26.4.17 and matched byte-for-byte against
# two further independent copies (the local test panel's extracted core
# and the node test rig's) before being pinned here.
LEGACY_XRAY_VERSION="26.4.17"
LEGACY_XRAY_REF="bacaa47"
LEGACY_XRAY_REPO="https://github.com/Sir-MmD/Xray-core"
LEGACY_XRAY_SHA256_amd64="9d91c5870f69002b3be1ae50e601006d625a7bc115a30bf8eb8f34bcd1cee5ab"

legacy_sha256_for() {
    case "$1" in
        amd64) echo "$LEGACY_XRAY_SHA256_amd64" ;;
        *)     echo "" ;;
    esac
}

build_legacy_core() {
    local goarch outdir out pin marker src cache got
    for goarch in "${ARCHES[@]}"; do
        outdir="$OUT_ROOT/$goarch"
        out="$outdir/xray-legacy"
        marker="$outdir/.xray-legacy.sha256"
        pin="$(legacy_sha256_for "$goarch")"
        mkdir -p "$outdir"
        if [[ -x "$out" && -n "$pin" && "$(cat "$marker" 2>/dev/null)" == "$pin" ]]; then
            ok "legacy core ($goarch) already the pinned reference build — skipping"
            continue
        fi

        src=""
        if [[ -n "${XRAY_LEGACY_BIN:-}" && -f "${XRAY_LEGACY_BIN}" ]]; then
            src="$XRAY_LEGACY_BIN"
        else
            cache="${XDG_CACHE_HOME:-$HOME/.cache}/vpn-ui-build/legacy-core/xray-${LEGACY_XRAY_VERSION}-${goarch}"
            [[ -f "$cache" ]] && src="$cache"
        fi
        if [[ -n "$src" ]]; then
            got="$(sha256sum "$src" | awk '{print $1}')"
            if [[ -n "$pin" && "$got" != "$pin" ]]; then
                err "legacy core artifact $src hashes $got, not the pinned reference $pin — refusing to ship an unverified fallback core"
                return 1
            fi
            cp "$src" "$out"
            chmod 0755 "$out"
            echo "$got" > "$marker"
            ok "legacy core ($goarch): pinned artifact sha256 ${got:0:12}…"
            continue
        fi

        step "building legacy core ($goarch) from source: $LEGACY_XRAY_REPO @ $LEGACY_XRAY_REF"
        cache="${XDG_CACHE_HOME:-$HOME/.cache}/vpn-ui-build/Xray-core-legacy"
        if [[ ! -d "$cache/.git" ]]; then
            mkdir -p "$(dirname "$cache")"
            git clone "$LEGACY_XRAY_REPO" "$cache" >&2
        fi
        git -C "$cache" fetch --depth 1 origin "$LEGACY_XRAY_REF" >&2 2>&1 &&
            git -C "$cache" checkout -q FETCH_HEAD >&2 2>&1
        ( cd "$cache" && \
          CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
          go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$out" ./main )
        chmod 0755 "$out"
        got="$(sha256sum "$out" | awk '{print $1}')"
        echo "$got" > "$marker"
        if [[ -n "$pin" && "$got" != "$pin" ]]; then
            warn "legacy core ($goarch) built from source hashes ${got:0:12}…, not the pinned reference ${pin:0:12}…: same source (fork pin $LEGACY_XRAY_REF), different bytes — the reference was built with an experimental Go toolchain. Prefer the pinned artifact (XRAY_LEGACY_BIN) for byte-identical installs."
        fi
        ok "legacy core ($goarch): built from fork pin $LEGACY_XRAY_REF"
    done
}

fetch_geo
if [[ "${GEO_ONLY:-0}" != "1" ]]; then
    build_core
    build_legacy_core
fi
step "Done. Embed contents:"
ls -lhR "$OUT_ROOT"
