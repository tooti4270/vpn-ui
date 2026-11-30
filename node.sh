#!/usr/bin/env bash
#
# node.sh — one-line install of the vpn-ui node agent on a fresh server:
#
#   bash <(curl -Ls <release-base>/node.sh)
#
# Downloads the vpn-ui-node agent binary + the Xray core + its support files
# (geoip.dat / geosite.dat / speedlimits.json seed) + the auxiliary engine
# binaries (sing-box, mita, the TrustTunnel endpoint — the same pinned
# builds the panel extracts for itself, so a fresh node can serve every
# inbound family), generates the node token + self-signed cert (via
# `vpn-ui-node install`), writes a systemd unit, starts the agent, and
# prints the summary block to paste into the panel's Add Node form.
# Re-running it is safe: an existing node.json is left untouched (the
# token is NOT rotated) and status is printed instead.
#
# The engine binaries are best-effort: a release missing one (or a
# network that cannot reach it) leaves the node Xray-only — the agent
# reports in its status exactly which engines it carries, and the panel
# refuses auxiliary targets for the missing ones — rather than failing
# an install the core does not depend on.
#
# Overrides (environment):
#   VPNUI_NODE_BIN   path to a local vpn-ui-node binary to install
#   VPNUI_XRAY_BIN   path to a local Xray core binary to install
#   VPNUI_NODE_URL   full URL of the agent binary (skips the release base)
#   VPNUI_XRAY_URL   full URL of the Xray core binary
#   VPNUI_SINGBOX_BIN / VPNUI_SINGBOX_URL       the sing-box engine binary
#   VPNUI_LIBCRONET_BIN / VPNUI_LIBCRONET_URL   the Cronet library the
#                                               sing-box naive outbound
#                                               loads at runtime
#   VPNUI_MITA_BIN / VPNUI_MITA_URL             the mita (mieru) daemon
#   VPNUI_TRUSTTUNNEL_BIN / VPNUI_TRUSTTUNNEL_URL  the TrustTunnel endpoint
#   VPNUI_GEOIP_BIN  path to a local geoip.dat to install
#   VPNUI_GEOSITE_BIN path to a local geosite.dat to install
#   VPNUI_GEOIP_URL  full URL of geoip.dat (default: Loyalsoldier rules-dat,
#                    the same upstream the panel's geofile service uses)
#   VPNUI_GEOSITE_URL full URL of geosite.dat (same upstream)
#   VPNUI_NODE_PORT  agent API port (default 23889)
#
set -euo pipefail

# Release base the binaries are downloaded from when no local file or
# explicit URL is given. PLACEHOLDER: point this at the real release host
# before publishing the one-liner. The release assets are expected to carry
# BOTH binaries, named vpn-ui-node-linux-<arch> and xray-linux-<arch> — the
# core name mirrors the panel's own naming (xray.GetBinaryName():
# xray-<os>-<arch>; in the panel build the same core ships embedded via
# corebundle/core/<arch>/xray, produced by build/core/build.sh).
RELEASE_BASE="https://github.com/tooti4270/vpn-ui/releases/latest/download"

HOME_DIR="/opt/vpn-ui-node"
UNIT_FILE="/etc/systemd/system/vpn-ui-node.service"

[[ $EUID -eq 0 ]] || { echo "node.sh: must run as root" >&2; exit 1; }

case "$(uname -m)" in
  x86_64)        ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "node.sh: unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

# fetch <dest> <explicit-path-or-empty> <local-name> <url>
# Resolution order, for both binaries: an explicit local path wins, then a
# file sitting next to this script, then a download.
fetch() {
  local dest="$1" explicit="$2" local_name="$3" url="$4"
  local script_dir
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"
  if [[ -n "$explicit" ]]; then
    cp "$explicit" "$dest"
  elif [[ -f "$script_dir/$local_name" ]]; then
    cp "$script_dir/$local_name" "$dest"
  else
    echo "downloading $url"
    curl -fLsS -o "$dest" "$url"
  fi
  chmod +x "$dest"
}

mkdir -p "$HOME_DIR/bin"

fetch "$HOME_DIR/vpn-ui-node" "${VPNUI_NODE_BIN:-}" "vpn-ui-node" \
  "${VPNUI_NODE_URL:-$RELEASE_BASE/vpn-ui-node-linux-$ARCH}"
fetch "$HOME_DIR/bin/xray-linux-$ARCH" "${VPNUI_XRAY_BIN:-}" "xray-linux-$ARCH" \
  "${VPNUI_XRAY_URL:-$RELEASE_BASE/xray-linux-$ARCH}"

# Support files the core needs next to itself (same layout as the panel's
# bin/): the rendered config's geoip:private routing rule fails without the
# geo data, and the core's limiter hook stats speedlimits.json. Without
# these a fresh install looks fine until the first inbound is applied.
# Auxiliary engine binaries (fix section 3): the agent supervises these
# beside the core for the inbound families Xray does not serve. Their
# on-disk names match the panel's own (corebundle), so the same release
# assets serve both. Best-effort (see the header): a failed fetch warns
# and continues — the agent reports the engines it actually carries.
fetch_engine() {
  local dest="$1" explicit="$2" local_name="$3" url="$4" label="$5"
  if fetch "$dest" "$explicit" "$local_name" "$url"; then
    echo "installed $label"
  else
    echo "WARNING: could not install $label — this node will not serve its inbounds until $dest exists" >&2
  fi
}
# fetch() exits non-zero on a failed download under `set -e` only when
# called plainly; inside the if-condition it reports instead.
fetch_engine "$HOME_DIR/bin/sing-box-linux-$ARCH" "${VPNUI_SINGBOX_BIN:-}" "sing-box-linux-$ARCH" \
  "${VPNUI_SINGBOX_URL:-$RELEASE_BASE/sing-box-linux-$ARCH}" "the sing-box engine"
# The sing-box engine is a with_purego build: its naive outbound dlopens
# libcronet.so from the engine's own directory at runtime, so the library
# must land beside the engine under exactly this name. Best-effort like
# the engines above: without it only naive inbounds are affected.
fetch_engine "$HOME_DIR/bin/libcronet.so" "${VPNUI_LIBCRONET_BIN:-}" "libcronet-linux-$ARCH" \
  "${VPNUI_LIBCRONET_URL:-$RELEASE_BASE/libcronet-linux-$ARCH}" "the Cronet library (sing-box naive)"
fetch_engine "$HOME_DIR/bin/mita-linux-$ARCH" "${VPNUI_MITA_BIN:-}" "mita-linux-$ARCH" \
  "${VPNUI_MITA_URL:-$RELEASE_BASE/mita-linux-$ARCH}" "the mita (mieru) daemon"
fetch_engine "$HOME_DIR/bin/trusttunnel-endpoint-linux-$ARCH" "${VPNUI_TRUSTTUNNEL_BIN:-}" "trusttunnel-endpoint-linux-$ARCH" \
  "${VPNUI_TRUSTTUNNEL_URL:-$RELEASE_BASE/trusttunnel-endpoint-linux-$ARCH}" "the TrustTunnel endpoint"

fetch "$HOME_DIR/bin/geoip.dat" "${VPNUI_GEOIP_BIN:-}" "geoip.dat" \
  "${VPNUI_GEOIP_URL:-https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat}"
fetch "$HOME_DIR/bin/geosite.dat" "${VPNUI_GEOSITE_BIN:-}" "geosite.dat" \
  "${VPNUI_GEOSITE_URL:-https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat}"
if [[ ! -f "$HOME_DIR/bin/speedlimits.json" ]]; then
  printf '%s\n' '{"users": []}' > "$HOME_DIR/bin/speedlimits.json"
fi

# Install (token + cert + node.json) only on first install. If node.json
# already exists this node already has an identity the panel knows; rotating
# the token here would silently break the panel's connection, so print
# status instead. `vpn-ui-node token reset` is the deliberate way to rotate.
if [[ -f "$HOME_DIR/node.json" ]]; then
  echo "node already installed — keeping the existing token. Current status:"
  VPNUI_NODE_HOME="$HOME_DIR" "$HOME_DIR/vpn-ui-node" status
else
  VPNUI_NODE_HOME="$HOME_DIR" "$HOME_DIR/vpn-ui-node" install --port "${VPNUI_NODE_PORT:-23889}"
fi

cat > "$UNIT_FILE" <<EOF
[Unit]
Description=vpn-ui node agent
After=network.target

[Service]
ExecStart=$HOME_DIR/vpn-ui-node serve
Restart=on-failure
Environment=VPNUI_NODE_HOME=$HOME_DIR

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now vpn-ui-node

echo
echo "Firewall reminder: the agent port (${VPNUI_NODE_PORT:-23889}) must be reachable from the panel."
echo "Restrict it to the panel's IP where possible (e.g. in your firewall / security group) — the token + pinned cert are the real gate, IP allowlisting is defence in depth."
