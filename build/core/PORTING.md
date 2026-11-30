# The bundled Xray core: upstream + patch set

The panel no longer bundles the Sir-MmD/Xray-core fork. It bundles
**upstream XTLS/Xray-core v26.11.9** with the local patch set in
`vpn-ui-core.patch` (same directory), applied at build time by
`build/core/build.sh` — the same pattern `build/singbox/` uses for its
clashapi patch. To move to a newer upstream release, re-base the patch
(see "Re-basing" below), bump `XRAY_REF` in `build/core/build.sh`, and
re-run the whole live battery before deploying.

## Why there is a patch set at all (inventory, measured)

The fork's tree was diffed against its own upstream base (v26.4.17): the
delta is 59 files, almost all of it new packages. Every item below was
then verified behaviourally — minimal configs were run with
`xray run -test` against three binaries: stock v26.4.17, stock v26.11.9,
and the ported build. Only the ported build accepts all six:

| config surface                                   | stock 26.4.17 | stock 26.11.9 | ported |
|--------------------------------------------------|---------------|---------------|--------|
| MASQUE inbound (upstream since v26.9.30)         | reject        | accept        | accept |
| AnyTLS inbound (fork addition)                   | reject        | reject        | accept |
| TUIC inbound (fork addition)                     | reject        | reject        | accept |
| Naive inbound (fork addition)                    | reject        | reject        | accept |
| Shadowsocks user without a per-user cipher       | reject        | reject        | accept |
| legacy `reverse` (bridge/portal) config          | accept        | reject¹       | accept |

¹ Upstream commit cd4d0baa (in v26.4.25) makes `Config.Build()` return a
"feature removed" error when a `reverse` section is present. The
`app/reverse` package itself was *not* removed — it is still shipped and
registered in v26.11.9 — so the compat patch is the deletion of that one
error line in `infra/conf/xray.go`. The panel exposes reverse in its Xray
settings UI (`web/html/settings/xray/reverse.html`), so dropping it was
not an option.

## What the patch contains

1. **The Sir-MmD set, re-based** (from fork pin `bacaa47`, the fork's only
   commit): `proxy/anytls` (+ `common/singbridge`, see 2), `proxy/tuic`,
   `proxy/naive`, `transport/internet/tuic`, `transport/internet/naive`,
   their `infra/conf` glue and distro registrations, the Shadowsocks
   per-user cipher fallback (`infra/conf/shadowsocks.go`: an empty
   per-user cipher inherits the server cipher instead of failing with
   "unsupported cipher method"), and the per-account speed/IP limiter —
   `common/speedlimit` plus its hooks in `app/dispatcher` — driven by the
   `XRAY_SPEEDLIMIT_FILE` environment variable the panel sets when it
   launches the core (`xray/process.go`). One extra dependency:
   `github.com/anytls/sing-anytls`.
2. **Upstream-removal reversals**: `common/singbridge` restored verbatim
   from v26.4.17 (upstream deleted it; AnyTLS imports it), and the
   `reverse` error line removed (above).
3. **API adaptations** (upstream internals moved between 26.4.17 and
   26.11.9; behaviour preserved):
   - `common/errors`: the `AtDebug/AtInfo/AtWarning/AtError` severity
     annotations restored (upstream removed the severity field; the
     fork's AnyTLS code annotates with it; nothing upstream reads it).
   - finalmask rework: `MemoryStreamConfig.UdpmaskManager/TcpmaskManager`
     and `internet.PacketConnWrapper` are gone. The TUIC/Naive transports
     now use `MemoryStreamConfig.FinalMask` (`ListenPacket` / `Listen` /
     `DialUDP`, always returning `common/net.PacketConnWrapper`) — the
     same pattern upstream's own hysteria transport uses.
   - `QuicParams.UdpHop` is gone (UDP hop is a finalmask now); the Naive
     default `QuicParams` literal no longer sets it.
   - `congestion.UseBrutal` gained a `disableLossCompensation` argument;
     the Naive call sites pass `quicParams.BrutalDisableLossCompensation`,
     exactly as upstream's hysteria call sites do.

## Re-basing onto a newer upstream

1. In a scratch clone of XTLS/Xray-core: create a branch at the OLD pinned
   tag, commit the pristine patch-set state (or reuse the previous port
   branch), then cherry-pick that commit onto the NEW tag and resolve —
   conflicts are expected only in `go.mod`/`go.sum` (take the new tag's,
   re-add `sing-anytls`, `go mod tidy`), `infra/conf/shadowsocks.go`,
   `infra/conf/transport_internet.go`, `infra/conf/xray.go` (all union
   merges), plus whatever internals moved this time.
2. Re-check the removal reversals still hold (does the new tag still ship
   `app/reverse`? does the error line still exist? is `common/singbridge`
   still absent?).
3. Export `git diff <newtag> <portbranch>` over `vpn-ui-core.patch`,
   bump `XRAY_REF`, build, and re-run: the six config probes above, the
   core unit tests for the touched packages, the panel suite, and the
   full live battery (every protocol family with a real client).

## The legacy core bundle (the menu's core switch)

The panel also bundles the core this document replaced — the patched
fork build on v26.4.17 — as `corebundle/core/<arch>/xray-legacy`, so an
operator can switch the panel server back to it from the `vpn-ui`
terminal menu ("Switch Xray Core", `vpn-ui-amd64 core switch`) if the
new core misbehaves. `build/core/build.sh` produces it in its legacy
step: a sha256-pinned artifact when one is available (the amd64 pin is
the production binary itself, recovered from a node's
`xray-linux-amd64.bak-26.4.17` and matched against two further copies),
otherwise a source build of the fork pin `bacaa47` — same source, but
not byte-identical, because the reference was built with an
experimental Go toolchain (go1.26.5-X:nodwarf5).

Two consequences are wired into the panel, both capability-based (the
active binary's own `version` output at startup, never a setting):

- While the legacy core is active, the LOCAL render and the local
  subscription entries leave MASQUE inbounds out — that core answers a
  masque config with "unknown transport protocol: masque" and refuses
  the whole config. The rows stay in the database and resume on the
  new core. Node renders are decided by each node's own capability
  and are never affected by the local switch.
- The switch is the panel server's only: nodes keep the core their
  agent was installed with.

When the next re-base lands, the legacy bundle should move to THIS
build (26.11.9 + patch set): rebuild it through the normal core step,
pin its sha256 in the legacy step, and move both version constants in
`corebundle` and the menu's labels with it.

Known deprecation: upstream v26.11.9 deprecates Freedom `noises` in
favour of `noise` under `streamSettings.finalmask.udp` ("will be
removed soon"). The panel's default template still emits `noises`;
v26.11.9 accepts it with a warning and the feature works, but the
re-base that crosses the removal release must first move the panel's
noise rendering to the finalmask shape. (`TestWgcXrayConfig`'s output
check was narrowed accordingly — it had treated the `common/errors`
log-source name in that warning as a failure.)

Known test note: `proxy/naive`'s `TestNaiveH2OverNaiveTransportTLS`,
`TestNaiveOutboundH3` and `TestPanelOutboundShapes` fail in
network-restricted sandboxes (no real UDP) — they fail identically on
the pristine fork tree in the same environment, so they are not port
regressions; Naive is proven by the live battery instead.
