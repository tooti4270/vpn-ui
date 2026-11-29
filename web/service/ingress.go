package service

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// Ingress (inbound phase 2.2): SNI/ALPN/path multiplexing on ONE port,
// terminate-mode, built on Xray's own VLESS fallbacks — the same
// mechanism the panel has always exposed as hand-edited fallback JSON on
// VLESS/Trojan inbounds, here made managed:
//
//   - An ENTRY is an ordinary VLESS inbound (its own clients included)
//     whose row is marked Inbound.IsIngress. Its stream is REALITY or
//     TLS, so the core terminates the outer layer and can see the SNI,
//     the negotiated ALPN and the inner stream's first bytes.
//   - Its IngressRoute rows generate settings.fallbacks at RENDER time
//     (applyIngressFallbacks, called from the one shared render pipeline,
//     XrayService.appendNativeInboundConfigs), so the panel-local core
//     and every node render carry them identically — which is also why
//     ingress works on nodes with no extra daemon (phase 2.3: the
//     node-side variant of this same feature; see ingress_node_test.go).
//   - Each route's dest is 127.0.0.1:<target port>: the target inbound
//     keeps listening on its own port (direct traffic still works) and
//     additionally receives the entry's terminated stream on loopback.
//     What the target receives is the post-termination inner stream —
//     verified against the bundled core (Xray 26.11.9): for a TLS entry
//     the fallback dest sees the decrypted bytes, so targets are plain
//     (security none) inbounds, exactly like classic 3x-ui fallback
//     setups. For a REALITY entry, non-REALITY probes never reach the
//     fallbacks at all: REALITY hands them to its own dest (the real
//     camouflage site), and the fallbacks route the streams of clients
//     that DID pass REALITY using the serverName they presented.
//   - The LAST fallback carries no matchers and is the default route:
//     127.0.0.1:DecoyPort, the panel's own tiny static decoy listener
//     (below), so unmatched traffic is answered by a plausible static
//     page instead of a refusal. On a node the same loopback port is
//     served by the node agent (cmd/vpn-ui-node/decoy.go mirrors the
//     port and the page — that pair is this file's contract with it).
//
// Why not point the default dest at the panel's own web server instead?
// Its responses are a login page and API JSON for a piece of software
// whose name and version are exactly what a decoy must not disclose —
// a fingerprint, not a website. A dedicated two-hundred-word static
// page is both safer and more plausible.
//
// Generated routes WIN over hand-edited fallbacks: on a marked entry the
// renderer replaces settings.fallbacks wholesale, and the UI labels the
// entry ingress-managed so the stored JSON is never a surprise. On an
// UNMARKED inbound nothing here runs and the rendered config is
// byte-identical to before this feature existed.

// DecoyPort is the loopback port of the ingress default-route decoy.
// Fixed (not a setting) on purpose: rendered configs on the panel AND on
// every node name it, so it must be one number everywhere, chosen in a
// range the panel does not otherwise hand out. The panel process serves
// it locally; the node agent serves the same port on each node.
const DecoyPort = 18099

// IngressService owns the CRUD + validation for model.IngressRoute and
// the entry marking. Authorization is NOT done here: the controller
// gates every ingress route with the same permission + inbound-access
// middleware as inbound update (the InboundHostService contract).
type IngressService struct{}

// NormalizeIngressRoute folds a submitted route onto the stored
// vocabulary: match type lower-cased onto sni/alpn/path (anything else
// reads as sni), value trimmed.
func NormalizeIngressRoute(r *model.IngressRoute) {
	if r == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(r.MatchType)) {
	case "alpn":
		r.MatchType = "alpn"
	case "path":
		r.MatchType = "path"
	default:
		r.MatchType = "sni"
	}
	r.Value = strings.TrimSpace(r.Value)
	if r.SortOrder < 0 {
		r.SortOrder = 0
	}
}

// validateRouteTarget is the same-host rule: entry and target must be
// two different inbounds on the SAME host scope, because the generated
// fallback dest is a loopback address — a cross-host target would
// silently aim the entry's traffic at whatever happens to listen on
// that port on the ENTRY's host. With multi-node targets (phase 2.1)
// the rule is set inclusion: the target must run on EVERY server the
// entry runs on, or some node's entry would fall back to a port
// nothing listens on there. For single-target inbounds that is exactly
// the old primary-equality rule.
func validateRouteTarget(entry, target *model.Inbound) error {
	if target.Id == entry.Id {
		return errors.New("ingress: a route cannot target its own entry inbound")
	}
	var isvc InboundService
	targetSet := isvc.TargetsOf(target)
	for _, server := range isvc.TargetsOf(entry) {
		if !targetsContain(targetSet, server) {
			return errors.New("ingress: route target must run on every server the entry inbound runs on")
		}
	}
	return nil
}

// validateRoute checks a route against its entry: entry exists, match
// value present, target exists and passes the same-host rule.
func (s *IngressService) validateRoute(route *model.IngressRoute) (*model.Inbound, error) {
	if route == nil || route.EntryInboundId <= 0 {
		return nil, errors.New("ingress: entry inbound id is required")
	}
	if strings.TrimSpace(route.Value) == "" {
		return nil, errors.New("ingress: match value is required")
	}
	if route.TargetInboundId <= 0 {
		return nil, errors.New("ingress: target inbound is required")
	}
	var isvc InboundService
	entry, err := isvc.GetInbound(route.EntryInboundId)
	if err != nil {
		return nil, err
	}
	target, err := isvc.GetInbound(route.TargetInboundId)
	if err != nil {
		return nil, err
	}
	if err := validateRouteTarget(entry, target); err != nil {
		return nil, err
	}
	return entry, nil
}

// GetRoutes returns every route of an entry (enabled or not) in render
// order: SortOrder, then id so equal orders stay stable.
func (s *IngressService) GetRoutes(entryInboundId int) ([]*model.IngressRoute, error) {
	var routes []*model.IngressRoute
	err := database.GetDB().Model(model.IngressRoute{}).
		Where("entry_inbound_id = ?", entryInboundId).
		Order("sort_order ASC, id ASC").Find(&routes).Error
	return routes, err
}

// GetEnabledRoutes is the render view: enabled routes only, same order.
func (s *IngressService) GetEnabledRoutes(entryInboundId int) ([]*model.IngressRoute, error) {
	var routes []*model.IngressRoute
	err := database.GetDB().Model(model.IngressRoute{}).
		Where("entry_inbound_id = ? AND enable = ?", entryInboundId, true).
		Order("sort_order ASC, id ASC").Find(&routes).Error
	return routes, err
}

func (s *IngressService) GetRoute(id int) (*model.IngressRoute, error) {
	route := &model.IngressRoute{}
	err := database.GetDB().Model(model.IngressRoute{}).First(route, id).Error
	return route, err
}

// AddRoute creates a route on an existing entry inbound.
func (s *IngressService) AddRoute(route *model.IngressRoute) (*model.IngressRoute, error) {
	NormalizeIngressRoute(route)
	if _, err := s.validateRoute(route); err != nil {
		return nil, err
	}
	route.Id = 0
	// The Enable gorm-default trap (see InboundHostService.AddHost):
	// capture before Create, force a submitted false through after.
	wantEnable := route.Enable
	if err := database.GetDB().Create(route).Error; err != nil {
		return nil, err
	}
	if !wantEnable {
		route.Enable = false
		if err := database.GetDB().Model(model.IngressRoute{}).Where("id = ?", route.Id).
			Update("enable", false).Error; err != nil {
			return nil, err
		}
	}
	return route, nil
}

// UpdateRoute rewrites the route named by route.Id, refusing to move it
// to a different entry than the one it already belongs to (the route's
// :id entry is authoritative, as with hosts).
func (s *IngressService) UpdateRoute(route *model.IngressRoute) (*model.IngressRoute, error) {
	if route == nil || route.Id <= 0 {
		return nil, errors.New("ingress: route id is required")
	}
	stored, err := s.GetRoute(route.Id)
	if err != nil {
		return nil, err
	}
	route.EntryInboundId = stored.EntryInboundId
	NormalizeIngressRoute(route)
	if _, err := s.validateRoute(route); err != nil {
		return nil, err
	}
	*stored = *route
	if err := database.GetDB().Save(stored).Error; err != nil {
		return nil, err
	}
	return s.GetRoute(route.Id)
}

// DelRoute deletes one route, scoped to its entry so a mismatched pair
// is a not-found rather than a cross-entry delete.
func (s *IngressService) DelRoute(entryInboundId, routeId int) error {
	res := database.GetDB().Where("id = ? AND entry_inbound_id = ?", routeId, entryInboundId).
		Delete(&model.IngressRoute{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return errors.New("ingress: route not found")
	}
	return nil
}

// SetEntry marks or unmarks an inbound as an ingress entry. Marking is
// restricted to VLESS: fallbacks are a VLESS/Trojan settings key, and the
// entry contract (own clients + generated fallbacks + REALITY/TLS
// stream) is specified and tested for VLESS; a Trojan entry can be added
// later without a model change if it is ever wanted. Unmarking keeps the
// routes (they simply stop rendering), so re-marking restores them.
func (s *IngressService) SetEntry(inboundId int, on bool) (*model.Inbound, error) {
	var isvc InboundService
	inbound, err := isvc.GetInbound(inboundId)
	if err != nil {
		return nil, err
	}
	if on && inbound.Protocol != model.VLESS {
		return nil, errors.New("ingress: only a VLESS inbound can be an ingress entry")
	}
	if err := database.GetDB().Model(model.Inbound{}).Where("id = ?", inboundId).
		Update("is_ingress", on).Error; err != nil {
		return nil, err
	}
	inbound.IsIngress = on
	return inbound, nil
}

// IngressFallbacks builds the generated settings.fallbacks array for one
// entry: one object per enabled route, in route order, then the default
// (matcher-less) fallback to the decoy LAST — Xray tries fallbacks in
// order and the matcher-less one catches everything, so anything after
// it would be dead. dest is "127.0.0.1:<port>" (a bare port number is
// also accepted by the core, but the explicit loopback form documents
// that the target is THIS host) and xver is 0: with xver 1 the dest
// first receives a PROXY-protocol header, which is right for a
// PROXY-aware web server but garbage to the plain inbounds and the plain
// HTTP decoy that are this feature's dests (verified against the bundled
// core: xver 0 delivers the terminated stream untouched).
//
// A route whose target has been deleted since the route was written is
// SKIPPED with a log line rather than rendered at a stale port: one
// dangling route must not take the whole entry (or, via a refused
// config, the whole core) down.
func IngressFallbacks(routes []*model.IngressRoute, targetPort func(inboundId int) (int, bool)) []any {
	out := make([]any, 0, len(routes)+1)
	for _, r := range routes {
		if r == nil || !r.Enable {
			continue
		}
		port, ok := targetPort(r.TargetInboundId)
		if !ok || port <= 0 {
			logger.Warningf("ingress: route %d targets missing inbound %d, skipped", r.Id, r.TargetInboundId)
			continue
		}
		fb := map[string]any{
			"dest": fmt.Sprintf("127.0.0.1:%d", port),
			"xver": 0,
		}
		switch r.MatchType {
		case "alpn":
			fb["alpn"] = r.Value
		case "path":
			fb["path"] = r.Value
		default: // "sni"
			fb["name"] = r.Value
		}
		out = append(out, fb)
	}
	out = append(out, map[string]any{
		"dest": fmt.Sprintf("127.0.0.1:%d", DecoyPort),
		"xver": 0,
	})
	return out
}

// applyIngressFallbacks rewrites settings["fallbacks"] for every marked
// entry in a batch being rendered, replacing whatever fallbacks were
// stored (generated routes win — see the file comment). It is called
// from appendNativeInboundConfigs, the ONE render pipeline shared by
// the local core and every node, with the batch scoped by the caller
// (local inbounds for the panel, the node's own for a node), so target
// ports are resolved within the same batch: a route can only ever point
// at an inbound rendered alongside its entry, which is exactly the
// same-host rule the service enforces at write time.
//
// Best-effort by design: a failed route read leaves the entry's stored
// settings untouched rather than failing the whole render — the same
// contract as FillHostCounts — because this runs inside config builds
// for the entire core.
//
// Returns the entries whose settings it rewrote, so the caller can
// re-marshal exactly those (and no others: an unmarked inbound's
// rendered settings must stay byte-identical to before this feature).
func applyIngressFallbacks(inbounds []*model.Inbound, settingsByInbound map[*model.Inbound]map[string]any) []*model.Inbound {
	var entries []*model.Inbound
	ports := map[int]int{}
	for _, ib := range inbounds {
		if ib == nil {
			continue
		}
		ports[ib.Id] = ib.Port
		if ib.IsIngress {
			entries = append(entries, ib)
		}
	}
	if len(entries) == 0 {
		return nil
	}
	var svc IngressService
	var rewritten []*model.Inbound
	for _, entry := range entries {
		settings := settingsByInbound[entry]
		if settings == nil {
			continue
		}
		routes, err := svc.GetEnabledRoutes(entry.Id)
		if err != nil {
			logger.Warningf("ingress: could not read routes for entry %d: %v", entry.Id, err)
			continue
		}
		settings["fallbacks"] = IngressFallbacks(routes, func(id int) (int, bool) {
			p, ok := ports[id]
			return p, ok
		})
		rewritten = append(rewritten, entry)
	}
	return rewritten
}

// --- The decoy ----------------------------------------------------------------

// decoyPage is the whole website the decoy serves: a generic static
// "site under maintenance" page with no panel fingerprints — no product
// name, no version, nothing that ties it to this software. It is served
// for every path and method; a probe that fell through every route sees
// a boring page, which is the point. The node agent serves a copy of
// this same page on nodes (the strings are kept in sync by hand; the
// page is deliberately frozen so the copies cannot drift in behaviour).
const decoyPage = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Welcome</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;background:#f7f7f5;color:#333}
main{max-width:640px;margin:18vh auto 0;padding:0 24px;text-align:center}
h1{font-size:28px;font-weight:600}
p{line-height:1.6;color:#666}
</style>
</head>
<body>
<main>
<h1>Welcome</h1>
<p>This site is temporarily unavailable while we carry out scheduled maintenance. Please check back soon.</p>
</main>
</body>
</html>
`

// DecoyHandler serves the static decoy page for every request. Exported
// so the handler itself is unit-testable without opening the port.
func DecoyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(decoyPage))
	})
}

var decoyOnce sync.Once

// StartDecoyListener starts the panel-local decoy on 127.0.0.1:DecoyPort
// (loopback ONLY — the page is a fallback dest, never a public site).
// Non-fatal: a port clash costs the default route its page, never the
// panel its boot (the control-socket precedent in main.go). Idempotent
// via sync.Once so tests and re-entry cannot double-bind.
func StartDecoyListener() {
	decoyOnce.Do(func() {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", DecoyPort))
		if err != nil {
			logger.Warningf("ingress decoy unavailable on 127.0.0.1:%d: %v", DecoyPort, err)
			return
		}
		logger.Infof("ingress decoy listening on 127.0.0.1:%d", DecoyPort)
		go func() {
			_ = http.Serve(ln, DecoyHandler())
		}()
	})
}

// SortedRoutes is a small helper for tests and callers that hold routes
// out of the DB: render order is SortOrder, then Id.
func SortedRoutes(routes []*model.IngressRoute) []*model.IngressRoute {
	out := make([]*model.IngressRoute, len(routes))
	copy(out, routes)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].SortOrder != out[j].SortOrder {
			return out[i].SortOrder < out[j].SortOrder
		}
		return out[i].Id < out[j].Id
	})
	return out
}
