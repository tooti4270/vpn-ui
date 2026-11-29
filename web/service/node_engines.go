package service

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm/clause"
)

// Auxiliary engines on nodes (fix section 3).
//
// The auxiliary families — the sing-box engine (QUIC/HTTP transports,
// shadowtls, snell, gecko Hysteria2), mita (mieru) and the TrustTunnel
// endpoint — used to run only inside the panel server, and the save
// validator refused node targets for them. Since section 3 the node
// agent (1.2.0+) supervises the same engines beside its Xray core: the
// panel renders the node's complete auxiliary state with the SAME
// renderers that build its own engines' inputs (RenderSingboxConfig,
// RenderMieruConfig, RenderTrustTunnelConfigs) and pushes it as one
// document; the agent applies it, and the traffic channel carries the
// engines' counters back into the same fold as the core's.
//
// This file holds the panel half of that contract: the capability gate
// the save validator consults, the per-node renders, and the resolved
// limits document the agent's enforcers run (section 2's limits,
// computed here, enforced there).

// Engine names, as the agent reports them in its status and as the
// capability gate spells them.
const (
	engineSingbox     = "singbox"
	engineMieru       = "mieru"
	engineTrustTunnel = "trusttunnel"
)

// minAuxAgentVersion is the agent release that supervises the
// auxiliary engines. Capability is VERSIONED on purpose: an older
// agent does not have the endpoints at all, so the gate below — not a
// failed push — is where an auxiliary target on an old node stops.
const minAuxAgentVersion = "1.2.0"

// agentVersionAtLeast compares dotted numeric version strings
// ("1.2.0" >= "1.2.0"). An empty or unparseable version is older than
// everything: a node that has never checked in has reported nothing
// the gate may rely on.
func agentVersionAtLeast(v, want string) bool {
	parse := func(s string) []int {
		parts := strings.Split(strings.TrimSpace(s), ".")
		out := make([]int, len(parts))
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil
			}
			out[i] = n
		}
		return out
	}
	a, b := parse(v), parse(want)
	if a == nil || b == nil {
		return false
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return true
}

// nodeEnginesList splits a node row's cached Engines cache value.
func nodeEnginesList(node *model.Node) []string {
	if node == nil || strings.TrimSpace(node.Engines) == "" {
		return nil
	}
	parts := strings.Split(node.Engines, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// checkNodeAuxCapability is the save-time gate for one auxiliary
// target: the node must run a current agent AND actually carry the
// engine's binary (its status reports the set). Every failure names
// the node and the remedy — an operator who aimed an inbound at an
// incapable node gets a sentence, not a silently dropped inbound.
func checkNodeAuxCapability(nodeId int, engine string) error {
	db := database.GetDB()
	if db == nil {
		return common.NewError("node capability check unavailable (no database)")
	}
	node := &model.Node{}
	if err := db.Model(model.Node{}).First(node, nodeId).Error; err != nil {
		return common.NewErrorf("target node %d does not exist", nodeId)
	}
	if !agentVersionAtLeast(node.Version, minAuxAgentVersion) {
		if strings.TrimSpace(node.Version) == "" {
			return common.NewErrorf(
				"node %q has not reported an agent version yet — wait for it to check in with agent %s or newer (or update its agent), or remove it from the targets",
				node.Name, minAuxAgentVersion)
		}
		return common.NewErrorf(
			"node %q runs agent %s, which cannot serve %s inbounds — update the node agent to %s or newer, or remove it from the targets",
			node.Name, node.Version, engine, minAuxAgentVersion)
	}
	for _, e := range nodeEnginesList(node) {
		if e == engine {
			return nil
		}
	}
	return common.NewErrorf(
		"node %q does not carry the %s engine — re-run node.sh on it so the engine binaries install (or copy them into its bin/), wait for it to check in, or remove it from the targets",
		node.Name, engine)
}

// auxEngineForInbound names the engine an auxiliary inbound needs on
// each of its targets, or "" when the inbound is not auxiliary at all.
func auxEngineForInbound(inbound *model.Inbound) string {
	switch {
	case inbound == nil:
		return ""
	case inbound.Protocol == model.Mieru:
		return engineMieru
	case inbound.Protocol == model.TrustTunnel:
		return engineTrustTunnel
	case IsSidecarShaped(inbound):
		return engineSingbox
	}
	return ""
}

// --- wire documents (the agent's contract, mirrored in cmd/vpn-ui-node) -----

// agentEnginesDoc is the node's complete auxiliary state as pushed to
// POST /node/v1/engines.
type agentEnginesDoc struct {
	Singbox     *agentSingboxDoc `json:"singbox,omitempty"`
	Mieru       *agentDaemonDoc  `json:"mieru,omitempty"`
	TrustTunnel *agentDaemonDoc  `json:"trusttunnel,omitempty"`
}

type agentSingboxDoc struct {
	Config json.RawMessage   `json:"config,omitempty"`
	Files  map[string]string `json:"files,omitempty"`
}

type agentDaemonDoc struct {
	Inbounds []agentDaemonInbound `json:"inbounds"`
}

type agentDaemonInbound struct {
	Id     int               `json:"id"`
	Config json.RawMessage   `json:"config,omitempty"`
	Files  map[string]string `json:"files,omitempty"`
}

// agentEnginesResult mirrors the reply of POST /node/v1/engines.
type agentEnginesResult struct {
	Singbox     bool `json:"singboxApplied"`
	Mieru       bool `json:"mieruApplied"`
	TrustTunnel bool `json:"trusttunnelApplied"`
}

// agentAuxLimitsDoc is the node's resolved auxiliary limits, pushed to
// POST /node/v1/auxlimits: per-inbound IP caps for the sing-box family
// (the agent's worker enforces them against its own Clash view) and
// per-port speed shapes for all three families (the agent shapes with
// tc, the panel plan mirrored). Policy is resolved HERE — the same
// resolveIPLimit / inboundSpeedLimitRates the local enforcers use —
// so a cap means the same thing on a node as on this server.
type agentAuxLimitsDoc struct {
	IPCaps []agentAuxIPCapInbound `json:"ipCaps"`
	Shapes []portShape            `json:"shapes"`
}

type agentAuxIPCapInbound struct {
	Tag      string                    `json:"tag"`
	ConnTags []string                  `json:"connTags"`
	Caps     map[string]sidecarIPCap   `json:"caps"`
}

// --- per-node auxiliary sets --------------------------------------------------

// nodeAuxSets loads one node's auxiliary inbounds by family, with
// their clients: the sing-box set (IsSidecarInbound), the mieru set
// and the trusttunnel set, each restricted to inbounds targeting THIS
// node. An over-data-limit node gets empty sets — its engines stop
// serving anyone, exactly as its Xray render goes empty.
func (s *NodeService) nodeAuxSets(node *model.Node) (
	singboxSet []*model.Inbound, mieruSet []*model.Inbound, ttSet []*model.Inbound,
	clientsBy map[int][]model.Client, enableByEmail map[string]bool, err error,
) {
	clientsBy = map[int][]model.Client{}
	var inboundSvc InboundService
	all, err := inboundSvc.GetAllInbounds()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	enableByEmail, err = inboundSvc.EnableStateByEmail()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if nodeOverDataLimit(node) {
		return nil, nil, nil, clientsBy, enableByEmail, nil
	}
	targetsByInbound, terr := loadAllInboundTargets(database.GetDB())
	if terr != nil {
		return nil, nil, nil, nil, nil, terr
	}
	for _, ib := range all {
		if !targetsContain(targetsOfInbound(targetsByInbound, ib), node.Id) {
			continue
		}
		switch {
		case IsSidecarInbound(ib):
			singboxSet = append(singboxSet, ib)
		case IsMieruInbound(ib):
			mieruSet = append(mieruSet, ib)
		case IsTrustTunnelInbound(ib):
			ttSet = append(ttSet, ib)
		default:
			continue
		}
		clients, cerr := inboundSvc.GetClients(ib)
		if cerr != nil {
			return nil, nil, nil, nil, nil, cerr
		}
		clientsBy[ib.Id] = clients
	}
	return singboxSet, mieruSet, ttSet, clientsBy, enableByEmail, nil
}

// GetNodeEnginesDoc renders one node's complete auxiliary state: the
// sing-box config (+ its TLS files) for the node's sing-box inbounds,
// the mita config per mieru inbound, and the endpoint files per
// trusttunnel inbound (the three TOMLs rendered against basenames,
// plus the panel-persisted cert pair the subscription links pin — the
// node serves the very certificate the clients trust).
func (s *NodeService) GetNodeEnginesDoc(node *model.Node) (*agentEnginesDoc, error) {
	singboxSet, mieruSet, ttSet, clientsBy, enableByEmail, err := s.nodeAuxSets(node)
	if err != nil {
		return nil, err
	}
	doc := &agentEnginesDoc{
		Mieru:       &agentDaemonDoc{Inbounds: []agentDaemonInbound{}},
		TrustTunnel: &agentDaemonDoc{Inbounds: []agentDaemonInbound{}},
	}
	if len(singboxSet) > 0 {
		sink := &nodeCertSink{Files: map[string]string{}}
		render, rerr := renderSingboxConfig(singboxSet, clientsBy, enableByEmail, sink)
		if rerr != nil {
			return nil, rerr
		}
		doc.Singbox = &agentSingboxDoc{Config: render.Config, Files: sink.Files}
	}
	for _, ib := range mieruSet {
		data, _, rerr := RenderMieruConfig(ib, clientsBy[ib.Id], enableByEmail)
		if rerr != nil {
			return nil, rerr
		}
		if len(data) == 0 {
			continue // no servable users: the daemon has nobody to serve
		}
		doc.Mieru.Inbounds = append(doc.Mieru.Inbounds, agentDaemonInbound{Id: ib.Id, Config: data})
	}
	for _, ib := range ttSet {
		files, _, rerr := renderTrustTunnelConfigs(ib, clientsBy[ib.Id], enableByEmail, "")
		if rerr != nil {
			return nil, rerr
		}
		if len(files) == 0 {
			continue
		}
		certPEM, keyPEM, cerr := loadOrCreateTrustTunnelCert(trusttunnelWorkDir(ib.Id), trustTunnelHostname(ib))
		if cerr != nil {
			return nil, fmt.Errorf("trusttunnel inbound %d cert: %w", ib.Id, cerr)
		}
		entry := agentDaemonInbound{Id: ib.Id, Files: map[string]string{
			"cert.pem": string(certPEM), "key.pem": string(keyPEM),
		}}
		for name, data := range files {
			entry.Files[name] = string(data)
		}
		doc.TrustTunnel.Inbounds = append(doc.TrustTunnel.Inbounds, entry)
	}
	return doc, nil
}

// foldNodeDaemonCounters folds one node's daemon counters (cumulative
// per user, as the agent reports them) into delta records via the
// persisted per-(node, inbound, email) baselines — the node twin of
// the local CollectMieruTraffic / CollectTrustTunnelTraffic paths,
// sharing their fold functions so a byte means the same thing in both
// places. Baselines persist at collect time, exactly like locally:
// the traffic job's spill file covers a failed AddTraffic fold of the
// returned records. Counters for accounts the inbound no longer has
// are ignored and never baselined (the fold functions' contract), so
// a removed account's daemon counters cannot resurrect it.
func (s *NodeService) foldNodeDaemonCounters(node *model.Node, counters []AgentDaemonCounter) []*xray.ClientTraffic {
	type groupKey struct {
		engine    string
		inboundId int
	}
	groups := map[groupKey][]AgentDaemonCounter{}
	var order []groupKey
	for _, c := range counters {
		k := groupKey{c.Engine, c.InboundId}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], c)
	}
	db := database.GetDB()
	var inboundSvc InboundService
	var out []*xray.ClientTraffic
	for _, k := range order {
		inbound := &model.Inbound{}
		if err := db.Model(model.Inbound{}).First(inbound, k.inboundId).Error; err != nil {
			continue
		}
		clients, err := inboundSvc.GetClients(inbound)
		if err != nil {
			continue
		}
		known := make(map[string]bool, len(clients))
		for _, c := range clients {
			known[c.Email] = true
		}
		switch k.engine {
		case engineMieru:
			prev := map[string]mieruUserCounters{}
			var states []model.MieruTrafficState
			if err := db.Where("node_id = ? AND inbound_id = ?", node.Id, k.inboundId).Find(&states).Error; err == nil {
				for _, st := range states {
					prev[st.Email] = mieruUserCounters{Up: st.Up, Down: st.Down}
				}
			}
			current := make(map[string]mieruUserCounters, len(groups[k]))
			for _, c := range groups[k] {
				current[c.Email] = mieruUserCounters{Up: c.Up, Down: c.Down}
			}
			records, newState := foldMieruDeltas(k.inboundId, current, prev, known)
			for email, st := range newState {
				row := model.MieruTrafficState{NodeId: node.Id, InboundId: k.inboundId, Email: email, Up: st.Up, Down: st.Down}
				_ = db.Clauses(clause.OnConflict{
					Columns:   []clause.Column{{Name: "node_id"}, {Name: "inbound_id"}, {Name: "email"}},
					DoUpdates: clause.AssignmentColumns([]string{"up", "down"}),
				}).Create(&row).Error
			}
			out = append(out, records...)
		case engineTrustTunnel:
			prev := map[string]trusttunnelUserCounters{}
			var states []model.TrustTunnelTrafficState
			if err := db.Where("node_id = ? AND inbound_id = ?", node.Id, k.inboundId).Find(&states).Error; err == nil {
				for _, st := range states {
					prev[st.Email] = trusttunnelUserCounters{Up: st.Up, Down: st.Down}
				}
			}
			current := make(map[string]trusttunnelUserCounters, len(groups[k]))
			for _, c := range groups[k] {
				current[c.Email] = trusttunnelUserCounters{Up: c.Up, Down: c.Down}
			}
			records, newState := foldTrustTunnelDeltas(k.inboundId, current, prev, known)
			for email, st := range newState {
				row := model.TrustTunnelTrafficState{NodeId: node.Id, InboundId: k.inboundId, Email: email, Up: st.Up, Down: st.Down}
				_ = db.Clauses(clause.OnConflict{
					Columns:   []clause.Column{{Name: "node_id"}, {Name: "inbound_id"}, {Name: "email"}},
					DoUpdates: clause.AssignmentColumns([]string{"up", "down"}),
				}).Create(&row).Error
			}
			out = append(out, records...)
		}
	}
	return out
}

// NodeAuxLimitsDocument computes one node's resolved auxiliary limits:
// the sing-box inbounds' per-account IP caps (enabled clients only,
// exactly the local worker's resolution) and the per-port speed shapes
// of every auxiliary inbound targeting the node. An over-limit node
// resolves to the empty document — its caps lift with its service.
func (s *NodeService) NodeAuxLimitsDocument(node *model.Node) (*agentAuxLimitsDoc, error) {
	doc := &agentAuxLimitsDoc{IPCaps: []agentAuxIPCapInbound{}, Shapes: []portShape{}}
	singboxSet, _, _, clientsBy, enableByEmail, err := s.nodeAuxSets(node)
	if err != nil {
		return nil, err
	}
	for _, ib := range singboxSet {
		var enabled []model.Client
		for _, c := range clientsBy[ib.Id] {
			if singboxClientEnabled(c, enableByEmail) {
				enabled = append(enabled, c)
			}
		}
		if caps := sidecarIPCaps(ib, enabled); len(caps) > 0 {
			doc.IPCaps = append(doc.IPCaps, agentAuxIPCapInbound{
				Tag: ib.Tag, ConnTags: sidecarConnTags(ib), Caps: caps,
			})
		}
	}
	var inboundSvc InboundService
	doc.Shapes = desiredSidecarShapesFor(&inboundSvc, node.Id)
	if doc.Shapes == nil {
		doc.Shapes = []portShape{}
	}
	return doc, nil
}
