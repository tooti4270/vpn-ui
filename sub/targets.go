package sub

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Multi-node delivery (inbound phase 2.1).
//
// An inbound with several targets (model.InboundTarget rows) is served
// by several servers, so a subscriber needs one entry PER TARGET, each
// carrying that target's address — the node host for a node target, the
// panel address for the local one. The fan-out lives at the generation
// entry points (getLink here, and the per-format outbound builders in
// the JSON/Clash/sing-box services), re-running the existing
// single-target generation once per target on a copy whose NodeId names
// that target, so every format's single-target output is reused verbatim.
//
// THE RULE: hosts win. When an inbound has enabled hosts, delivery is
// exactly the pre-2.1 host fan-out and targets do NOT multiply entries —
// a host already names its own delivery point explicitly, and multiplying
// hosts × targets would hand subscribers combinations nobody configured.
// The rule is pinned by TestMultiTargetHostsWinNoMultiplication and by
// the hosts' own regression tests, which must keep passing byte-for-byte.
//
// Single-target inbounds (everything that existed before 2.1) take the
// plain path: no copy, no suffix, byte-identical output.

// inboundTargets resolves an inbound's target set: its InboundTarget
// rows in stored order when it has any, its NodeId as a one-element set
// otherwise (the pre-backfill fallback, mirroring the service layer).
func (s *SubService) inboundTargets(inbound *model.Inbound) []int {
	if inbound == nil {
		return nil
	}
	db := database.GetDB()
	if db != nil && inbound.Id > 0 {
		var rows []*model.InboundTarget
		if err := db.Model(model.InboundTarget{}).Where("inbound_id = ?", inbound.Id).
			Order("sort_order ASC, id ASC").Find(&rows).Error; err == nil && len(rows) > 0 {
			ids := make([]int, 0, len(rows))
			for _, r := range rows {
				ids = append(ids, r.NodeId)
			}
			return ids
		}
	}
	return []int{inbound.NodeId}
}

// targetNodeName names a target for the remark suffix: the node's name
// for a node target, "" for the local one (the panel's own entry keeps
// the plain remark — it is the panel the subscriber already knows).
func (s *SubService) targetNodeName(nodeId int) string {
	if nodeId == 0 {
		return ""
	}
	db := database.GetDB()
	if db == nil {
		return ""
	}
	var node model.Node
	if err := db.Model(model.Node{}).First(&node, nodeId).Error; err != nil {
		return ""
	}
	return strings.TrimSpace(node.Name)
}

// forTarget returns the copy of the inbound one target's generation runs
// on: NodeId names the target (so resolveInboundAddress resolves that
// target's address), and the remark carries the target's name as a
// suffix part, in the same spirit as a host remark — the entries of one
// inbound must not share a name, or clients collapse them into one.
func (s *SubService) forTarget(inbound *model.Inbound, nodeId int) *model.Inbound {
	cp := *inbound
	cp.NodeId = nodeId
	if name := s.targetNodeName(nodeId); name != "" {
		if cp.Remark != "" {
			cp.Remark = cp.Remark + " · " + name
		} else {
			cp.Remark = name
		}
	}
	return &cp
}

// masqueLocalPaused reports whether this inbound's LOCAL entry must be
// withheld: it is a MASQUE inbound and this server's active core is the
// previous stable one (26.4.17), which has no masque transport — the
// local render leaves the inbound out (web/service render), so handing
// subscribers a local entry would deliver a config that connects to
// nothing. Node entries are unaffected: a node's core is its own, and
// the terminal menu's core switch never touches it. Hosts still win
// over this, exactly as they win over the target fan-out: a host names
// its own delivery point explicitly, which may not be this server at
// all.
func (s *SubService) masqueLocalPaused(inbound *model.Inbound) bool {
	return inbound != nil && inbound.Protocol == model.MASQUE && !xray.LocalCoreSupportsMasque()
}

// withoutLocalTarget drops the local target (0) from a target set.
func withoutLocalTarget(targets []int) []int {
	out := make([]int, 0, len(targets))
	for _, id := range targets {
		if id != 0 {
			out = append(out, id)
		}
	}
	return out
}

// getLinks is getLink with the multi-target fan-out: one entry set per
// target when the inbound has several targets and no enabled hosts.
// Hosts present → the plain getLink, whose own host fan-out is the
// whole delivery (see the rule at the top of this file).
func (s *SubService) getLinks(inbound *model.Inbound, email string) string {
	targets := s.inboundTargets(inbound)
	paused := s.masqueLocalPaused(inbound)
	if paused {
		targets = withoutLocalTarget(targets)
		if len(targets) == 0 {
			return "" // MASQUE paused on the only target it has: no entry
		}
	}
	if len(s.enabledHosts(inbound.Id)) > 0 || (len(targets) <= 1 && !paused) {
		return s.getLink(inbound, email)
	}
	parts := make([]string, 0, len(targets))
	for _, nodeId := range targets {
		if link := s.getLink(s.forTarget(inbound, nodeId), email); link != "" {
			parts = append(parts, link)
		}
	}
	return strings.Join(parts, "\n")
}

// fanOutTargets is the fan-out for the structured formats (JSON, Clash,
// sing-box), whose builders take the inbound itself rather than
// producing one string: the inbound itself when hosts exist or it has a
// single target (the builders' own host fan-out then runs exactly
// once), else one forTarget copy per target.
func (s *SubService) fanOutTargets(inbound *model.Inbound) []*model.Inbound {
	targets := s.inboundTargets(inbound)
	paused := s.masqueLocalPaused(inbound)
	if paused {
		targets = withoutLocalTarget(targets)
		if len(targets) == 0 {
			return nil // MASQUE paused on its only target: no entry
		}
	}
	if len(s.enabledHosts(inbound.Id)) > 0 || (len(targets) <= 1 && !paused) {
		return []*model.Inbound{inbound}
	}
	out := make([]*model.Inbound, 0, len(targets))
	for _, nodeId := range targets {
		out = append(out, s.forTarget(inbound, nodeId))
	}
	return out
}

// targetRequestHost is the request-host argument one fan-out copy's
// generation should use in the formats whose default endpoint is the
// host the subscriber fetched from (JSON, Clash): the node's own host
// for a node target — fetching the sub from the panel must not point a
// node entry back at the panel — and the request host for everything
// else, including a node row that is missing or disabled (the
// resolveInboundAddress fallback, in host form).
func (s *SubService) targetRequestHost(copy *model.Inbound, requestHost string) string {
	if copy == nil || copy.NodeId == 0 {
		return requestHost
	}
	db := database.GetDB()
	if db == nil {
		return requestHost
	}
	var node model.Node
	if err := db.Model(model.Node{}).First(&node, copy.NodeId).Error; err == nil && node.Enable && node.Host != "" {
		return node.Host
	}
	return requestHost
}
