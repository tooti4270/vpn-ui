package service

import (
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"

	"gorm.io/gorm"
)

// Multi-node inbound targets (inbound phase 2.1).
//
// An inbound runs on one or more SERVERS: its InboundTarget rows are the
// authoritative set (0 = this panel, >0 = a node id), and Inbound.NodeId
// is only the denormalized FIRST target, kept for the readers that
// predate targets (see the invariant on model.Inbound.NodeId). Every
// write of the set goes through this file: AddInbound / UpdateInbound /
// DelInbound sync the rows transactionally with the inbound row, and the
// backfill in database/db.go gives every pre-2.1 inbound its one row.
//
// A read that finds NO rows for an inbound falls back to [NodeId]: that
// is the state of a database whose backfill has not run yet (or a row
// written by an older binary), and reading it as its single historic
// server keeps every consumer correct in both worlds.

// normalizeTargetNodeIds dedupes a posted target set, preserving the
// posted order: the first element is meaningful (it becomes the primary
// target NodeId mirrors), so this must never sort.
func normalizeTargetNodeIds(ids []int) []int {
	seen := make(map[int]bool, len(ids))
	out := make([]int, 0, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// validateTargetNodeIds refuses a target set that cannot be honoured: an
// empty set (an inbound must live somewhere) and any node id that names
// no node row. 0 is always valid — it is this server.
func validateTargetNodeIds(db *gorm.DB, ids []int) error {
	if len(ids) == 0 {
		return common.NewError("an inbound must run on at least one server")
	}
	for _, id := range ids {
		if id < 0 {
			return common.NewErrorf("invalid target server id: %d", id)
		}
		if id == 0 {
			continue
		}
		var count int64
		if err := db.Model(model.Node{}).Where("id = ?", id).Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			return common.NewErrorf("target server (node) %d does not exist", id)
		}
	}
	return nil
}

// loadInboundTargets reads one inbound's target set in stored order.
func loadInboundTargets(db *gorm.DB, inboundId int) ([]int, error) {
	var rows []*model.InboundTarget
	if err := db.Model(model.InboundTarget{}).Where("inbound_id = ?", inboundId).
		Order("sort_order ASC, id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	ids := make([]int, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.NodeId)
	}
	return ids, nil
}

// loadAllInboundTargets reads every inbound's target set in one query,
// keyed by inbound id. Inbounds without rows are ABSENT from the map;
// callers that need a total answer pair it with the [NodeId] fallback
// (targetsOfInbound).
func loadAllInboundTargets(db *gorm.DB) (map[int][]int, error) {
	var rows []*model.InboundTarget
	if err := db.Model(model.InboundTarget{}).
		Order("sort_order ASC, id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make(map[int][]int, len(rows))
	for _, r := range rows {
		out[r.InboundId] = append(out[r.InboundId], r.NodeId)
	}
	return out, nil
}

// targetsOfInbound resolves an inbound's effective target set: its rows
// when it has any, its NodeId as a one-element set when it has none.
func targetsOfInbound(targetsByInbound map[int][]int, inbound *model.Inbound) []int {
	if inbound == nil {
		return nil
	}
	if ids, ok := targetsByInbound[inbound.Id]; ok && len(ids) > 0 {
		return ids
	}
	return []int{inbound.NodeId}
}

// TargetsOf is targetsOfInbound for one inbound, loading its rows. A DB
// error reads as the [NodeId] fallback: targets gate delivery and
// rendering, where the historic single-server answer is the safe one.
func (s *InboundService) TargetsOf(inbound *model.Inbound) []int {
	if inbound == nil {
		return nil
	}
	if inbound.Id > 0 {
		if ids, err := loadInboundTargets(database.GetDB(), inbound.Id); err == nil && len(ids) > 0 {
			return ids
		}
	}
	return []int{inbound.NodeId}
}

// syncInboundTargets replaces an inbound's target rows with ids, inside
// the caller's transaction, and returns the primary (first) target the
// caller must mirror onto Inbound.NodeId.
func syncInboundTargets(tx *gorm.DB, inboundId int, ids []int) (int, error) {
	if err := tx.Where("inbound_id = ?", inboundId).Delete(&model.InboundTarget{}).Error; err != nil {
		return 0, err
	}
	for i, nodeId := range ids {
		row := &model.InboundTarget{InboundId: inboundId, NodeId: nodeId, SortOrder: i}
		if err := tx.Create(row).Error; err != nil {
			return 0, err
		}
	}
	if len(ids) > 0 {
		return ids[0], nil
	}
	return 0, nil
}

// inboundIdsTargeting answers "which inbounds run on server nodeId", for
// the consumers that used to filter on inbounds.node_id (port scoping,
// per-node email maps, speed-limit documents, node delete guard). Rows
// win; an inbound with no rows counts through its NodeId, the same
// fallback as everywhere else in this file.
func inboundIdsTargeting(db *gorm.DB, nodeId int) ([]int, error) {
	var ids []int
	if err := db.Model(model.InboundTarget{}).Where("node_id = ?", nodeId).
		Pluck("inbound_id", &ids).Error; err != nil {
		return nil, err
	}
	var legacy []int
	if err := db.Model(model.Inbound{}).
		Where("node_id = ? AND id NOT IN (?)", nodeId,
			db.Model(model.InboundTarget{}).Select("inbound_id")).
		Pluck("id", &legacy).Error; err != nil {
		return nil, err
	}
	return append(ids, legacy...), nil
}

func targetsContain(ids []int, nodeId int) bool {
	for _, id := range ids {
		if id == nodeId {
			return true
		}
	}
	return false
}

// nodeTargetsOf is the target set minus the local server: the nodes a
// config push or a user delta has to reach.
func nodeTargetsOf(ids []int) []int {
	out := make([]int, 0, len(ids))
	for _, id := range ids {
		if id != 0 {
			out = append(out, id)
		}
	}
	return out
}

// unionNodeIds merges two target sets into the distinct NODE ids (local
// excluded) of both, for the push union after an edit: a node that lost
// the inbound must still receive a fresh config without it.
func unionNodeIds(a, b []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, ids := range [][]int{a, b} {
		for _, id := range ids {
			if id != 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// FillTargetNodeIds stamps TargetNodeIds onto a batch of inbounds (the
// list badge and the edit form's multi-select read it), in one query.
// Best-effort like FillHostCounts: a failed read leaves each inbound's
// [NodeId] fallback to be derived by the consumer.
func FillTargetNodeIds(inbounds []*model.Inbound) {
	if len(inbounds) == 0 {
		return
	}
	byInbound, err := loadAllInboundTargets(database.GetDB())
	if err != nil {
		return
	}
	for _, ib := range inbounds {
		ib.TargetNodeIds = targetsOfInbound(byInbound, ib)
	}
}

// pushNodeConfigs pushes the refreshed config to every node in ids.
func (s *InboundService) pushNodeConfigs(ids []int) {
	for _, id := range ids {
		s.pushNodeConfig(id)
	}
}

// fanOutUserDelta forwards one account add/remove to EVERY node target
// of the inbound and reports whether the local core is also a target
// (so the caller runs its local-API half too, instead of the old
// either/or branch on NodeId). A single-target node inbound behaves
// exactly as the pre-2.1 delta did.
func (s *InboundService) fanOutUserDelta(inbound *model.Inbound, add bool, user map[string]any, email string) (localTarget bool) {
	targets := s.TargetsOf(inbound)
	for _, nodeId := range nodeTargetsOf(targets) {
		s.pushNodeUserDelta(nodeId, add, string(inbound.Protocol), inbound.Tag, user, email)
	}
	return targetsContain(targets, 0)
}
