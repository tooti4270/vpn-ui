package service

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/crypto"

	"gorm.io/gorm"
)

// --- sub-resellers (phase 2.5) --------------------------------------------------
//
// A top-level reseller an admin has flagged AllowSubResellers may create
// SUB-RESELLERS: full reseller accounts whose balance is carved out of the
// parent's own GLOBAL wallet. One level only — a sub can never create a
// sub — and the funding flows in exactly one direction:
//
//   - CreateSub / RechargeSub move allowance parent → sub. The movement is
//     recorded on the parent the moment it is committed (parent.SpentBytes
//     += the carve), in the same transaction that writes the sub's profile.
//   - The sub then sells exactly like any reseller: Quote / ChargeTicket /
//     caps / templates / silos / the cutoff worker all read the SUB's own
//     profile and never touch the parent's. A sub's sale does NOT move the
//     parent's SpentBytes — the parent's commitment was already recorded,
//     in full, at funding time.
//   - DeleteSub settles back: the parent recovers the part of the carve the
//     sub never burned (see deleteSub for the exact math).
//
// Carve-outs come from the parent's global wallet ONLY. The parent's
// per-inbound silos (phase 2.2) are the parent's own allocations for the
// parent's own accounts on specific inbounds; they are not sub-fundable, no
// endpoint moves silo balance into a sub, and a sub's own silos (if an admin
// gives it any) are funded by nobody but the sub's global wallet rules —
// silo accounting never crosses the parent/sub boundary in either
// direction. The one place the two meet is a keep-mode delete, where a
// transferred account's silo charge is converted back to raw bytes and
// lands on the parent's global wallet (see deleteSub).

var (
	ErrSubNotAllowed     = errors.New("this reseller may not create sub-resellers")
	ErrSubNesting        = errors.New("a sub-reseller cannot create sub-resellers")
	ErrSubFundedByParent = errors.New("a sub-reseller is funded by its parent reseller, not by an admin")
	ErrSubClawback       = errors.New("cannot take back more than the sub-reseller still has available")
	ErrSubCapOverParent  = errors.New("a sub-reseller's cap may not exceed the parent's cap")
	ErrSubBadAllowance   = errors.New("a sub-reseller allowance cannot be negative")
	ErrResellerHasSubs   = errors.New("this reseller still has sub-resellers; delete them first")
)

// SubSpec is the shape of a sub-reseller as its PARENT submits it: the
// identity fields plus the limit levers a parent may set on a sub. The
// allowance is NOT here — it moves only through CreateSub's initial carve
// and RechargeSub, exactly as a top-level reseller's allowance moves only
// through Recharge. There is deliberately no Unlimited and no
// AllowSubResellers: a sub is always limited, and never a parent.
type SubSpec struct {
	Username string
	// Password empty on update means "keep the existing one".
	Password string
	Nickname string
	Enable   bool

	DaysPerGB         int
	MinCreateGB       int
	MinAddGB          int
	MaxClients        int
	MaxCreateGB       int
	DeleteCreditGB    int
	MaxSpeedKBs       int
	MaxIPCount        int
	ExpireAt          int64
	LowBalancePercent int
}

// checkSubCaps enforces the nested-cap rule: where the PARENT carries a
// cap, the sub's cap must be set (non-zero) and no larger. The rule exists
// because 0 means "no cap" in this panel's semantics — a sub created with
// a 0 cap under a capped parent would not inherit the parent's ceiling, it
// would ESCAPE it, selling bigger accounts than the parent may sell
// themselves out of balance the parent funded. Where the parent's cap is
// 0 (uncapped), the sub's is free: any value, including 0.
func checkSubCaps(parent model.ResellerProfile, spec SubSpec) error {
	if parent.MaxCreateGB > 0 && (spec.MaxCreateGB <= 0 || spec.MaxCreateGB > parent.MaxCreateGB) {
		return fmt.Errorf("%w: maxCreateGb must be between 1 and %d", ErrSubCapOverParent, parent.MaxCreateGB)
	}
	if parent.MaxClients > 0 && (spec.MaxClients <= 0 || spec.MaxClients > parent.MaxClients) {
		return fmt.Errorf("%w: maxClients must be between 1 and %d", ErrSubCapOverParent, parent.MaxClients)
	}
	return nil
}

// ownSub loads a sub the caller actually parents, or reports it as not
// found. Not-found rather than forbidden, like manageable(): a reseller
// must not be able to enumerate another reseller's subs by id. Returns the
// sub's user, the sub's profile and the caller's own profile.
func (s *ResellerService) ownSub(parent *model.User, subId int) (*model.User, *model.ResellerProfile, *model.ResellerProfile, error) {
	if parent == nil || !parent.IsReseller {
		return nil, nil, nil, ErrNotAReseller
	}
	parentProfile, err := s.ProfileFor(parent.Id)
	if err != nil {
		return nil, nil, nil, err
	}
	subUser := &model.User{}
	if err := database.GetDB().Model(model.User{}).Where("id = ?", subId).First(subUser).Error; err != nil {
		return nil, nil, nil, ErrResellerNotFound
	}
	if !subUser.IsReseller {
		return nil, nil, nil, ErrResellerNotFound
	}
	subProfile, err := s.ProfileFor(subId)
	if err != nil {
		return nil, nil, nil, ErrResellerNotFound
	}
	if subProfile.ParentId != parent.Id {
		return nil, nil, nil, ErrResellerNotFound
	}
	return subUser, subProfile, parentProfile, nil
}

// CreateSub creates a sub-reseller funded out of the caller's global
// wallet. Only the parent creates subs — admins do NOT create them
// directly (an admin creates top-level resellers and flags them
// AllowSubResellers; the carve is the parent's money, so the carve is the
// parent's act).
//
// The caller must be a TOP-LEVEL reseller (ParentId == 0) with
// AllowSubResellers: a caller who is themselves a sub gets ErrSubNesting
// even if their AllowSubResellers flag is somehow set, because nesting is
// one level by construction, not by flag hygiene.
//
// initialAllowanceBytes is carved in ONE transaction with the profile
// creation: parent.SpentBytes += initial (through addSpent, whose atomic
// headroom guard is the real check — the AvailableBytes read above it is
// only the friendly error), sub.AllowanceBytes = initial, sub.SpentBytes
// = 0. An unlimited parent skips the availability check (addSpent's guard
// passes an unlimited row) but the carve is still recorded on their
// SpentBytes, exactly as an unlimited reseller's own sales still accrue.
//
// The sub inherits the parent's inbound grants (copied, so later grant
// changes on either side do not leak into the other) and the parent's
// CreatedBy (copied from the parent's PROFILE, so the admin who manages
// the parent manages the sub through the ordinary chain).
func (s *ResellerService) CreateSub(parent *model.User, spec SubSpec, initialAllowanceBytes int64) (*model.User, error) {
	if parent == nil || !parent.IsReseller {
		return nil, ErrNotAReseller
	}
	parentProfile, err := s.ProfileFor(parent.Id)
	if err != nil {
		return nil, err
	}
	if parentProfile.ParentId != 0 {
		return nil, ErrSubNesting
	}
	if !parentProfile.AllowSubResellers {
		return nil, ErrSubNotAllowed
	}
	if initialAllowanceBytes < 0 {
		return nil, ErrSubBadAllowance
	}
	spec.Username = normalizeUsername(spec.Username)
	if spec.Username == "" {
		return nil, errors.New("username is required")
	}
	if spec.Password == "" {
		return nil, errors.New("password is required")
	}
	if err := checkSubCaps(*parentProfile, spec); err != nil {
		return nil, err
	}
	if !parentProfile.Unlimited && initialAllowanceBytes > AvailableBytes(*parentProfile) {
		return nil, shortBy(initialAllowanceBytes, AvailableBytes(*parentProfile))
	}

	db := database.GetDB()
	var adminService AdminService
	taken, err := adminService.usernameTaken(db, spec.Username, 0)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, ErrResellerNameTaken
	}
	hash, err := crypto.HashPasswordAsBcrypt(spec.Password)
	if err != nil {
		return nil, err
	}
	// The sub sells where the parent sells: the parent's grants, copied.
	var grants []model.InboundAccess
	if err := db.Model(&model.InboundAccess{}).Where("user_id = ?", parent.Id).Find(&grants).Error; err != nil {
		return nil, err
	}

	user := &model.User{
		Username:     spec.Username,
		Password:     hash,
		Nickname:     strings.TrimSpace(spec.Nickname),
		Enable:       spec.Enable,
		IsSuperAdmin: false,
		IsReseller:   true,
		Permissions:  0,
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		if initialAllowanceBytes > 0 {
			if err := addSpent(tx, parent.Id, initialAllowanceBytes); err != nil {
				return err
			}
		}
		if err := tx.Create(user).Error; err != nil {
			return err
		}
		// The Enable default trap AddReseller documents: GORM omits a
		// zero-valued field with a default from the INSERT.
		if !spec.Enable {
			if err := tx.Model(model.User{}).Where("id = ?", user.Id).
				Update("enable", false).Error; err != nil {
				return err
			}
		}
		if err := tx.Create(&model.ResellerProfile{
			UserId:            user.Id,
			AllowanceBytes:    initialAllowanceBytes,
			DaysPerGB:         spec.DaysPerGB,
			MinCreateGB:       spec.MinCreateGB,
			MinAddGB:          spec.MinAddGB,
			MaxClients:        spec.MaxClients,
			MaxCreateGB:       spec.MaxCreateGB,
			DeleteCreditBytes: gbToBytes(spec.DeleteCreditGB),
			MaxSpeedKBs:       spec.MaxSpeedKBs,
			MaxIPCount:        spec.MaxIPCount,
			ExpireAt:          spec.ExpireAt,
			LowBalancePercent: spec.LowBalancePercent,
			ParentId:          parent.Id,
			CreatedBy:         parentProfile.CreatedBy,
		}).Error; err != nil {
			return err
		}
		// The LowBalancePercent default trap, same as AddReseller: pin a
		// deliberate 0 (warning off) past the column default of 10.
		if spec.LowBalancePercent == 0 {
			if err := tx.Model(&model.ResellerProfile{}).Where("user_id = ?", user.Id).
				Update("low_balance_percent", 0).Error; err != nil {
				return err
			}
		}
		for _, g := range grants {
			if err := tx.Create(&model.InboundAccess{UserId: user.Id, InboundId: g.InboundId}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	user.Enable = spec.Enable
	// History on BOTH profiles: the parent's funding-out entry and the
	// sub's creation entry, mirroring how an admin's AddReseller records a
	// "create" on the reseller they made.
	s.logTransaction(parent.Id, parent.Id, ResellerTxSubFund, -initialAllowanceBytes, detailJSON(map[string]any{
		"action": "create", "subUserId": user.Id, "subUsername": user.Username,
	}))
	s.logTransaction(user.Id, parent.Id, ResellerTxCreate, 0, detailJSON(map[string]any{
		"username":       user.Username,
		"allowanceBytes": initialAllowanceBytes,
		"parentId":       parent.Id,
	}))
	s.checkLowBalanceCrossing(parent.Id, parent.Id, parentProfile)
	return user, nil
}

// RechargeSub moves allowance between a parent and its sub, in one
// transaction either way. This is Recharge generalized to a reseller
// caller: the delta lands on the SUB's allowance, and the parent's wallet
// is the other side of every movement.
//
// Positive delta (top-up): the same availability rule as CreateSub —
// refused beyond the parent's available balance unless the parent is
// unlimited (the carve is still recorded either way); parent.SpentBytes
// += delta, sub.AllowanceBytes += delta.
//
// Negative delta (clawback): the parent may take back only what the sub
// has NOT committed — at most the sub's current available (Allowance −
// Spent), enforced in the UPDATE's WHERE so a concurrent sale cannot slip
// between the check and the write; sub.AllowanceBytes += delta,
// parent.SpentBytes += delta (delta negative, so the parent's commitment
// shrinks by exactly what came back).
func (s *ResellerService) RechargeSub(parent *model.User, subId int, deltaBytes int64) error {
	_, subProfile, parentProfile, err := s.ownSub(parent, subId)
	if err != nil {
		return err
	}
	if deltaBytes == 0 {
		return nil
	}
	db := database.GetDB()
	if deltaBytes > 0 {
		if !parentProfile.Unlimited && deltaBytes > AvailableBytes(*parentProfile) {
			return shortBy(deltaBytes, AvailableBytes(*parentProfile))
		}
		err = db.Transaction(func(tx *gorm.DB) error {
			if err := addSpent(tx, parent.Id, deltaBytes); err != nil {
				return err
			}
			return tx.Model(&model.ResellerProfile{}).Where("user_id = ?", subId).
				Update("allowance_bytes", gorm.Expr("allowance_bytes + ?", deltaBytes)).Error
		})
	} else {
		claw := -deltaBytes
		// An unlimited sub has no available figure to claw back against
		// (AvailableBytes reads 0 by the wallet's own convention), so a
		// clawback from one is refused outright rather than computed.
		if subProfile.Unlimited || claw > AvailableBytes(*subProfile) {
			return fmt.Errorf("%w: %s", ErrSubClawback, common.FormatTraffic(AvailableBytes(*subProfile)))
		}
		err = db.Transaction(func(tx *gorm.DB) error {
			res := tx.Model(&model.ResellerProfile{}).
				Where("user_id = ? AND allowance_bytes - ? >= spent_bytes", subId, claw).
				Update("allowance_bytes", gorm.Expr("allowance_bytes - ?", claw))
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return ErrSubClawback
			}
			return restoreSpent(tx, parent.Id, -claw)
		})
	}
	if err != nil {
		return err
	}
	next := subProfile.AllowanceBytes + deltaBytes
	s.logTransaction(parent.Id, parent.Id, ResellerTxSubFund, -deltaBytes, detailJSON(map[string]any{
		"action": "recharge", "subUserId": subId,
	}))
	s.logTransaction(subId, parent.Id, ResellerTxRecharge, deltaBytes, detailJSON(map[string]any{
		"allowanceBytes": next,
		"fundedBy":       "parent",
	}))
	s.checkLowBalanceCrossing(parent.Id, parent.Id, parentProfile)
	return nil
}

// UpdateSub edits a sub's identity and limit levers. The allowance is NOT
// editable here (it moves only through RechargeSub), and neither are the
// sub's parentage or its (always-off) AllowSubResellers flag: the updates
// map names only the fields a parent may move, one by one, so a Save()-
// style wipe of internal state (SpentBytes, ParentId, cutoff bookkeeping)
// cannot happen through this path.
func (s *ResellerService) UpdateSub(parent *model.User, subId int, spec SubSpec) error {
	subUser, subProfile, parentProfile, err := s.ownSub(parent, subId)
	if err != nil {
		return err
	}
	if err := checkSubCaps(*parentProfile, spec); err != nil {
		return err
	}
	spec.Username = normalizeUsername(spec.Username)
	if spec.Username == "" {
		return errors.New("username is required")
	}
	db := database.GetDB()
	var adminService AdminService
	taken, err := adminService.usernameTaken(db, spec.Username, subId)
	if err != nil {
		return err
	}
	if taken {
		return ErrResellerNameTaken
	}
	updates := map[string]any{
		"username":       spec.Username,
		"nickname":       strings.TrimSpace(spec.Nickname),
		"enable":         spec.Enable,
		"permissions":    model.Permission(0),
		"is_super_admin": false,
		"is_reseller":    true,
	}
	if spec.Password != "" {
		hash, err := crypto.HashPasswordAsBcrypt(spec.Password)
		if err != nil {
			return err
		}
		updates["password"] = hash
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(model.User{}).Where("id = ?", subUser.Id).Updates(updates).Error; err != nil {
			return err
		}
		return tx.Model(&model.ResellerProfile{}).Where("user_id = ?", subUser.Id).
			Updates(map[string]any{
				"days_per_gb":         spec.DaysPerGB,
				"min_create_gb":       spec.MinCreateGB,
				"min_add_gb":          spec.MinAddGB,
				"max_clients":         spec.MaxClients,
				"max_create_gb":       spec.MaxCreateGB,
				"delete_credit_bytes": gbToBytes(spec.DeleteCreditGB),
				"max_speed_kbs":       spec.MaxSpeedKBs,
				"max_ip_count":        spec.MaxIPCount,
				"expire_at":           spec.ExpireAt,
				"low_balance_percent": spec.LowBalancePercent,
			}).Error
	})
	if err != nil {
		return err
	}
	if changes := subLimitChanges(subProfile, spec); len(changes) > 0 {
		s.logTransaction(subId, parent.Id, ResellerTxLimitChange, 0,
			detailJSON(map[string]any{"changes": changes}))
	}
	return nil
}

// subLimitChanges diffs the profile fields UpdateSub may move, for the
// history detail — the SubSpec counterpart of limitChanges.
func subLimitChanges(old *model.ResellerProfile, spec SubSpec) map[string]map[string]any {
	changes := map[string]map[string]any{}
	add := func(name string, oldV, newV any) {
		if oldV != newV {
			changes[name] = map[string]any{"old": oldV, "new": newV}
		}
	}
	add("maxClients", old.MaxClients, spec.MaxClients)
	add("maxCreateGB", old.MaxCreateGB, spec.MaxCreateGB)
	add("deleteCreditBytes", old.DeleteCreditBytes, gbToBytes(spec.DeleteCreditGB))
	add("maxSpeedKBs", old.MaxSpeedKBs, spec.MaxSpeedKBs)
	add("maxIPCount", old.MaxIPCount, spec.MaxIPCount)
	add("minCreateGB", old.MinCreateGB, spec.MinCreateGB)
	add("minAddGB", old.MinAddGB, spec.MinAddGB)
	add("daysPerGB", old.DaysPerGB, spec.DaysPerGB)
	add("expireAt", old.ExpireAt, spec.ExpireAt)
	add("lowBalancePercent", old.LowBalancePercent, spec.LowBalancePercent)
	return changes
}

// SetSubEnable switches a sub's login on or off — the same User.Enable
// write an admin's UpdateReseller performs. Nothing else is touched: what
// disabling does to the sub's CLIENTS is the cutoff worker's domain (an
// expired or exhausted sub is cut there), exactly as for an admin-disabled
// top-level reseller.
func (s *ResellerService) SetSubEnable(parent *model.User, subId int, enable bool) error {
	subUser, _, _, err := s.ownSub(parent, subId)
	if err != nil {
		return err
	}
	return database.GetDB().Model(model.User{}).Where("id = ?", subUser.Id).
		Update("enable", enable).Error
}

// SubView is one sub-reseller as the parent's Sub-Resellers panel shows it:
// the balance figures for the list, plus every limit lever the parent may
// edit, so the edit form opens fully populated from this one payload.
type SubView struct {
	Id                 int    `json:"id"`
	Username           string `json:"username"`
	Nickname           string `json:"nickname"`
	Enable             bool   `json:"enable"`
	AllowanceBytes     int64  `json:"allowanceBytes"`
	SpentBytes         int64  `json:"spentBytes"`
	AvailableBytes     int64  `json:"availableBytes"`
	DaysPerGB          int    `json:"daysPerGb"`
	MinCreateGB        int    `json:"minCreateGb"`
	MinAddGB           int    `json:"minAddGb"`
	MaxClients         int    `json:"maxClients"`
	MaxCreateGB        int    `json:"maxCreateGb"`
	DeleteCreditGb     int    `json:"deleteCreditGb"`
	MaxSpeedKbs        int    `json:"maxSpeedKbs"`
	MaxIPCount         int    `json:"maxIpCount"`
	ExpireAt           int64  `json:"expireAt"`
	LowBalancePercent  int    `json:"lowBalancePercent"`
	ClientCount        int64  `json:"clientCount"`
	AutoDisabled       bool   `json:"autoDisabled"`
	AutoDisabledReason string `json:"autoDisabledReason"`
}

// SubtreeTotals aggregates a reseller and its DIRECT subs (phase 2.5
// reporting): the parent's own figures plus every sub's. AvailableBytes
// sums each profile's own clamped AvailableBytes; an unlimited profile
// contributes 0, by that function's own convention (an unlimited balance
// has no finite "available" to add).
type SubtreeTotals struct {
	AllowanceBytes int64 `json:"allowanceBytes"`
	SpentBytes     int64 `json:"spentBytes"`
	AvailableBytes int64 `json:"availableBytes"`
	ClientCount    int64 `json:"clientCount"`
	SubCount       int   `json:"subCount"`
}

// subtreeOf folds a profile and its direct subs into one aggregate, given
// per-reseller client counts. Shared by GetResellers (in-memory) and
// SubtreeFor (queried) so the two surfaces cannot disagree.
func subtreeOf(self model.ResellerProfile, subs []model.ResellerProfile, counts map[int]int64) SubtreeTotals {
	t := SubtreeTotals{
		AllowanceBytes: self.AllowanceBytes,
		SpentBytes:     self.SpentBytes,
		AvailableBytes: AvailableBytes(self),
		ClientCount:    counts[self.UserId],
		SubCount:       len(subs),
	}
	for _, sub := range subs {
		t.AllowanceBytes += sub.AllowanceBytes
		t.SpentBytes += sub.SpentBytes
		t.AvailableBytes += AvailableBytes(sub)
		t.ClientCount += counts[sub.UserId]
	}
	return t
}

// SubtreeFor is SubtreeTotals for one reseller, loaded from the database:
// the reseller's own profile plus every profile whose ParentId names it.
func (s *ResellerService) SubtreeFor(userId int) (SubtreeTotals, error) {
	self, err := s.ProfileFor(userId)
	if err != nil {
		return SubtreeTotals{}, err
	}
	db := database.GetDB()
	var subs []model.ResellerProfile
	if err := db.Model(&model.ResellerProfile{}).
		Where("parent_id = ?", userId).Order("user_id asc").Find(&subs).Error; err != nil {
		return SubtreeTotals{}, err
	}
	ids := []int{userId}
	for _, sub := range subs {
		ids = append(ids, sub.UserId)
	}
	type countRow struct {
		UserId int
		N      int64
	}
	var counts []countRow
	if err := db.Model(&model.ResellerClient{}).Where("user_id IN (?)", ids).
		Select("user_id as user_id, count(*) as n").Group("user_id").Scan(&counts).Error; err != nil {
		return SubtreeTotals{}, err
	}
	byId := make(map[int]int64, len(counts))
	for _, c := range counts {
		byId[c.UserId] = c.N
	}
	return subtreeOf(*self, subs, byId), nil
}

// SubListView is the parent's Sub-Resellers panel payload: their subs and
// the subtree aggregate over themselves + those subs.
type SubListView struct {
	Subtree SubtreeTotals `json:"subtree"`
	Subs    []SubView     `json:"subs"`
}

// ListSubs lists the caller's own sub-resellers with the subtree
// aggregate. Listing is NOT gated on AllowSubResellers: a parent whose
// flag an admin later switched off keeps existing subs, and managing
// (recharging, disabling, deleting) them must not strand behind the flag
// that only gates CREATING new ones.
func (s *ResellerService) ListSubs(parent *model.User) (SubListView, error) {
	out := SubListView{Subs: []SubView{}}
	if parent == nil || !parent.IsReseller {
		return out, ErrNotAReseller
	}
	if _, err := s.ProfileFor(parent.Id); err != nil {
		return out, err
	}
	db := database.GetDB()
	var profiles []model.ResellerProfile
	if err := db.Model(&model.ResellerProfile{}).
		Where("parent_id = ?", parent.Id).Order("user_id asc").Find(&profiles).Error; err != nil {
		return out, err
	}
	subtree, err := s.SubtreeFor(parent.Id)
	if err != nil {
		return out, err
	}
	out.Subtree = subtree
	if len(profiles) == 0 {
		return out, nil
	}
	ids := make([]int, 0, len(profiles))
	byUser := make(map[int]model.ResellerProfile, len(profiles))
	for _, p := range profiles {
		ids = append(ids, p.UserId)
		byUser[p.UserId] = p
	}
	var users []*model.User
	if err := db.Model(model.User{}).Where("id IN (?) AND is_reseller = ?", ids, true).
		Order("id asc").Find(&users).Error; err != nil {
		return out, err
	}
	type countRow struct {
		UserId int
		N      int64
	}
	var counts []countRow
	if err := db.Model(&model.ResellerClient{}).Where("user_id IN (?)", ids).
		Select("user_id as user_id, count(*) as n").Group("user_id").Scan(&counts).Error; err != nil {
		return out, err
	}
	countBy := make(map[int]int64, len(counts))
	for _, c := range counts {
		countBy[c.UserId] = c.N
	}
	for _, u := range users {
		p := byUser[u.Id]
		out.Subs = append(out.Subs, SubView{
			Id:                 u.Id,
			Username:           u.Username,
			Nickname:           u.Nickname,
			Enable:             u.Enable,
			AllowanceBytes:     p.AllowanceBytes,
			SpentBytes:         p.SpentBytes,
			AvailableBytes:     AvailableBytes(p),
			DaysPerGB:          p.DaysPerGB,
			MinCreateGB:        p.MinCreateGB,
			MinAddGB:           p.MinAddGB,
			MaxClients:         p.MaxClients,
			MaxCreateGB:        p.MaxCreateGB,
			DeleteCreditGb:     int(p.DeleteCreditBytes / oneGB),
			MaxSpeedKbs:        p.MaxSpeedKBs,
			MaxIPCount:         p.MaxIPCount,
			ExpireAt:           p.ExpireAt,
			LowBalancePercent:  p.LowBalancePercent,
			ClientCount:        countBy[u.Id],
			AutoDisabled:       p.AutoDisabled,
			AutoDisabledReason: p.AutoDisabledReason,
		})
	}
	return out, nil
}

// rawFromChargedFloor converts charged units back to raw bytes with a
// FLOOR, where rawFromCharged (Quote's deduct path) uses a ceiling. The
// floor is the delete-keep conversion's direction: converting a
// transferred account's charge must never credit the parent with MORE raw
// bytes than the sub was actually charged for.
func rawFromChargedFloor(charged int64, coeff float64) int64 {
	if charged <= 0 || coeff <= 0 || coeff == 1 {
		return charged
	}
	raw := math.Floor(float64(charged) / coeff)
	if raw >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	if raw < 0 {
		return 0
	}
	return int64(raw)
}

// DeleteSub removes one of the caller's sub-resellers, settling back into
// the caller's wallet. Mode mirrors DeleteReseller: "cascade" deletes the
// sub's accounts through the normal settle path, "keep" hands them to the
// PARENT (not the house — the parent funded them), and an empty mode with
// accounts present refuses.
func (s *ResellerService) DeleteSub(parent *model.User, subId int, mode string) (DeleteResult, error) {
	subUser, subProfile, _, err := s.ownSub(parent, subId)
	if err != nil {
		return DeleteResult{}, err
	}
	return s.deleteSub(subUser, subProfile, parent.Id, mode)
}

// deleteSub is the shared core of DeleteSub (parent-initiated) and the
// admin DeleteReseller path for a sub: the settlement always lands on the
// sub's PARENT, whoever asked for the delete, because the parent is whose
// wallet the carve came out of.
//
// THE SETTLEMENT MATH. Let rawBurned be the sub's clients' total RAW
// consumed traffic: for each ledger row, AllTime − AllTimeBase (the same
// monotonic, reset-proof figure RefundDeleted settles on), snapshotted
// BEFORE any row is removed, clamped at 0 per account. An account whose
// consumption is unknown (no traffic row) counts as FULLY burned — its
// whole raw charge — mirroring RefundDeleted's rule that unknown
// consumption withholds the refund rather than assuming zero.
//
//	recovery = max(0, sub.AllowanceBytes − rawBurned)
//	parent.SpentBytes = max(0, parent.SpentBytes + transferredRaw − recovery)
//
// In CASCADE mode transferredRaw is 0: the accounts are deleted through
// cascadeClients (the same path DeleteReseller's cascade uses), so what
// remains of the parent's carve commitment is exactly the burned part.
//
// In KEEP mode the accounts survive as the PARENT's: every ledger row's
// UserId becomes the parent, and every transferred account's RAW charge is
// added to the parent's global SpentBytes (transferredRaw) so the charge
// the parent now holds is actually on their wallet — a later deduct or
// delete of that account refunds against a spent figure that includes it.
// For an account charged out of one of the SUB's silos, the raw charge is
// floor(ChargedBytes / the silo's coefficient): the row's ChargedBytes is
// rewritten to that raw figure and its SiloId cleared (the bucket it names
// dies with the sub — dropReseller deletes the sub's silo rows), so the
// account continues life as an ordinary global-wallet account of the
// parent. This conversion is an approximation by construction: the ceil
// in applyCoeff means the raw figure can be a byte or two under the true
// raw quota, and the floor direction guarantees it is never over.
func (s *ResellerService) deleteSub(subUser *model.User, subProfile *model.ResellerProfile, actorId int, mode string) (DeleteResult, error) {
	db := database.GetDB()
	parentId := subProfile.ParentId

	var rows []model.ResellerClient
	if err := db.Where("user_id = ?", subUser.Id).Find(&rows).Error; err != nil {
		return DeleteResult{}, err
	}
	if len(rows) > 0 && mode != DeleteModeKeep && mode != DeleteModeCascade {
		return DeleteResult{}, fmt.Errorf("%w (%d)", ErrResellerHasClients, len(rows))
	}

	// Consumption is read BEFORE anything is removed: deleting an account
	// takes its client_traffics row (and with it AllTime) with it, which
	// is the whole reason UsageSnapshot exists.
	emails := make([]string, 0, len(rows))
	for _, rc := range rows {
		emails = append(emails, rc.Email)
	}
	usage, err := s.UsageSnapshot(emails)
	if err != nil {
		return DeleteResult{}, err
	}
	rawBurned := int64(0)
	for _, rc := range rows {
		allTime, known := usage[emailKey(rc.Email)]
		if !known {
			silo, _ := s.siloById(rc.SiloId)
			rawBurned += rawFromChargedFloor(rc.ChargedBytes, siloCoeff(silo))
			continue
		}
		consumed := allTime - rc.AllTimeBase
		if consumed < 0 {
			consumed = 0
		}
		rawBurned += consumed
	}

	res := DeleteResult{Protocols: map[model.Protocol]bool{}}
	var transferredRaw int64
	if len(rows) > 0 {
		switch mode {
		case DeleteModeCascade:
			cres, err := s.cascadeClients(rows)
			if err != nil {
				return cres, err // stop before settling/dropping: a retry is possible
			}
			res = cres
		case DeleteModeKeep:
			err := db.Transaction(func(tx *gorm.DB) error {
				for _, rc := range rows {
					updates := map[string]any{"user_id": parentId}
					raw := rc.ChargedBytes
					if rc.SiloId > 0 {
						silo, _ := s.siloById(rc.SiloId)
						raw = rawFromChargedFloor(rc.ChargedBytes, siloCoeff(silo))
						updates["charged_bytes"] = raw
						updates["silo_id"] = 0
					}
					transferredRaw += raw
					if err := tx.Model(&model.ResellerClient{}).
						Where("email = ?", rc.Email).Updates(updates).Error; err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return res, err
			}
		}
	}

	recovery := subProfile.AllowanceBytes - rawBurned
	if recovery < 0 {
		recovery = 0
	}
	if parentId > 0 {
		err := db.Transaction(func(tx *gorm.DB) error {
			p := &model.ResellerProfile{}
			if err := tx.Model(&model.ResellerProfile{}).
				Where("user_id = ?", parentId).First(p).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return nil // the parent is gone too: nothing to settle to
				}
				return err
			}
			next := p.SpentBytes + transferredRaw - recovery
			if next < 0 {
				next = 0
			}
			return tx.Model(&model.ResellerProfile{}).Where("user_id = ?", parentId).
				Update("spent_bytes", next).Error
		})
		if err != nil {
			return res, err
		}
	}
	if err := s.dropReseller(subUser.Id); err != nil {
		return res, err
	}
	if parentId > 0 {
		s.logTransaction(parentId, actorId, ResellerTxSubRecover, recovery, detailJSON(map[string]any{
			"subUserId":        subUser.Id,
			"subUsername":      subUser.Username,
			"mode":             mode,
			"rawBurnedBytes":   rawBurned,
			"transferredBytes": transferredRaw,
		}))
	}
	s.logTransaction(subUser.Id, actorId, ResellerTxDelete, 0, detailJSON(map[string]any{
		"username": subUser.Username,
		"mode":     mode,
		"parentId": parentId,
		"deleted":  res.Deleted,
		"kept":     res.Kept,
	}))
	return res, nil
}
