package service

import (
	"errors"
	"math"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"

	"gorm.io/gorm"
)

// --- per-inbound balance silos (phase 2.2) --------------------------------------
//
// A silo is a separate allowance bucket for ONE inbound of ONE reseller.
// Accounts created on that inbound are charged to the bucket instead of the
// reseller's global wallet; accounts on inbounds with no silo use the global
// wallet exactly as before. The bucket an account belongs to is decided ONCE,
// at its first charge, and stored on its ledger row (ResellerClient.SiloId):
// every later movement for that account — edit, reset, bulk op, delete
// refund — routes by that stored id, never by the inbound a later request
// happens to address, so an account can never drift between buckets.
//
// UNITS. Everything a silo stores (AllowanceBytes, SpentBytes) and everything
// a silo account's ledger row stores (ResellerClient.ChargedBytes) is in
// CHARGED UNITS: ceil(rawBytes × Coefficient). Quotas, consumption and every
// other traffic figure in the panel stay RAW bytes; the conversion happens
// at exactly the places in this file and Quote, and nowhere else. That keeps
// a silo's SpentBytes directly comparable to its AllowanceBytes, and the
// global wallet untouched for accounts that never enter a silo.
//
// The profile's Unlimited flag does NOT bypass a silo, and the Phase 1 caps
// (MaxClients / MaxCreateGB / MinCreateGB / MinAddGB) and the Phase 1.4
// cutoff stay GLOBAL: they judge the reseller, not a bucket. Silo exhaustion
// therefore blocks only creates (and priced edits/resets/bulk adds) routed
// to that one inbound; the reseller's other inbounds and their global wallet
// are unaffected, and the cutoff worker never looks at silos.

var (
	ErrSiloNotFound       = errors.New("silo not found")
	ErrSiloExists         = errors.New("this reseller already has a silo for that inbound")
	ErrSiloInUse          = errors.New("this silo still holds balance or accounts; it cannot be deleted")
	ErrSiloBadCoefficient = errors.New("a silo coefficient must be greater than zero")
	ErrSiloBadAllowance   = errors.New("a silo allowance cannot be negative")
	ErrSiloInbound        = errors.New("a silo's inbound must be one assigned to this reseller")
)

// siloCoeff is a silo's effective coefficient: a stored value of 0 or less
// (a row written before the column existed, a bad direct edit) reads as 1,
// the neutral weight, never as "free" or as a divisor by zero.
func siloCoeff(s *model.ResellerSilo) float64 {
	if s == nil || s.Coefficient <= 0 {
		return 1
	}
	return s.Coefficient
}

// applyCoeff converts RAW bytes into charged units: ceil(raw × coeff),
// saturating at MaxInt64 rather than wrapping (a wrapped charge would read
// as a refund). coeff 1 is the identity, returned without touching floats so
// the global wallet's arithmetic stays exact.
func applyCoeff(raw int64, coeff float64) int64 {
	if raw <= 0 || coeff <= 0 || coeff == 1 {
		if raw < 0 {
			return raw
		}
		return raw
	}
	units := math.Ceil(float64(raw) * coeff)
	if units >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(units)
}

// rawFromCharged converts charged units back to the raw-byte figure they
// were charged from, as closely as the ceiling in applyCoeff allows:
// ceil(charged / coeff). Used by Quote's deduct path, whose clamps
// (NewTotal, Consumed) are stated in raw bytes.
func rawFromCharged(charged int64, coeff float64) int64 {
	if charged <= 0 || coeff <= 0 || coeff == 1 {
		return charged
	}
	raw := math.Ceil(float64(charged) / coeff)
	if raw >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(raw)
}

// SiloAvailableBytes is what a silo may still commit, clamped at both ends
// exactly like AvailableBytes for the global wallet.
func SiloAvailableBytes(s model.ResellerSilo) int64 {
	spent := s.SpentBytes
	if spent < 0 {
		spent = 0
	}
	available := s.AllowanceBytes - spent
	if available < 0 {
		return 0
	}
	return available
}

// effectiveSiloId is the bucket a stored SiloId actually routes to: the
// silo itself when it loaded, the global wallet (0) when it did not.
func effectiveSiloId(stored int, silo *model.ResellerSilo) int {
	if silo == nil {
		return 0
	}
	return stored
}

// siloForInbound loads the silo claiming (reseller, inbound), or nil when
// there is none — the global-wallet case, which is not an error.
func (s *ResellerService) siloForInbound(resellerId, inboundId int) (*model.ResellerSilo, error) {
	if inboundId <= 0 {
		return nil, nil
	}
	silo := &model.ResellerSilo{}
	err := database.GetDB().Model(&model.ResellerSilo{}).
		Where("reseller_id = ? AND inbound_id = ?", resellerId, inboundId).First(silo).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return silo, nil
}

// siloById loads a silo by its row id; 0 (and a missing row) is the global
// wallet, reported as nil with no error so routing by a ledger row's SiloId
// degrades to the wallet rather than failing the operation. A row deleted
// out from under a live account cannot happen through the UI (deletion is
// blocked while any ledger row references the silo), so a miss here is a
// hand-edited database, and the wallet is the bucket an admin can repair.
func (s *ResellerService) siloById(id int) (*model.ResellerSilo, error) {
	if id <= 0 {
		return nil, nil
	}
	silo := &model.ResellerSilo{}
	err := database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", id).First(silo).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return silo, nil
}

// silosForReseller lists one reseller's silos, inbound order, no scoping:
// callers scope first (manageable, or the reseller themselves).
func (s *ResellerService) silosForReseller(resellerId int) ([]model.ResellerSilo, error) {
	var silos []model.ResellerSilo
	err := database.GetDB().Model(&model.ResellerSilo{}).
		Where("reseller_id = ?", resellerId).Order("inbound_id asc").Find(&silos).Error
	return silos, err
}

// addSiloSpent moves a silo's spent counter, with the same contract as
// addSpent for the global wallet: a DEBIT re-checks the bucket's headroom in
// the same statement (the atomic guard against concurrent creates both
// passing Quote's earlier read), refunds are never blocked.
func addSiloSpent(tx *gorm.DB, siloId int, delta int64) error {
	if delta == 0 {
		return nil
	}
	q := tx.Model(&model.ResellerSilo{}).Where("id = ?", siloId)
	if delta > 0 {
		q = q.Where("spent_bytes + ? <= allowance_bytes", delta)
	}
	res := q.Update("spent_bytes", gorm.Expr("spent_bytes + ?", delta))
	if res.Error != nil {
		return res.Error
	}
	if delta > 0 && res.RowsAffected == 0 {
		return ErrInsufficientBalance
	}
	return nil
}

// restoreSiloSpent is addSiloSpent without the headroom guard, for undoing a
// move that already happened (see restoreSpent for why a rollback must
// never be refused).
func restoreSiloSpent(tx *gorm.DB, siloId int, delta int64) error {
	if delta == 0 {
		return nil
	}
	return tx.Model(&model.ResellerSilo{}).Where("id = ?", siloId).
		Update("spent_bytes", gorm.Expr("spent_bytes + ?", delta)).Error
}

// addBucketSpent routes one charge movement to the bucket a ticket names:
// the silo when SiloId > 0, the global wallet otherwise.
func addBucketSpent(tx *gorm.DB, userId, siloId int, delta int64) error {
	if siloId > 0 {
		return addSiloSpent(tx, siloId, delta)
	}
	return addSpent(tx, userId, delta)
}

// restoreBucketSpent is addBucketSpent's unguarded rollback counterpart.
func restoreBucketSpent(tx *gorm.DB, userId, siloId int, delta int64) error {
	if siloId > 0 {
		return restoreSiloSpent(tx, siloId, delta)
	}
	return restoreSpent(tx, userId, delta)
}

// --- silo management ------------------------------------------------------------

// SiloView is one silo as the manager UI and the balance breakdown show it.
type SiloView struct {
	Id             int     `json:"id"`
	ResellerId     int     `json:"resellerId"`
	InboundId      int     `json:"inboundId"`
	Remark         string  `json:"remark"`
	AllowanceBytes int64   `json:"allowanceBytes"`
	SpentBytes     int64   `json:"spentBytes"`
	AvailableBytes int64   `json:"availableBytes"`
	Coefficient    float64 `json:"coefficient"`
}

// SiloBalance is the compact per-silo shape BalanceFor embeds.
type SiloBalance struct {
	SiloId         int     `json:"siloId"`
	InboundId      int     `json:"inboundId"`
	AllowanceBytes int64   `json:"allowanceBytes"`
	SpentBytes     int64   `json:"spentBytes"`
	AvailableBytes int64   `json:"availableBytes"`
	Coefficient    float64 `json:"coefficient"`
}

// SiloSpec is the admin-submitted shape of a silo: the inbound, the
// allowance in BYTES (the controller converts the GB it was typed in), and
// the coefficient. SpentBytes is never part of it.
type SiloSpec struct {
	InboundId      int
	AllowanceBytes int64
	Coefficient    float64
}

func siloView(silo model.ResellerSilo, remark string) SiloView {
	return SiloView{
		Id:             silo.Id,
		ResellerId:     silo.ResellerId,
		InboundId:      silo.InboundId,
		Remark:         remark,
		AllowanceBytes: silo.AllowanceBytes,
		SpentBytes:     silo.SpentBytes,
		AvailableBytes: SiloAvailableBytes(silo),
		Coefficient:    siloCoeff(&silo),
	}
}

// siloViews decorates silos with their inbounds' remarks in one query.
func (s *ResellerService) siloViews(silos []model.ResellerSilo) ([]SiloView, error) {
	out := make([]SiloView, 0, len(silos))
	if len(silos) == 0 {
		return out, nil
	}
	ids := make([]int, 0, len(silos))
	for _, silo := range silos {
		ids = append(ids, silo.InboundId)
	}
	var inbounds []*model.Inbound
	if err := database.GetDB().Model(&model.Inbound{}).Select("id", "remark").
		Where("id IN (?)", ids).Find(&inbounds).Error; err != nil {
		return nil, err
	}
	remarks := make(map[int]string, len(inbounds))
	for _, ib := range inbounds {
		remarks[ib.Id] = ib.Remark
	}
	for _, silo := range silos {
		out = append(out, siloView(silo, remarks[silo.InboundId]))
	}
	return out, nil
}

// ListSilos lists a managed reseller's silos. Scoped by manageable(), like
// every other reseller endpoint: another admin's reseller reads as
// not-found, so its silos cannot be enumerated either.
func (s *ResellerService) ListSilos(caller *model.User, resellerId int) ([]SiloView, error) {
	if _, _, err := s.manageable(caller, resellerId); err != nil {
		return nil, err
	}
	silos, err := s.silosForReseller(resellerId)
	if err != nil {
		return nil, err
	}
	return s.siloViews(silos)
}

// ListOwnSilos is the reseller's own read-only view of their silos: it
// resolves the caller as the reseller, so there is no id to aim at anyone
// else with.
func (s *ResellerService) ListOwnSilos(user *model.User) ([]SiloView, error) {
	if user == nil || !user.IsReseller {
		return nil, ErrNotAReseller
	}
	silos, err := s.silosForReseller(user.Id)
	if err != nil {
		return nil, err
	}
	return s.siloViews(silos)
}

// validateSiloSpec checks the fields every silo write shares and that the
// inbound is one ASSIGNED to this reseller: a silo on an inbound the
// reseller cannot sell on could never be charged, only confuse.
func (s *ResellerService) validateSiloSpec(resellerId int, spec SiloSpec) error {
	if spec.AllowanceBytes < 0 {
		return ErrSiloBadAllowance
	}
	if spec.Coefficient <= 0 {
		return ErrSiloBadCoefficient
	}
	var n int64
	err := database.GetDB().Model(&model.InboundAccess{}).
		Where("user_id = ? AND inbound_id = ?", resellerId, spec.InboundId).Count(&n).Error
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrSiloInbound
	}
	return nil
}

// AddSilo creates a silo for a managed reseller. One per (reseller,
// inbound): a second one would make the create-time routing ambiguous.
func (s *ResellerService) AddSilo(caller *model.User, resellerId int, spec SiloSpec) (*model.ResellerSilo, error) {
	if _, _, err := s.manageable(caller, resellerId); err != nil {
		return nil, err
	}
	if err := s.validateSiloSpec(resellerId, spec); err != nil {
		return nil, err
	}
	if existing, err := s.siloForInbound(resellerId, spec.InboundId); err != nil {
		return nil, err
	} else if existing != nil {
		return nil, ErrSiloExists
	}
	silo := &model.ResellerSilo{
		ResellerId:     resellerId,
		InboundId:      spec.InboundId,
		AllowanceBytes: spec.AllowanceBytes,
		Coefficient:    spec.Coefficient,
	}
	if err := database.GetDB().Create(silo).Error; err != nil {
		return nil, err
	}
	s.logTransaction(resellerId, caller.Id, ResellerTxSiloChange, 0, detailJSON(map[string]any{
		"action": "add", "siloId": silo.Id, "inboundId": spec.InboundId,
		"allowanceBytes": spec.AllowanceBytes, "coefficient": spec.Coefficient,
	}))
	return silo, nil
}

// manageableSilo loads a silo the caller may manage, through its reseller:
// the same not-found answer manageable() gives, so a silo id cannot be used
// to reach across admins either.
func (s *ResellerService) manageableSilo(caller *model.User, siloId int) (*model.ResellerSilo, error) {
	silo, err := s.siloById(siloId)
	if err != nil {
		return nil, err
	}
	if silo == nil {
		return nil, ErrSiloNotFound
	}
	if _, _, err := s.manageable(caller, silo.ResellerId); err != nil {
		return nil, ErrSiloNotFound
	}
	return silo, nil
}

// UpdateSilo edits a silo's allowance and coefficient. The inbound is NOT
// editable: moving a bucket to another inbound would strand every account
// already routed to it. SpentBytes is never named in the updates map, so an
// edit cannot reset what the bucket has already sold (the Save()-wipe
// lesson: only the two admin fields are written, one by one).
func (s *ResellerService) UpdateSilo(caller *model.User, siloId int, spec SiloSpec) error {
	silo, err := s.manageableSilo(caller, siloId)
	if err != nil {
		return err
	}
	// The inbound stays the silo's own; the spec's inbound is ignored here
	// except as the assignment check's subject when it names the same one.
	spec.InboundId = silo.InboundId
	if err := s.validateSiloSpec(silo.ResellerId, spec); err != nil {
		return err
	}
	if err := database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", silo.Id).
		Updates(map[string]any{
			"allowance_bytes": spec.AllowanceBytes,
			"coefficient":     spec.Coefficient,
		}).Error; err != nil {
		return err
	}
	s.logTransaction(silo.ResellerId, caller.Id, ResellerTxSiloChange, 0, detailJSON(map[string]any{
		"action": "update", "siloId": silo.Id, "inboundId": silo.InboundId,
		"allowanceBytes": spec.AllowanceBytes, "coefficient": spec.Coefficient,
	}))
	return nil
}

// DeleteSilo removes a silo, but only an EMPTY, UNREFERENCED one: while
// SpentBytes > 0 the bucket still holds committed balance whose accounts
// would lose their home, and while any ledger row references it those
// accounts' future refunds would have nowhere to land. Both read as one
// clear refusal; the admin settles or deletes the accounts first.
func (s *ResellerService) DeleteSilo(caller *model.User, siloId int) error {
	silo, err := s.manageableSilo(caller, siloId)
	if err != nil {
		return err
	}
	if silo.SpentBytes > 0 {
		return ErrSiloInUse
	}
	var refs int64
	if err := database.GetDB().Model(&model.ResellerClient{}).
		Where("silo_id = ?", silo.Id).Count(&refs).Error; err != nil {
		return err
	}
	if refs > 0 {
		return ErrSiloInUse
	}
	if err := database.GetDB().Where("id = ?", silo.Id).Delete(&model.ResellerSilo{}).Error; err != nil {
		return err
	}
	s.logTransaction(silo.ResellerId, caller.Id, ResellerTxSiloChange, 0, detailJSON(map[string]any{
		"action": "delete", "siloId": silo.Id, "inboundId": silo.InboundId,
	}))
	return nil
}
