package service

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"

	"gorm.io/gorm"
)

// --- account templates ----------------------------------------------------------
//
// A template is a ready-made account shape (volume, duration, inbounds) an
// admin defines and assigns to resellers. For a TemplateOnly reseller it is
// the ONLY way to create an account; for anyone else it is an optional
// shortcut. Either way, when a create names a template the server forces the
// account's volume and expiry from it — the posted values are overridden,
// never trusted — and Quote prices the TEMPLATE's volume, because the forcing
// happens inside PrepareClientCreate before the quote is taken.

var (
	ErrTemplateNotFound    = errors.New("template not found")
	ErrTemplateRequired    = errors.New("you must create this account from one of your assigned templates")
	ErrTemplateNotAssigned = errors.New("that template is not assigned to you")
	ErrTemplateInbound     = errors.New("that template cannot be sold on this inbound")
)

// TemplateSpec is a template as the UI submits it. TotalGB is BYTES (see
// model.AccountTemplate); the controller converts the GB the admin typed.
type TemplateSpec struct {
	Name         string
	TotalGB      int64
	DurationDays int
	// Price is the template's flat sale price (phase 2.7); 0 = fall back to
	// the selling reseller's per-GB pricing at charge time.
	Price      float64
	InboundIds []int
}

// TemplateView is a template as the pages show it: the stored row with its
// inbound list decoded.
type TemplateView struct {
	Id           int     `json:"id"`
	Name         string  `json:"name"`
	TotalGB      int64   `json:"totalGb"`
	DurationDays int     `json:"durationDays"`
	Price        float64 `json:"price"`
	InboundIds   []int   `json:"inboundIds"`
	CreatedBy    int     `json:"createdBy"`
}

func templateView(t *model.AccountTemplate) TemplateView {
	ids := decodeTemplateInbounds(t.InboundIds)
	if ids == nil {
		ids = []int{} // marshal as [], not null: the UI ticks against it
	}
	return TemplateView{
		Id: t.Id, Name: t.Name, TotalGB: t.TotalGB,
		DurationDays: t.DurationDays, Price: t.Price, InboundIds: ids, CreatedBy: t.CreatedBy,
	}
}

// encodeTemplateInbounds renders a template's inbound set for storage. Sorted
// and deduped so two saves of the same set store the same string.
func encodeTemplateInbounds(ids []int) string {
	seen := map[int]bool{}
	out := make([]int, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// decodeTemplateInbounds reads a stored inbound set. A blob that will not
// parse proves nothing sellable, so it reads as the empty set — which, for a
// template, means "sellable nowhere" and refuses creates rather than opening
// them up.
func decodeTemplateInbounds(raw string) []int {
	var ids []int
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil
	}
	return ids
}

func validateTemplateSpec(spec TemplateSpec) (TemplateSpec, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if spec.Name == "" {
		return spec, errors.New("template name is required")
	}
	if spec.TotalGB < 0 {
		return spec, ErrInvalidQuota
	}
	if spec.DurationDays < 0 {
		return spec, errors.New("template duration cannot be negative")
	}
	if spec.Price < 0 {
		return spec, errors.New("template price cannot be negative")
	}
	return spec, nil
}

// manageableTemplate loads a template the caller may touch, or reports it as
// not found — the same scoping as manageable() for resellers: a super admin
// sees every template, anyone else only the ones they created, and not-found
// rather than forbidden so the endpoint cannot enumerate other admins'
// templates.
func (s *ResellerService) manageableTemplate(caller *model.User, id int) (*model.AccountTemplate, error) {
	if caller == nil {
		return nil, ErrTemplateNotFound
	}
	t := &model.AccountTemplate{}
	if err := database.GetDB().Model(&model.AccountTemplate{}).
		Where("id = ?", id).First(t).Error; err != nil {
		return nil, ErrTemplateNotFound
	}
	if !caller.IsSuperAdmin && t.CreatedBy != caller.Id {
		return nil, ErrTemplateNotFound
	}
	return t, nil
}

// GetTemplates lists the templates this caller may manage.
func (s *ResellerService) GetTemplates(caller *model.User) ([]TemplateView, error) {
	if caller == nil {
		return []TemplateView{}, nil
	}
	q := database.GetDB().Model(&model.AccountTemplate{})
	if !caller.IsSuperAdmin {
		q = q.Where("created_by = ?", caller.Id)
	}
	var rows []model.AccountTemplate
	if err := q.Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]TemplateView, 0, len(rows))
	for i := range rows {
		out = append(out, templateView(&rows[i]))
	}
	return out, nil
}

// AddTemplate creates a template owned by the caller.
func (s *ResellerService) AddTemplate(caller *model.User, spec TemplateSpec) (*model.AccountTemplate, error) {
	if caller == nil {
		return nil, ErrTemplateNotFound
	}
	spec, err := validateTemplateSpec(spec)
	if err != nil {
		return nil, err
	}
	t := &model.AccountTemplate{
		Name:         spec.Name,
		TotalGB:      spec.TotalGB,
		DurationDays: spec.DurationDays,
		Price:        spec.Price,
		InboundIds:   encodeTemplateInbounds(spec.InboundIds),
		CreatedBy:    caller.Id,
	}
	if err := database.GetDB().Create(t).Error; err != nil {
		return nil, err
	}
	return t, nil
}

// UpdateTemplate edits a template the caller manages. The Updates map names
// every editable column explicitly, so nothing un-posted (CreatedBy above
// all) can be rewritten by a save.
func (s *ResellerService) UpdateTemplate(caller *model.User, id int, spec TemplateSpec) error {
	t, err := s.manageableTemplate(caller, id)
	if err != nil {
		return err
	}
	spec, err = validateTemplateSpec(spec)
	if err != nil {
		return err
	}
	return database.GetDB().Model(&model.AccountTemplate{}).Where("id = ?", t.Id).
		Updates(map[string]any{
			"name":          spec.Name,
			"total_gb":      spec.TotalGB,
			"duration_days": spec.DurationDays,
			"price":         spec.Price,
			"inbound_ids":   encodeTemplateInbounds(spec.InboundIds),
		}).Error
}

// DeleteTemplate removes a template the caller manages and every assignment
// of it: an assignment pointing at a template that no longer exists would
// otherwise linger and fail closed in confusing ways at create time.
func (s *ResellerService) DeleteTemplate(caller *model.User, id int) error {
	t, err := s.manageableTemplate(caller, id)
	if err != nil {
		return err
	}
	return database.GetDB().Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("template_id = ?", t.Id).Delete(&model.ResellerTemplate{}).Error; err != nil {
			return err
		}
		return tx.Where("id = ?", t.Id).Delete(&model.AccountTemplate{}).Error
	})
}

// assertTemplatesManageable refuses template ids the caller may not hand out:
// a non-super admin assigning another admin's template to their reseller
// would put a selling shape they do not own into someone else's hands.
func (s *ResellerService) assertTemplatesManageable(caller *model.User, ids []int) error {
	for _, id := range ids {
		if _, err := s.manageableTemplate(caller, id); err != nil {
			return err
		}
	}
	return nil
}

// AssignedTemplateIds is the set of templates assigned to one reseller.
func (s *ResellerService) AssignedTemplateIds(resellerUserId int) ([]int, error) {
	var ids []int
	err := database.GetDB().Model(&model.ResellerTemplate{}).
		Where("reseller_user_id = ?", resellerUserId).
		Order("template_id asc").Pluck("template_id", &ids).Error
	if err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []int{}
	}
	return ids, nil
}

// SetResellerTemplates replaces a reseller's template assignments with exactly
// the given set. The caller must manage BOTH the reseller and every template
// named; the reseller half is enforced by the callers (Add/UpdateReseller run
// under manageable / creation), the template half here.
func (s *ResellerService) SetResellerTemplates(caller *model.User, resellerUserId int, ids []int) error {
	if err := s.assertTemplatesManageable(caller, ids); err != nil {
		return err
	}
	db := database.GetDB()
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("reseller_user_id = ?", resellerUserId).
			Delete(&model.ResellerTemplate{}).Error; err != nil {
			return err
		}
		seen := map[int]bool{}
		for _, id := range ids {
			if id <= 0 || seen[id] {
				continue
			}
			seen[id] = true
			if err := tx.Create(&model.ResellerTemplate{
				ResellerUserId: resellerUserId, TemplateId: id,
			}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// TemplatesForReseller lists a reseller's assigned templates, for the
// template picker in their client create form. Only theirs: the ids come from
// the assignment table keyed on their own user id, so there is no id in the
// request to aim at another reseller's set.
func (s *ResellerService) TemplatesForReseller(user *model.User) ([]TemplateView, error) {
	if user == nil || !user.IsReseller {
		return []TemplateView{}, nil
	}
	ids, err := s.AssignedTemplateIds(user.Id)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return []TemplateView{}, nil
	}
	var rows []model.AccountTemplate
	if err := database.GetDB().Model(&model.AccountTemplate{}).
		Where("id IN (?)", ids).Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]TemplateView, 0, len(rows))
	for i := range rows {
		out = append(out, templateView(&rows[i]))
	}
	return out, nil
}

// applyTemplateForCreate enforces the template rules on one client create and
// rewrites the posted client to the template's shape. It runs inside
// PrepareClientCreate BEFORE Quote, so the wallet prices the template's
// volume and a refusal here charges nothing.
//
// DaysPerGB precedence: when the profile also carries DaysPerGB > 0, Quote's
// forcedExpiry derives the duration from the charged volume and overwrites
// the expiry — the operator's harder, balance-coupled rule wins over the
// template's DurationDays, which is therefore only written when DaysPerGB is
// unset. The template's VOLUME applies either way.
// It returns the template in force (nil for a manual create) so the caller
// can snapshot its flat Price on the sale row (phase 2.7): the price must be
// read from the template as it stood at charge time, and this is the one
// place that already loaded it for exactly this create.
func (s *ResellerService) applyTemplateForCreate(profile *model.ResellerProfile, templateId int, inboundIds []int, cm map[string]any, now time.Time) (*model.AccountTemplate, error) {
	// The picker key is the form's, not the account's: never let it ride into
	// the stored settings blob.
	delete(cm, "templateId")

	if templateId <= 0 {
		if profile.TemplateOnly {
			return nil, ErrTemplateRequired
		}
		return nil, nil
	}
	t := &model.AccountTemplate{}
	if err := database.GetDB().Model(&model.AccountTemplate{}).
		Where("id = ?", templateId).First(t).Error; err != nil {
		// A template that does not exist is, to this reseller, one they were
		// not assigned: same answer either way, so the create path cannot be
		// used to probe which template ids exist.
		return nil, ErrTemplateNotAssigned
	}
	assigned, err := s.AssignedTemplateIds(profile.UserId)
	if err != nil {
		return nil, err
	}
	ok := false
	for _, id := range assigned {
		if id == templateId {
			ok = true
			break
		}
	}
	if !ok {
		return nil, ErrTemplateNotAssigned
	}
	allowed := map[int]bool{}
	for _, id := range decodeTemplateInbounds(t.InboundIds) {
		allowed[id] = true
	}
	for _, id := range inboundIds {
		if id > 0 && !allowed[id] {
			return nil, ErrTemplateInbound
		}
	}
	cm["totalGB"] = float64(t.TotalGB)
	if profile.DaysPerGB <= 0 {
		if t.DurationDays > 0 {
			cm["expiryTime"] = float64(now.Add(time.Duration(t.DurationDays) * 24 * time.Hour).UnixMilli())
		} else {
			cm["expiryTime"] = float64(0)
		}
	}
	return t, nil
}
