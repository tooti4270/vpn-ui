package service

import (
	"errors"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"

	"gorm.io/gorm"
)

// Permission profiles (phase 2.1): named masks + client scope, layered over an
// admin's stored mask. The CRUD here is reachable only by a super admin
// (enforced at the route, like the rest of AdminService); the resolution and
// scope helpers are the read side every gate goes through.

var (
	ErrProfileNotFound   = errors.New("permission profile not found")
	ErrProfileNameTaken  = errors.New("that profile name is already taken")
	ErrProfileNameNeeded = errors.New("profile name is required")
	ErrProfileInUse      = errors.New("this profile is assigned to admin(s); unassign it before deleting")
)

// PermissionProfileView is a profile as shown to the UI, mirroring AdminView:
// permission slugs on the wire, never the raw mask.
type PermissionProfileView struct {
	Id          int      `json:"id"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	ClientScope string   `json:"clientScope"`
	UserCount   int64    `json:"userCount"`
}

func toProfileView(p *model.PermissionProfile, users int64) PermissionProfileView {
	slugs := p.Permissions.Slugs()
	if slugs == nil {
		slugs = []string{}
	}
	return PermissionProfileView{
		Id: p.Id, Name: p.Name, Permissions: slugs,
		ClientScope: model.NormalizeClientScope(p.ClientScope), UserCount: users,
	}
}

// ProfileById loads one profile, or ErrProfileNotFound.
func (s *AdminService) ProfileById(id int) (*model.PermissionProfile, error) {
	p := &model.PermissionProfile{}
	err := database.GetDB().Model(&model.PermissionProfile{}).Where("id = ?", id).First(p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrProfileNotFound
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ListProfiles lists every profile with how many admins are assigned to it.
func (s *AdminService) ListProfiles() ([]PermissionProfileView, error) {
	db := database.GetDB()
	var profiles []*model.PermissionProfile
	if err := db.Model(&model.PermissionProfile{}).Order("id asc").Find(&profiles).Error; err != nil {
		return nil, err
	}
	type countRow struct {
		ProfileId int
		N         int64
	}
	var rows []countRow
	if err := db.Model(model.User{}).Select("profile_id as profile_id, count(*) as n").
		Where("profile_id > 0").Group("profile_id").Scan(&rows).Error; err != nil {
		return nil, err
	}
	counts := make(map[int]int64, len(rows))
	for _, r := range rows {
		counts[r.ProfileId] = r.N
	}
	out := make([]PermissionProfileView, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, toProfileView(p, counts[p.Id]))
	}
	return out, nil
}

func (s *AdminService) profileNameTaken(db *gorm.DB, name string, exceptId int) (bool, error) {
	var n int64
	q := db.Model(&model.PermissionProfile{}).Where("name = ?", name)
	if exceptId > 0 {
		q = q.Where("id != ?", exceptId)
	}
	if err := q.Count(&n).Error; err != nil {
		return false, err
	}
	return n > 0, nil
}

// CreateProfile adds a profile. The scope is normalized onto all/own.
func (s *AdminService) CreateProfile(name string, perms model.Permission, scope string) (*model.PermissionProfile, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, ErrProfileNameNeeded
	}
	db := database.GetDB()
	taken, err := s.profileNameTaken(db, name, 0)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, ErrProfileNameTaken
	}
	p := &model.PermissionProfile{Name: name, Permissions: perms, ClientScope: model.NormalizeClientScope(scope)}
	if err := db.Create(p).Error; err != nil {
		return nil, err
	}
	return p, nil
}

// UpdateProfile edits a profile in place. Every admin assigned to it picks the
// new mask/scope up on their next request, because the session re-resolves
// the profile each time the user row is loaded.
func (s *AdminService) UpdateProfile(id int, name string, perms model.Permission, scope string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return ErrProfileNameNeeded
	}
	db := database.GetDB()
	if _, err := s.ProfileById(id); err != nil {
		return err
	}
	taken, err := s.profileNameTaken(db, name, id)
	if err != nil {
		return err
	}
	if taken {
		return ErrProfileNameTaken
	}
	return db.Model(&model.PermissionProfile{}).Where("id = ?", id).Updates(map[string]any{
		"name": name, "permissions": perms, "client_scope": model.NormalizeClientScope(scope),
	}).Error
}

// DeleteProfile removes a profile. It REFUSES while any admin is assigned to
// it (block-with-error, chosen over silently detaching: an admin whose
// profile vanished would fall back to their stored mask, which may be wider
// or narrower than anyone intended, with no trace of the change).
func (s *AdminService) DeleteProfile(id int) error {
	db := database.GetDB()
	if _, err := s.ProfileById(id); err != nil {
		return err
	}
	var n int64
	if err := db.Model(model.User{}).Where("profile_id = ?", id).Count(&n).Error; err != nil {
		return err
	}
	if n > 0 {
		return ErrProfileInUse
	}
	return db.Where("id = ?", id).Delete(&model.PermissionProfile{}).Error
}

// ResolveProfile populates user.ResolvedProfile from the database, the step
// model.Can needs and cannot do itself (the database package imports model,
// not the other way round). A missing profile row resolves to nil, which
// leaves the stored mask in charge — a dangling ProfileId must not lock an
// admin out of everything, and DeleteProfile refuses to create one anyway.
// Resellers are never resolved: their mask is derived from the role.
func (s *AdminService) ResolveProfile(user *model.User) {
	if user == nil {
		return
	}
	user.ResolvedProfile = nil
	if user.ProfileId <= 0 || user.IsReseller {
		return
	}
	p, err := s.ProfileById(user.ProfileId)
	if err != nil {
		return
	}
	user.ResolvedProfile = p
}

// ClientScopeFor is the caller's client scope, resolved FRESH from the
// database rather than from user.ResolvedProfile, so service-layer list
// filtering answers correctly even for a user row a test or a background job
// built by hand. Super admins and resellers are ALL by definition here
// (a reseller's real scope is their ledger, applied by their own branches).
func (s *AdminService) ClientScopeFor(user *model.User) string {
	if user == nil || user.IsSuperAdmin || user.IsReseller || user.ProfileId <= 0 {
		return model.ClientScopeAll
	}
	p, err := s.ProfileById(user.ProfileId)
	if err != nil {
		return model.ClientScopeAll
	}
	return model.NormalizeClientScope(p.ClientScope)
}

// IsOwnScope reports whether this admin is under OWN client scope.
func (s *AdminService) IsOwnScope(user *model.User) bool {
	return s.ClientScopeFor(user) == model.ClientScopeOwn
}

// ManagedResellerIds is the set of reseller user ids this admin created
// (ResellerProfile.CreatedBy == user.Id): the resellers they "manage" for
// OWN-scope purposes, the same notion ResellerService.manageable enforces.
func (s *AdminService) ManagedResellerIds(userId int) (map[int]bool, error) {
	var ids []int
	err := database.GetDB().Model(&model.ResellerProfile{}).
		Where("created_by = ?", userId).Pluck("user_id", &ids).Error
	if err != nil {
		return nil, err
	}
	out := make(map[int]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// OwnsClientForAdmin answers the admin form of "is this client yours", with
// the caller's client scope applied:
//
//   - ALL scope: exactly the historical answer, CanAccessClientEmail (a grant
//     on any inbound serving the client).
//   - OWN scope: (a) a HOUSE client (no ResellerClient ledger row) on an
//     inbound the admin can access, or (b) a client owned by a reseller this
//     admin manages (CreatedBy == their id). A client owned by ANOTHER
//     admin's reseller is not theirs even when it sits on an inbound they
//     hold — that is the whole point of the scope.
//
// Super admins own everything; callers normally short-circuit them first,
// but the answer is correct if they do not. Resellers must NOT be asked here:
// their ownership is OwnsClientEmail, which replaces this check for them.
func (s *AdminService) OwnsClientForAdmin(user *model.User, email string) (bool, error) {
	if user == nil {
		return false, nil
	}
	if user.IsSuperAdmin {
		return true, nil
	}
	if !s.IsOwnScope(user) {
		return s.CanAccessClientEmail(email, user.Id)
	}
	owner, err := (&ResellerService{}).ClientOwner(email)
	if err != nil {
		return false, err
	}
	if owner != nil {
		managed, err := s.ManagedResellerIds(user.Id)
		if err != nil {
			return false, err
		}
		return managed[owner.UserId], nil
	}
	return s.CanAccessClientEmail(email, user.Id)
}

// ManagedOwnedEmails is every client email owned by a reseller this admin
// manages, lower-cased like ResellerService.OwnedEmails. For OWN-scope list
// filtering: those clients stay visible alongside the house's.
func (s *AdminService) ManagedOwnedEmails(userId int) (map[string]bool, error) {
	managed, err := s.ManagedResellerIds(userId)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	if len(managed) == 0 {
		return out, nil
	}
	ids := make([]int, 0, len(managed))
	for id := range managed {
		ids = append(ids, id)
	}
	var emails []string
	err = database.GetDB().Model(&model.ResellerClient{}).
		Where("user_id IN (?)", ids).Pluck("email", &emails).Error
	if err != nil {
		return nil, err
	}
	for _, e := range emails {
		out[strings.ToLower(e)] = true
	}
	return out, nil
}
