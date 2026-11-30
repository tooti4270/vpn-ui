package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-gonic/gin"
)

// adminForm is the add/edit payload. Bodies arrive form-urlencoded (axios
// Qs.stringify's everything), so these bind by `form` tag via ShouldBind, never
// ShouldBindJSON. Permissions arrive as repeated `permissions` keys, which is what
// Qs's arrayFormat:'repeat' emits for an array.
type adminForm struct {
	Id           int      `json:"id" form:"id"`
	Username     string   `json:"username" form:"username"`
	Password     string   `json:"password" form:"password"`
	Nickname     string   `json:"nickname" form:"nickname"`
	Enable       bool     `json:"enable" form:"enable"`
	IsSuperAdmin bool     `json:"isSuperAdmin" form:"isSuperAdmin"`
	Permissions  []string `json:"permissions" form:"permissions"`
	// ProfileId assigns a permission profile (0 = none, the default the form
	// sends when the select is left on "No profile").
	ProfileId int `json:"profileId" form:"profileId"`
	// InboundIds arrives as repeated `inboundIds` keys (Qs arrayFormat:'repeat').
	// A blank entry is how the UI sends "none": an omitted field would bind as nil
	// and could not be told apart from "leave alone".
	InboundIds []string `json:"inboundIds" form:"inboundIds"`
}

// inboundIds parses the wire form's ids, dropping blanks and unparseable entries
// rather than failing the whole save over one bad value.
func (f *adminForm) inboundIds() []int {
	out := make([]int, 0, len(f.InboundIds))
	for _, raw := range f.InboundIds {
		if raw == "" {
			continue
		}
		if id, err := strconv.Atoi(raw); err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return out
}

// spec maps the wire form onto the service's shape.
func (f *adminForm) spec() service.AdminSpec {
	return service.AdminSpec{
		Username:     f.Username,
		Password:     f.Password,
		Nickname:     f.Nickname,
		Permissions:  model.PermissionsFromSlugs(f.Permissions),
		Enable:       f.Enable,
		IsSuperAdmin: f.IsSuperAdmin,
		ProfileId:    f.ProfileId,
		InboundIds:   f.inboundIds(),
	}
}

// AdminController serves the Admins CRUD. Every route is super-admin only; the
// gating lives on the group below, not in the handlers.
type AdminController struct {
	BaseController

	adminService service.AdminService
}

// NewAdminController creates an AdminController and initializes its routes.
func NewAdminController(g *gin.RouterGroup) *AdminController {
	a := &AdminController{}
	a.initRouter(g)
	return a
}

func (a *AdminController) initRouter(g *gin.RouterGroup) {
	g = g.Group("/admins")
	g.Use(requireSuperAdmin())

	g.GET("/list", a.list)
	g.GET("/permissions", a.permissions)
	g.GET("/inbounds", a.inbounds)
	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.del)
	g.POST("/reassign/:from/:to", a.reassign)

	// Permission profiles (phase 2.1). Same super-admin group: profiles are
	// panel-global and a profile can carry any bit, so managing them is
	// exactly as sensitive as managing admins themselves.
	g.GET("/profiles/list", a.listProfiles)
	g.POST("/profiles/add", a.addProfile)
	g.POST("/profiles/update/:id", a.updateProfile)
	g.POST("/profiles/del/:id", a.delProfile)
}

// profileForm is the profile add/edit payload, shaped like adminForm:
// permissions arrive as repeated `permissions` slug keys.
type profileForm struct {
	Name        string   `json:"name" form:"name"`
	Permissions []string `json:"permissions" form:"permissions"`
	ClientScope string   `json:"clientScope" form:"clientScope"`
}

func (a *AdminController) listProfiles(c *gin.Context) {
	profiles, err := a.adminService.ListProfiles()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.profiles"), err)
		return
	}
	jsonObj(c, profiles, nil)
}

func (a *AdminController) addProfile(c *gin.Context) {
	form := &profileForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.addProfile"), err)
		return
	}
	_, err := a.adminService.CreateProfile(form.Name,
		model.PermissionsFromSlugs(form.Permissions), form.ClientScope)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.addProfile"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.admins.addProfile"), nil)
}

func (a *AdminController) updateProfile(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.editProfile"), err)
		return
	}
	form := &profileForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.editProfile"), err)
		return
	}
	if err := a.adminService.UpdateProfile(id, form.Name,
		model.PermissionsFromSlugs(form.Permissions), form.ClientScope); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.editProfile"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.admins.editProfile"), nil)
}

func (a *AdminController) delProfile(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.delProfile"), err)
		return
	}
	// DeleteProfile refuses while the profile is assigned (ErrProfileInUse):
	// detaching silently would drop those admins back onto their stored
	// masks, which nobody chose.
	if err := a.adminService.DeleteProfile(id); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.delProfile"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.admins.delProfile"), nil)
}

func (a *AdminController) list(c *gin.Context) {
	admins, err := a.adminService.GetAdmins()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.title"), err)
		return
	}
	jsonObj(c, admins, nil)
}

// permissions returns the canonical slug list so the UI renders exactly the
// permissions this build enforces, rather than a hard-coded copy that can drift.
func (a *AdminController) permissions(c *gin.Context) {
	jsonObj(c, model.AllPermissions, nil)
}

// inbounds lists every inbound as {id, remark, protocol, port}, for the modal's
// access checklist. Super-admin only (the whole group is), so a panel-wide list is
// the point rather than a leak.
func (a *AdminController) inbounds(c *gin.Context) {
	list, err := a.adminService.AllInboundsBrief()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.title"), err)
		return
	}
	jsonObj(c, list, nil)
}

func (a *AdminController) add(c *gin.Context) {
	form := &adminForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.add"), err)
		return
	}
	_, err := a.adminService.AddAdmin(form.spec())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.add"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.admins.add"), nil)
}

func (a *AdminController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.edit"), err)
		return
	}
	form := &adminForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.edit"), err)
		return
	}
	// Guard the caller against locking themselves out: the service refuses to strand
	// the panel with no super admin, but it cannot tell that this edit is self-inflicted.
	if me := session.GetLoginUser(c); me != nil && me.Id == id && (!form.IsSuperAdmin || !form.Enable) {
		jsonMsg(c, I18nWeb(c, "pages.admins.edit"), errSelfDemote)
		return
	}
	err = a.adminService.UpdateAdmin(id, form.spec())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.edit"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.admins.edit"), nil)
}

func (a *AdminController) del(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.del"), err)
		return
	}
	if me := session.GetLoginUser(c); me != nil && me.Id == id {
		jsonMsg(c, I18nWeb(c, "pages.admins.del"), errSelfDelete)
		return
	}
	if err := a.adminService.DeleteAdmin(id); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.del"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.admins.del"), nil)
}

func (a *AdminController) reassign(c *gin.Context) {
	from, err := strconv.Atoi(c.Param("from"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.reassign"), err)
		return
	}
	to, err := strconv.Atoi(c.Param("to"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.reassign"), err)
		return
	}
	moved, err := a.adminService.ReassignInbounds(from, to)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.admins.reassign"), err)
		return
	}
	jsonObj(c, gin.H{"moved": moved}, nil)
}
