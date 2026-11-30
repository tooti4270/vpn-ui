package controller

import (
	"errors"
	"math"
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-gonic/gin"
)

// errRechargeRange refuses an amount that cannot be turned into bytes without
// wrapping. See maxRechargeGB.
var errRechargeRange = errors.New("that recharge amount is out of range")

// maxRechargeGB bounds one recharge. The conversion to bytes overflows int64
// somewhere above 8.5e9 GB, and a wrapped top-up reads as a huge deduction that
// clamps the allowance to zero, so an absurd number is rejected rather than
// quietly emptying a reseller's balance.
const maxRechargeGB = int64(1) << 30

// resellerForm is the add/edit payload. Bound by `form` tag through ShouldBind for
// the same reason adminForm is: axios Qs.stringify's every body, so none of this
// ever arrives as JSON.
type resellerForm struct {
	Username string `json:"username" form:"username"`
	// Password empty on update means "keep the existing one", which is what lets the
	// edit modal open without the panel ever shipping a hash to the browser.
	Password string `json:"password" form:"password"`
	Nickname string `json:"nickname" form:"nickname"`
	Enable   bool   `json:"enable" form:"enable"`

	Unlimited bool `json:"unlimited" form:"unlimited"`
	// AllowanceGB seeds the balance on create and is ignored on update, where
	// Recharge is the only way to move it. The field is still bound on both paths so
	// one modal can post one shape.
	AllowanceGB int `json:"allowanceGb" form:"allowanceGb"`

	DaysPerGB   int `json:"daysPerGb" form:"daysPerGb"`
	MinCreateGB int `json:"minCreateGb" form:"minCreateGb"`
	MinAddGB    int `json:"minAddGb" form:"minAddGb"`
	MaxClients  int `json:"maxClients" form:"maxClients"`
	MaxCreateGB int `json:"maxCreateGb" form:"maxCreateGb"`
	// DeleteCreditGB is the delete credit in whole GB, as typed; the service
	// converts it to the bytes the profile stores.
	DeleteCreditGB int `json:"deleteCreditGb" form:"deleteCreditGb"`
	MaxSpeedKBs    int `json:"maxSpeedKbs" form:"maxSpeedKbs"`
	MaxIPCount     int `json:"maxIpCount" form:"maxIpCount"`
	// ExpireAt is the reseller's own deadline in unix seconds, converted from
	// the modal's datetime-local input by its JS. 0 means no expiry.
	ExpireAt int64 `json:"expireAt" form:"expireAt"`
	// SubDomain is the reseller's own subscription host; the service
	// normalizes/validates it (NormalizeSubDomain) on save.
	SubDomain string `json:"subDomain" form:"subDomain"`
	// SubTitle / SupportUrl brand this reseller's subscription page.
	SubTitle          string `json:"subTitle" form:"subTitle"`
	SupportUrl        string `json:"supportUrl" form:"supportUrl"`
	LowBalancePercent int    `json:"lowBalancePercent" form:"lowBalancePercent"`
	// Pricing (phase 2.7): the money layer's switch and per-GB price, in
	// major currency units. Reporting only; never gates a byte charge.
	PricingEnabled     bool    `json:"pricingEnabled" form:"pricingEnabled"`
	PricePerGB         float64 `json:"pricePerGb" form:"pricePerGb"`
	TemplateOnly       bool    `json:"templateOnly" form:"templateOnly"`
	AllowExternalProxy bool    `json:"allowExternalProxy" form:"allowExternalProxy"`
	// AllowOverview hands this reseller the panel overview, which is off by
	// default because it is a host dashboard and none of it is theirs to act on.
	AllowOverview bool `json:"allowOverview" form:"allowOverview"`
	// AllowOverviewManage turns that overview from a showcase into a page that can
	// act. No effect unless AllowOverview is on.
	AllowOverviewManage bool `json:"allowOverviewManage" form:"allowOverviewManage"`
	// AllowSubResellers lets this top-level reseller create sub-resellers
	// out of their own wallet (phase 2.5). The service forces it off when
	// the reseller being saved is itself a sub.
	AllowSubResellers bool `json:"allowSubResellers" form:"allowSubResellers"`

	// InboundIds arrives as repeated `inboundIds` keys (Qs arrayFormat:'repeat').
	// A blank entry is how the UI sends "none": an omitted field would bind as nil
	// and could not be told apart from "leave alone".
	InboundIds []string `json:"inboundIds" form:"inboundIds"`

	// TemplateIds is the same wire shape as InboundIds, for the account
	// templates assigned to this reseller.
	TemplateIds []string `json:"templateIds" form:"templateIds"`
}

// inboundIds parses the wire form's ids, dropping blanks and unparseable entries
// rather than failing the whole save over one bad value.
func (f *resellerForm) inboundIds() []int {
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

// idList parses repeated wire ids, dropping blanks and unparseable entries
// rather than failing the whole save over one bad value.
func idList(raw []string) []int {
	out := make([]int, 0, len(raw))
	for _, v := range raw {
		if v == "" {
			continue
		}
		if id, err := strconv.Atoi(v); err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return out
}

// spec maps the wire form onto the service's shape.
func (f *resellerForm) spec() service.ResellerSpec {
	return service.ResellerSpec{
		Username:            f.Username,
		Password:            f.Password,
		Nickname:            f.Nickname,
		Enable:              f.Enable,
		AllowanceGB:         f.AllowanceGB,
		Unlimited:           f.Unlimited,
		DaysPerGB:           f.DaysPerGB,
		MinCreateGB:         f.MinCreateGB,
		MinAddGB:            f.MinAddGB,
		MaxClients:          f.MaxClients,
		MaxCreateGB:         f.MaxCreateGB,
		DeleteCreditGB:      f.DeleteCreditGB,
		MaxSpeedKBs:         f.MaxSpeedKBs,
		MaxIPCount:          f.MaxIPCount,
		ExpireAt:            f.ExpireAt,
		SubDomain:           f.SubDomain,
		SubTitle:            f.SubTitle,
		SupportUrl:          f.SupportUrl,
		LowBalancePercent:   f.LowBalancePercent,
		PricingEnabled:      f.PricingEnabled,
		PricePerGB:          f.PricePerGB,
		TemplateOnly:        f.TemplateOnly,
		AllowExternalProxy:  f.AllowExternalProxy,
		AllowOverview:       f.AllowOverview,
		AllowOverviewManage: f.AllowOverviewManage,
		AllowSubResellers:   f.AllowSubResellers,
		InboundIds:          f.inboundIds(),
		TemplateIds:         idList(f.TemplateIds),
	}
}

// rechargeForm moves a reseller's allowance by whole GB. Signed on purpose: an
// admin takes balance back with a negative number, and the service clamps the
// resulting allowance at zero.
type rechargeForm struct {
	GB int64 `json:"gb" form:"gb"`
}

// deltaBytes converts to the unit every balance in the ledger is kept in.
func (f *rechargeForm) deltaBytes() (int64, error) {
	if f.GB > maxRechargeGB || f.GB < -maxRechargeGB {
		return 0, errRechargeRange
	}
	return f.GB * 1024 * 1024 * 1024, nil
}

// ResellerController serves the Resellers CRUD. Every route is gated on
// PermManageResellers by the group below, not by the handlers.
//
// Unlike admin.go there is no self-demote or self-delete guard, and none is
// possible: resellerPerms (database/model/permission.go) excludes
// PermManageResellers and a reseller's mask is DERIVED from the role, so a
// reseller can never hold the bit that reaches these routes. The caller is always
// someone else.
//
// What does need guarding is the caller's reach across other admins, and that
// lives one layer down in the service: AssignableInbounds and assertAssignable
// intersect with the caller's own grants, and manageable() scopes every :id to the
// resellers they created. The middleware here only proves they may open the page.
type ResellerController struct {
	BaseController

	resellerService service.ResellerService
}

// NewResellerController creates a ResellerController and initializes its routes.
func NewResellerController(g *gin.RouterGroup) *ResellerController {
	a := &ResellerController{}
	a.initRouter(g)
	return a
}

func (a *ResellerController) initRouter(g *gin.RouterGroup) {
	// The reseller's own usage report, registered OUTSIDE the managed group
	// below on purpose: a reseller can never hold PermManageResellers (their
	// mask is derived from the role and excludes it), so a route inside that
	// group could never serve the person it is for. The handler resolves the
	// caller as a reseller and refuses anyone else, so there is no id to aim
	// at another reseller's report with.
	g.GET("/resellers/myUsage", a.myUsage)
	// The reseller's own sales dashboard (phase 2.9), outside the managed
	// group for the same reason as myUsage. The service forces a reseller
	// caller to their own dashboard, so there is no id to aim at anyone
	// else's figures with.
	g.GET("/resellers/myDashboard", a.myDashboard)
	// The reseller's own sales report (phase 2.7), outside the managed group
	// for the same reason as myUsage.
	g.GET("/resellers/mySales", a.mySales)
	// The reseller's own assigned templates, for the picker in their client
	// create form. Outside the managed group for the same reason as myUsage:
	// a reseller can never hold PermManageResellers.
	g.GET("/resellers/myTemplates", a.myTemplates)
	// The reseller's own silos, read-only, outside the managed group for
	// the same reason as myUsage: a reseller can never hold
	// PermManageResellers, and the handler resolves the caller as the
	// reseller so there is no id to aim at another reseller's silos with.
	g.GET("/resellers/mySilos", a.mySilos)
	// Sub-resellers (phase 2.5), outside the managed group for the same
	// reason as mySilos: the caller is a RESELLER (a parent), who can never
	// hold PermManageResellers. Authorization is by the service's ownership
	// checks (the caller parents the sub named by :id, or it reads as
	// not-found), never by a permission bit. mySubs names no id at all.
	g.GET("/resellers/mySubs", a.mySubs)
	g.POST("/resellers/subs/add", a.addSub)
	g.POST("/resellers/subs/update/:id", a.updateSub)
	g.POST("/resellers/subs/recharge/:id", a.rechargeSub)
	g.POST("/resellers/subs/del/:id", a.delSub)
	g.POST("/resellers/subs/toggle/:id", a.toggleSub)

	g = g.Group("/resellers")
	g.Use(requirePerm(model.PermManageResellers))

	g.GET("/list", a.list)
	g.GET("/inbounds", a.inbounds)
	g.GET("/templates", a.templates)
	g.POST("/templates/add", a.addTemplate)
	g.POST("/templates/update/:id", a.updateTemplate)
	g.POST("/templates/del/:id", a.delTemplate)
	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.del)
	g.POST("/recharge/:id", a.recharge)
	g.GET("/history/:id", a.history)
	g.GET("/usage/:id", a.usage)
	// Per-inbound balance silos (phase 2.2). The list/add routes name the
	// RESELLER id; update/delete name the SILO id and the service scopes
	// them through the silo's reseller (manageable), so both shapes get the
	// same not-found answer for another admin's reseller.
	g.GET("/silos/:id", a.silos)
	g.POST("/silos/add/:id", a.addSilo)
	g.POST("/silos/update/:id", a.updateSilo)
	g.POST("/silos/del/:id", a.delSilo)
	g.GET("/sales/:id", a.sales)
	g.GET("/salesSummary", a.salesSummary)
	// The sales dashboard for one managed reseller (phase 2.9), read-only.
	g.GET("/dashboard/:id", a.dashboard)
}

// history is a reseller's transaction history (recharges, limit changes,
// creation, deletion, low-balance crossings). Scoping lives in the service's
// manageable(): a non-creator admin gets the same not-found as everywhere
// else on this controller.
func (a *ResellerController) history(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	rows, err := a.resellerService.HistoryFor(session.GetLoginUser(c), id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, rows, nil)
}

// usage is a reseller's per-inbound and daily usage report, for their
// managing admin.
func (a *ResellerController) usage(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	report, err := a.resellerService.UsageReportFor(session.GetLoginUser(c), id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, report, nil)
}

// salesPeriod parses the from/to query params (unix seconds, both
// inclusive, 0 = open on that side). Unparseable values read as open rather
// than failing the report: a mistyped filter shows everything, it does not
// hide sales behind an error.
func salesPeriod(c *gin.Context) (int64, int64) {
	from, _ := strconv.ParseInt(c.Query("from"), 10, 64)
	to, _ := strconv.ParseInt(c.Query("to"), 10, 64)
	if from < 0 {
		from = 0
	}
	if to < 0 {
		to = 0
	}
	return from, to
}

// sales is one reseller's sales report for their managing admin (phase 2.7).
func (a *ResellerController) sales(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	from, to := salesPeriod(c)
	report, err := a.resellerService.SalesReportFor(session.GetLoginUser(c), id, from, to)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, report, nil)
}

// salesSummary is the sales report across every reseller the caller manages.
func (a *ResellerController) salesSummary(c *gin.Context) {
	from, to := salesPeriod(c)
	report, err := a.resellerService.SalesSummaryFor(session.GetLoginUser(c), from, to)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, report, nil)
}

// mySales is the sales report for the reseller themselves.
func (a *ResellerController) mySales(c *gin.Context) {
	from, to := salesPeriod(c)
	report, err := a.resellerService.SalesReportSelf(session.GetLoginUser(c), from, to)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, report, nil)
}

// dashboard is one managed reseller's sales dashboard (phase 2.9) for their
// managing admin. Scoping lives in the service: PermManageResellers (the
// group middleware) plus manageable()'s chain, else not-found.
func (a *ResellerController) dashboard(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	dash, err := a.resellerService.ResellerDashboardFor(session.GetLoginUser(c), id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, dash, nil)
}

// myDashboard is the sales dashboard for the reseller themselves: the
// service ignores any id for a reseller caller and serves their own.
func (a *ResellerController) myDashboard(c *gin.Context) {
	dash, err := a.resellerService.ResellerDashboardFor(session.GetLoginUser(c), 0)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, dash, nil)
}

// myUsage is the same report for the reseller themselves.
func (a *ResellerController) myUsage(c *gin.Context) {
	report, err := a.resellerService.UsageReportSelf(session.GetLoginUser(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, report, nil)
}

// templateForm is the template add/edit payload. TotalGB arrives as whole GB
// (what the admin typed) and is converted to the bytes every quota in the
// panel is stored in, saturating rather than wrapping like gbToBytes.
type templateForm struct {
	Name         string `json:"name" form:"name"`
	TotalGB      int    `json:"totalGb" form:"totalGb"`
	DurationDays int    `json:"durationDays" form:"durationDays"`
	// Price is the template's flat sale price (phase 2.7), in major
	// currency units; 0 falls back to the reseller's per-GB pricing.
	Price      float64  `json:"price" form:"price"`
	InboundIds []string `json:"inboundIds" form:"inboundIds"`
}

func (f *templateForm) spec() service.TemplateSpec {
	gb := f.TotalGB
	if gb < 0 {
		gb = 0
	}
	// Saturate like the service's gbToBytes: above ~8 billion GB the byte
	// product wraps negative, which downstream reads as "no quota".
	total := int64(gb) * 1024 * 1024 * 1024
	if gb > 0 && total/int64(1024*1024*1024) != int64(gb) {
		total = math.MaxInt64
	}
	return service.TemplateSpec{
		Name:         f.Name,
		TotalGB:      total,
		DurationDays: f.DurationDays,
		Price:        f.Price,
		InboundIds:   idList(f.InboundIds),
	}
}

// templates lists the caller's own templates (a super admin sees all).
func (a *ResellerController) templates(c *gin.Context) {
	list, err := a.resellerService.GetTemplates(session.GetLoginUser(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.templates"), err)
		return
	}
	jsonObj(c, list, nil)
}

// myTemplates lists the caller's assigned templates (resellers only; anyone
// else gets an empty list from the service).
func (a *ResellerController) myTemplates(c *gin.Context) {
	list, err := a.resellerService.TemplatesForReseller(session.GetLoginUser(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.template"), err)
		return
	}
	jsonObj(c, list, nil)
}

func (a *ResellerController) addTemplate(c *gin.Context) {
	form := &templateForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.templateAdd"), err)
		return
	}
	if _, err := a.resellerService.AddTemplate(session.GetLoginUser(c), form.spec()); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.templateAdd"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.templateAdd"), nil)
}

func (a *ResellerController) updateTemplate(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.templateEdit"), err)
		return
	}
	form := &templateForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.templateEdit"), err)
		return
	}
	if err := a.resellerService.UpdateTemplate(session.GetLoginUser(c), id, form.spec()); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.templateEdit"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.templateEdit"), nil)
}

func (a *ResellerController) delTemplate(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.templateDel"), err)
		return
	}
	if err := a.resellerService.DeleteTemplate(session.GetLoginUser(c), id); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.templateDel"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.templateDel"), nil)
}

func (a *ResellerController) list(c *gin.Context) {
	resellers, err := a.resellerService.GetResellers(session.GetLoginUser(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, resellers, nil)
}

// inbounds is the checklist a reseller may be given access to. NOT the panel-wide
// list the Admins page serves: this route is reachable by a non-super admin, so
// the set is intersected with what the caller holds themselves. Rendering the
// intersection is only half of it, the save re-checks (see assertAssignable).
func (a *ResellerController) inbounds(c *gin.Context) {
	list, err := a.resellerService.AssignableInbounds(session.GetLoginUser(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.title"), err)
		return
	}
	jsonObj(c, list, nil)
}

func (a *ResellerController) add(c *gin.Context) {
	form := &resellerForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.add"), err)
		return
	}
	_, err := a.resellerService.AddReseller(session.GetLoginUser(c), form.spec())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.add"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.add"), nil)
}

func (a *ResellerController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.edit"), err)
		return
	}
	form := &resellerForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.edit"), err)
		return
	}
	err = a.resellerService.UpdateReseller(session.GetLoginUser(c), id, form.spec())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.edit"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.edit"), nil)
}

// delResellerForm carries the UI's choice when the reseller still owns accounts:
// "keep" hands them to the house, "cascade" deletes them. Empty still refuses, so
// the destructive path is never the default.
type delResellerForm struct {
	Mode string `json:"mode" form:"mode"`
}

func (a *ResellerController) del(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.del"), err)
		return
	}
	form := &delResellerForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.del"), err)
		return
	}
	res, err := a.resellerService.DeleteReseller(session.GetLoginUser(c), id, form.Mode)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.del"), err)
		return
	}
	reconfigureAfterCascade(res)
	jsonMsg(c, I18nWeb(c, "pages.resellers.del"), nil)
}

// reconfigureAfterCascade regenerates and restarts the daemons whose clients a
// cascade delete removed, reusing InboundController's per-protocol change hooks so
// the reconfigure sequence lives in one place (and matches the single-client
// delete route exactly). A zero-value InboundController is how NewInboundController
// builds it too: every service field it uses is a stateless value type.
func reconfigureAfterCascade(res service.DeleteResult) {
	if len(res.Protocols) == 0 && !res.NeedXrayRestart {
		return
	}
	ic := &InboundController{}
	for proto := range res.Protocols {
		switch proto {
		case model.L2TP:
			ic.onL2tpChanged()
		case model.PPTP:
			ic.onPptpChanged()
		case model.OPENVPN:
			ic.onOpenVpnChanged()
		case model.OPENCONNECT:
			ic.onOcservChanged()
		case model.SSTP:
			ic.onSstpChanged()
		case model.IKEV2:
			ic.onIkev2Changed()
		case model.WGC:
			ic.onWgcChanged()
		case model.AWG:
			ic.onAwgChanged()
		case model.GRE:
			ic.onGreChanged()
		case model.MTPROTO:
			ic.onMtprotoChanged()
		case model.SSH:
			ic.onSshChanged()
			// Native Xray protocols (vmess/vless/trojan/shadowsocks/wireguard) have no
			// daemon; the live RemoveUser already ran, so NeedXrayRestart covers them.
		}
	}
	if res.NeedXrayRestart {
		ic.xrayService.SetToNeedRestart()
	}
}

// recharge is its own route rather than a field on the edit form because the
// allowance is a running total: an admin typing over it would rewrite history and
// either free or strand every account already sold against it.
func (a *ResellerController) recharge(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), err)
		return
	}
	form := &rechargeForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), err)
		return
	}
	delta, err := form.deltaBytes()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), err)
		return
	}
	if err := a.resellerService.Recharge(session.GetLoginUser(c), id, delta); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), nil)
}

// --- silos (phase 2.2) ----------------------------------------------------------

// siloForm is the silo add/edit payload. AllowanceGB arrives as GB (a float,
// so an admin can type a fractional allowance) and is converted to the bytes
// every balance in the ledger is kept in; Coefficient is the usage weight.
type siloForm struct {
	InboundId   int     `json:"inboundId" form:"inboundId"`
	AllowanceGB float64 `json:"allowanceGb" form:"allowanceGb"`
	Coefficient float64 `json:"coefficient" form:"coefficient"`
}

func (f *siloForm) spec() service.SiloSpec {
	gb := f.AllowanceGB
	if gb < 0 {
		gb = 0
	}
	allowance := int64(math.Round(gb * 1024 * 1024 * 1024))
	if gb > 0 && allowance < 0 {
		allowance = math.MaxInt64 // saturate rather than wrap, like gbToBytes
	}
	coeff := f.Coefficient
	if coeff == 0 {
		coeff = 1 // an untouched field means the neutral weight
	}
	return service.SiloSpec{
		InboundId:      f.InboundId,
		AllowanceBytes: allowance,
		Coefficient:    coeff,
	}
}

// silos lists one managed reseller's silos (:id is the reseller id).
func (a *ResellerController) silos(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.silos"), err)
		return
	}
	list, err := a.resellerService.ListSilos(session.GetLoginUser(c), id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.silos"), err)
		return
	}
	jsonObj(c, list, nil)
}

// mySilos is the reseller's own read-only silo list.
func (a *ResellerController) mySilos(c *gin.Context) {
	list, err := a.resellerService.ListOwnSilos(session.GetLoginUser(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.silos"), err)
		return
	}
	jsonObj(c, list, nil)
}

func (a *ResellerController) addSilo(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.siloAdd"), err)
		return
	}
	form := &siloForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.siloAdd"), err)
		return
	}
	if _, err := a.resellerService.AddSilo(session.GetLoginUser(c), id, form.spec()); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.siloAdd"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.siloAdd"), nil)
}

// updateSilo edits a silo (:id is the SILO id; the inbound is fixed).
func (a *ResellerController) updateSilo(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.siloEdit"), err)
		return
	}
	form := &siloForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.siloEdit"), err)
		return
	}
	if err := a.resellerService.UpdateSilo(session.GetLoginUser(c), id, form.spec()); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.siloEdit"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.siloEdit"), nil)
}

func (a *ResellerController) delSilo(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.siloDel"), err)
		return
	}
	if err := a.resellerService.DeleteSilo(session.GetLoginUser(c), id); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.siloDel"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.siloDel"), nil)
}

// --- sub-resellers (phase 2.5) --------------------------------------------------
//
// The parent-reseller's own endpoints. Every handler resolves the caller
// from the session and hands them to the service, whose ownership checks
// (ownSub) are the authorization: a sub id the caller does not parent
// reads as not-found. There is no PermManageResellers gate here and must
// never be one — a reseller's derived mask excludes it, so gating on it
// would lock the feature's only users out.

// subForm is the sub-reseller add/edit payload: identity, the limit levers
// a parent may set, and — on add only — the initial allowance carved out
// of the parent's wallet, in whole GB as typed.
type subForm struct {
	Username string `json:"username" form:"username"`
	Password string `json:"password" form:"password"`
	Nickname string `json:"nickname" form:"nickname"`
	Enable   bool   `json:"enable" form:"enable"`

	AllowanceGB int `json:"allowanceGb" form:"allowanceGb"`

	DaysPerGB         int   `json:"daysPerGb" form:"daysPerGb"`
	MinCreateGB       int   `json:"minCreateGb" form:"minCreateGb"`
	MinAddGB          int   `json:"minAddGb" form:"minAddGb"`
	MaxClients        int   `json:"maxClients" form:"maxClients"`
	MaxCreateGB       int   `json:"maxCreateGb" form:"maxCreateGb"`
	DeleteCreditGB    int   `json:"deleteCreditGb" form:"deleteCreditGb"`
	MaxSpeedKBs       int   `json:"maxSpeedKbs" form:"maxSpeedKbs"`
	MaxIPCount        int   `json:"maxIpCount" form:"maxIpCount"`
	ExpireAt          int64 `json:"expireAt" form:"expireAt"`
	LowBalancePercent int   `json:"lowBalancePercent" form:"lowBalancePercent"`
}

func (f *subForm) spec() service.SubSpec {
	return service.SubSpec{
		Username:          f.Username,
		Password:          f.Password,
		Nickname:          f.Nickname,
		Enable:            f.Enable,
		DaysPerGB:         f.DaysPerGB,
		MinCreateGB:       f.MinCreateGB,
		MinAddGB:          f.MinAddGB,
		MaxClients:        f.MaxClients,
		MaxCreateGB:       f.MaxCreateGB,
		DeleteCreditGB:    f.DeleteCreditGB,
		MaxSpeedKBs:       f.MaxSpeedKBs,
		MaxIPCount:        f.MaxIPCount,
		ExpireAt:          f.ExpireAt,
		LowBalancePercent: f.LowBalancePercent,
	}
}

// mySubs is the parent's sub list plus the subtree aggregate over
// themselves + their subs.
func (a *ResellerController) mySubs(c *gin.Context) {
	list, err := a.resellerService.ListSubs(session.GetLoginUser(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subs"), err)
		return
	}
	jsonObj(c, list, nil)
}

func (a *ResellerController) addSub(c *gin.Context) {
	form := &subForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subAdd"), err)
		return
	}
	// The initial carve is bounded like a recharge: an absurd GB figure
	// must saturate/refuse rather than wrap into a negative carve that
	// would PAY the parent (gbToBytes saturates; the recharge bound is
	// the tighter, clearer refusal).
	rf := &rechargeForm{GB: int64(form.AllowanceGB)}
	initial, err := rf.deltaBytes()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subAdd"), err)
		return
	}
	if _, err := a.resellerService.CreateSub(session.GetLoginUser(c), form.spec(), initial); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subAdd"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.subAdd"), nil)
}

func (a *ResellerController) updateSub(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subEdit"), err)
		return
	}
	form := &subForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subEdit"), err)
		return
	}
	if err := a.resellerService.UpdateSub(session.GetLoginUser(c), id, form.spec()); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subEdit"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.subEdit"), nil)
}

// rechargeSub moves allowance between the caller and their sub: positive
// tops the sub up out of the caller's wallet, negative claws back what
// the sub has not committed. Same signed-GB wire shape as admin recharge.
func (a *ResellerController) rechargeSub(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), err)
		return
	}
	form := &rechargeForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), err)
		return
	}
	delta, err := form.deltaBytes()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), err)
		return
	}
	if err := a.resellerService.RechargeSub(session.GetLoginUser(c), id, delta); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.recharge"), nil)
}

func (a *ResellerController) delSub(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subDel"), err)
		return
	}
	form := &delResellerForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subDel"), err)
		return
	}
	res, err := a.resellerService.DeleteSub(session.GetLoginUser(c), id, form.Mode)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subDel"), err)
		return
	}
	reconfigureAfterCascade(res)
	jsonMsg(c, I18nWeb(c, "pages.resellers.subDel"), nil)
}

// toggleSubForm carries the enable switch for one sub.
type toggleSubForm struct {
	Enable bool `json:"enable" form:"enable"`
}

func (a *ResellerController) toggleSub(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subEdit"), err)
		return
	}
	form := &toggleSubForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subEdit"), err)
		return
	}
	if err := a.resellerService.SetSubEnable(session.GetLoginUser(c), id, form.Enable); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.resellers.subEdit"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.resellers.subEdit"), nil)
}
