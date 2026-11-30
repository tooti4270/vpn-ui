package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// Ingress routes (inbound phase 2.2) live under the inbound API group
// and are gated EXACTLY like inbound update — PermEditInbound plus
// requireInboundAccess on the :id ENTRY inbound — the InboundHostService
// pairing, for the same reason: a reseller holds no PermEditInbound bit
// at all, and a non-super admin without a grant for the entry is refused
// by `owns` before any handler runs.
//
// A route write changes the entry's RENDERED config, so every mutation
// re-applies it the way an inbound edit does: SetToNeedRestart for a
// local entry, a full config push for a node entry (PushNodeConfig on
// the controller's node-wired InboundService).
var ingressService service.IngressService

func (a *InboundController) registerIngressRoutes(g *gin.RouterGroup) {
	edit := requirePerm(model.PermEditInbound)
	owns := requireInboundAccess()
	read := requirePerm(model.PermAccessInbounds)
	g.GET("/:id/ingress", read, owns, a.getIngress)
	g.POST("/:id/ingress/mark", edit, owns, a.markIngress)
	g.POST("/:id/ingress/routes", edit, owns, a.addIngressRoute)
	g.POST("/:id/ingress/routes/update/:routeId", edit, owns, a.updateIngressRoute)
	g.POST("/:id/ingress/routes/del/:routeId", edit, owns, a.delIngressRoute)
}

// applyIngressChange re-renders the entry's host after a route/mark
// mutation: local core restart flag, or a push to the entry's node.
func (a *InboundController) applyIngressChange(entry *model.Inbound) {
	if entry == nil {
		return
	}
	if entry.NodeId != 0 {
		a.inboundService.PushNodeConfig(entry.NodeId)
		return
	}
	a.xrayService.SetToNeedRestart()
}

// ingressView is what the manager UI needs in one response: the entry's
// marking, its routes, and the inbounds it may target (same host scope,
// entry excluded — the service enforces the same rule at write time;
// the list merely stops the UI offering invalid choices).
type ingressView struct {
	IsIngress bool                  `json:"isIngress"`
	Routes    []*model.IngressRoute `json:"routes"`
	Targets   []ingressTarget       `json:"targets"`
}

type ingressTarget struct {
	Id       int    `json:"id"`
	Remark   string `json:"remark"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

func (a *InboundController) getIngress(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	entry, err := a.inboundService.GetInbound(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	routes, err := ingressService.GetRoutes(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	if routes == nil {
		routes = []*model.IngressRoute{}
	}
	all, err := a.inboundService.GetAllInbounds()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	targets := []ingressTarget{}
	for _, ib := range all {
		if ib.Id == entry.Id || ib.NodeId != entry.NodeId {
			continue
		}
		targets = append(targets, ingressTarget{Id: ib.Id, Remark: ib.Remark, Port: ib.Port, Protocol: string(ib.Protocol)})
	}
	jsonObj(c, ingressView{IsIngress: entry.IsIngress, Routes: routes, Targets: targets}, nil)
}

func (a *InboundController) markIngress(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	var body struct {
		Enable bool `form:"enable" json:"enable"`
	}
	if err := c.ShouldBind(&body); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	entry, err := ingressService.SetEntry(id, body.Enable)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	a.applyIngressChange(entry)
	jsonObj(c, entry, nil)
}

func (a *InboundController) addIngressRoute(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	route := &model.IngressRoute{}
	if err := c.ShouldBind(route); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	route.EntryInboundId = id // the path is authoritative, never the body
	route.Id = 0
	route, err = ingressService.AddRoute(route)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if entry, gerr := a.inboundService.GetInbound(id); gerr == nil {
		a.applyIngressChange(entry)
	}
	jsonObj(c, route, nil)
}

func (a *InboundController) updateIngressRoute(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	routeId, err := strconv.Atoi(c.Param("routeId"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	// Bind onto the stored row so a partial post leaves the rest alone
	// (the updateInbound lesson), and refuse a route that does not
	// belong to the entry in the path.
	stored, err := ingressService.GetRoute(routeId)
	if err != nil || stored.EntryInboundId != id {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.notFound"), errNotOwned)
		return
	}
	route := *stored
	if err := c.ShouldBind(&route); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	route.Id = routeId
	route.EntryInboundId = id
	updated, err := ingressService.UpdateRoute(&route)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if entry, gerr := a.inboundService.GetInbound(id); gerr == nil {
		a.applyIngressChange(entry)
	}
	jsonObj(c, updated, nil)
}

func (a *InboundController) delIngressRoute(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	routeId, err := strconv.Atoi(c.Param("routeId"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := ingressService.DelRoute(id, routeId); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if entry, gerr := a.inboundService.GetInbound(id); gerr == nil {
		a.applyIngressChange(entry)
	}
	jsonObj(c, routeId, nil)
}
