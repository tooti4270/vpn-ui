package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// Host routes (inbound phase 1.1) live under the inbound API group and are
// gated EXACTLY like inbound update: PermEditInbound plus
// requireInboundAccess on the :id inbound. That pairing is the reseller
// scoping: a reseller holds no PermEditInbound bit at all (resellerPerms
// excludes every *Inbound bit), and a non-super admin without a grant for
// the inbound is refused by `owns` before any handler runs. A reseller
// therefore cannot read or touch hosts of any inbound, let alone one they
// were never assigned.
var inboundHostService service.InboundHostService

func (a *InboundController) registerHostRoutes(g *gin.RouterGroup) {
	edit := requirePerm(model.PermEditInbound)
	owns := requireInboundAccess()
	read := requirePerm(model.PermAccessInbounds)
	g.GET("/:id/hosts", read, owns, a.getInboundHosts)
	g.POST("/:id/hosts", edit, owns, a.addInboundHost)
	g.POST("/:id/hosts/update/:hostId", edit, owns, a.updateInboundHost)
	g.POST("/:id/hosts/del/:hostId", edit, owns, a.delInboundHost)
}

func (a *InboundController) getInboundHosts(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	hosts, err := inboundHostService.GetHosts(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	if hosts == nil {
		hosts = []*model.InboundHost{}
	}
	jsonObj(c, hosts, nil)
}

func (a *InboundController) addInboundHost(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	host := &model.InboundHost{}
	if err := c.ShouldBind(host); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	host.InboundId = id // the path is authoritative, never the body
	host.Id = 0
	host, err = inboundHostService.AddHost(host)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, host, nil)
}

func (a *InboundController) updateInboundHost(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	hostId, err := strconv.Atoi(c.Param("hostId"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	// Bind onto the stored row so a partial post leaves the rest alone
	// (the updateInbound lesson), and refuse a host that does not belong
	// to the inbound in the path.
	stored, err := inboundHostService.GetHost(hostId)
	if err != nil || stored.InboundId != id {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.notFound"), errNotOwned)
		return
	}
	host := *stored
	if err := c.ShouldBind(&host); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	host.Id = hostId
	host.InboundId = id
	updated, err := inboundHostService.UpdateHost(&host)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, updated, nil)
}

func (a *InboundController) delInboundHost(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	hostId, err := strconv.Atoi(c.Param("hostId"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := inboundHostService.DelHost(id, hostId); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, hostId, nil)
}
