package controller

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// Routes and save-path hooks for the per-inbound outbound binding
// ("Exit via", inbound phase 2.8). The binding itself is derived state —
// a tag routing rule in the Xray template — so this file only exposes
// the picker's choice list and applies a posted choice after an
// add/update/delete has succeeded. See web/service/inbound_binding.go.

var inboundBindingService service.InboundBindingService

func (a *InboundController) registerBindingRoutes(g *gin.RouterGroup) {
	read := requirePerm(model.PermAccessInbounds)
	g.GET("/outboundTags", read, a.getOutboundTags)
}

func (a *InboundController) getOutboundTags(c *gin.Context) {
	tags, err := inboundBindingService.OutboundTags()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if tags == nil {
		tags = []string{}
	}
	jsonObj(c, tags, nil)
}

// applyPostedBinding applies the "Exit via" choice after an add/update
// has already succeeded. The field is applied ONLY when the request
// actually carried it: the panel form always posts it ("" = Default,
// which removes the rule), but a partial API update that never mentions
// it must leave the binding alone — the same omitted-means-untouched rule
// updateInbound's prefill exists for.
//
// A failure here does not fail the inbound save (the inbound IS saved);
// it is logged loudly and the derived read on the next list load shows
// the truth, which is the binding the core is actually running.
func (a *InboundController) applyPostedBinding(c *gin.Context, tag string) {
	if _, present := c.GetPostForm("outboundBinding"); !present {
		return
	}
	if err := inboundBindingService.SetBinding(tag, c.PostForm("outboundBinding")); err != nil {
		logger.Warning("applying outbound binding for inbound ", tag, ": ", err)
		return
	}
	a.xrayService.SetToNeedRestart()
}

// renameBindingIfTagChanged carries a binding across the tag rebuild an
// update performs (tags derive from listen+port). Called after a
// successful update, before applyPostedBinding, so an explicit choice in
// the same request still wins over the carried one.
func (a *InboundController) renameBindingIfTagChanged(oldTag, newTag string) {
	if oldTag == "" || newTag == "" || oldTag == newTag {
		return
	}
	if err := inboundBindingService.RenameBinding(oldTag, newTag); err != nil {
		logger.Warning("carrying outbound binding from ", oldTag, " to ", newTag, ": ", err)
	}
}

// dropBinding removes a deleted inbound's rule, so a future inbound that
// reuses the port does not silently inherit the old one's exit.
func (a *InboundController) dropBinding(tag string) {
	if tag == "" {
		return
	}
	if err := inboundBindingService.SetBinding(tag, ""); err != nil {
		logger.Warning("removing outbound binding for deleted inbound ", tag, ": ", err)
	}
}
