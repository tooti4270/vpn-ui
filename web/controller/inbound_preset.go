package controller

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// Routes for inbound presets (inbound phase 2.6). Presets are per-panel:
// no handler here scopes by caller. Reading the shelf rides the inbound
// READ permission so the picker can render for anyone who may open the
// dialog; managing presets rides inbound-CREATE, because saving one is
// authoring a future inbound and the shelf lives in the add flow. A
// reseller holds no inbound permissions at all and reaches neither.

var inboundPresetService service.InboundPresetService

func (a *InboundController) registerPresetRoutes(g *gin.RouterGroup) {
	read := requirePerm(model.PermAccessInbounds)
	create := requirePerm(model.PermCreateInbound)
	g.GET("/presets", read, a.getInboundPresets)
	g.POST("/presets/save", create, a.saveInboundPreset)
	g.POST("/presets/delete", create, a.deleteInboundPreset)
}

func (a *InboundController) getInboundPresets(c *gin.Context) {
	presets, err := inboundPresetService.ListPresets()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if presets == nil {
		presets = []service.InboundPreset{}
	}
	jsonObj(c, presets, nil)
}

type presetForm struct {
	Name string `form:"name"`
	Data string `form:"data"`
}

func (a *InboundController) saveInboundPreset(c *gin.Context) {
	form := &presetForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := inboundPresetService.SavePreset(form.Name, form.Data); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.inbounds.presets.saved"), nil)
}

func (a *InboundController) deleteInboundPreset(c *gin.Context) {
	form := &presetForm{}
	if err := c.ShouldBind(form); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := inboundPresetService.DeletePreset(form.Name); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.inbounds.presets.deleted"), nil)
}
