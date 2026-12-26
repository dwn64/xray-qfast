package controller

import (
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

type NftForwardController struct {
	nftService service.NftForwardService
}

func NewNftForwardController(g *gin.RouterGroup) *NftForwardController {
	a := &NftForwardController{}
	a.initRouter(g)
	return a
}

func (a *NftForwardController) initRouter(g *gin.RouterGroup) {
	g.GET("/overview", a.overview)
	g.POST("/config", a.updateConfig)
	g.POST("/apply", a.applyNow)
	g.POST("/flush", a.flushEngine)
	g.POST("/sysctl", a.applySysctl)

	g.POST("/rules/add", a.addRule)
	g.POST("/rules/update/:id", a.updateRule)
	g.POST("/rules/del/:id", a.delRule)
	g.POST("/rules/setEnable/:id", a.setRuleEnable)
	g.POST("/rules/resetTraffic/:id", a.resetRuleTraffic)
	g.POST("/rules/reorder", a.reorderRules)
	g.POST("/rules/probe/:id", a.probeRule)
	g.POST("/probeTarget", a.probeTarget)
	g.POST("/rules/quickAdd", a.quickAddRules)
	g.POST("/rules/bulk", a.bulkAction)

	g.GET("/inspect", a.inspectKernel)
	g.GET("/conntrack", a.conntrack)
	g.GET("/diagnostics", a.diagnostics)
	g.GET("/export", a.exportBackup)
	g.POST("/import", a.importBackup)
}

func (a *NftForwardController) overview(c *gin.Context) {
	res, err := a.nftService.GetOverview(c.Request.Context())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, res, nil)
}

func (a *NftForwardController) updateConfig(c *gin.Context) {
	var req model.NftForwardConfig
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.UpdateConfig(c.Request.Context(), req)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.configSaved"), res, nil)
}

func (a *NftForwardController) applyNow(c *gin.Context) {
	res, err := a.nftService.ApplyNow(c.Request.Context())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.applied"), res, nil)
}

func (a *NftForwardController) flushEngine(c *gin.Context) {
	res, err := a.nftService.FlushEngine(c.Request.Context())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.flushed"), res, nil)
}

func (a *NftForwardController) applySysctl(c *gin.Context) {
	var req service.NftSysctlRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.ApplySysctl(req)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.sysctlUpdated"), res, nil)
}

func (a *NftForwardController) addRule(c *gin.Context) {
	var req model.NftForwardRule
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.AddRule(c.Request.Context(), req)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.ruleAdded"), res, nil)
}

func (a *NftForwardController) updateRule(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	var req model.NftForwardRule
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.UpdateRule(c.Request.Context(), id, req)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.ruleUpdated"), res, nil)
}

func (a *NftForwardController) delRule(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := a.nftService.DeleteRule(c.Request.Context(), id); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.nftForward.toasts.ruleDeleted"), nil)
}

func (a *NftForwardController) setRuleEnable(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	var body struct {
		Enable bool `json:"enable" form:"enable"`
	}
	if err := c.ShouldBind(&body); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := a.nftService.SetRuleEnable(c.Request.Context(), id, body.Enable); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.nftForward.toasts.ruleUpdated"), nil)
}

func (a *NftForwardController) resetRuleTraffic(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := a.nftService.ResetRuleTraffic(c.Request.Context(), id); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.nftForward.toasts.trafficReset"), nil)
}

func (a *NftForwardController) reorderRules(c *gin.Context) {
	var body struct {
		Ids []int `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := a.nftService.ReorderRules(c.Request.Context(), body.Ids); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.nftForward.toasts.ruleUpdated"), nil)
}

func (a *NftForwardController) probeRule(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.ProbeRule(c.Request.Context(), id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, res, nil)
}

func (a *NftForwardController) probeTarget(c *gin.Context) {
	var req service.NftProbeTargetRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.ProbeTarget(c.Request.Context(), req)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, res, nil)
}

func (a *NftForwardController) quickAddRules(c *gin.Context) {
	var req service.NftQuickAddRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.QuickAddRules(c.Request.Context(), req)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.ruleAdded"), res, nil)
}

func (a *NftForwardController) bulkAction(c *gin.Context) {
	var req service.NftBulkActionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.BulkAction(c.Request.Context(), req)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.bulkCompleted"), res, nil)
}

func (a *NftForwardController) inspectKernel(c *gin.Context) {
	res, err := a.nftService.InspectKernel(c.Request.Context())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, res, nil)
}

func (a *NftForwardController) conntrack(c *gin.Context) {
	ruleID, _ := strconv.Atoi(c.Query("ruleId"))
	limit, _ := strconv.Atoi(c.Query("limit"))
	if limit <= 0 {
		limit = 200
	}
	res, err := a.nftService.ListConntrack(c.Request.Context(), ruleID, limit)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, res, nil)
}

func (a *NftForwardController) diagnostics(c *gin.Context) {
	res, err := a.nftService.Diagnostics(c.Request.Context())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, res, nil)
}

func (a *NftForwardController) exportBackup(c *gin.Context) {
	res, err := a.nftService.ExportBackup(c.Request.Context())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, res, nil)
}

func (a *NftForwardController) importBackup(c *gin.Context) {
	var req service.NftImportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	res, err := a.nftService.ImportBackup(c.Request.Context(), req)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.nftForward.toasts.imported"), res, nil)
}
