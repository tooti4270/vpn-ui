package controller

import (
	"net/http"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-gonic/gin"
)

// APIController handles the main API routes for the vpn-ui panel, including inbounds and server management.
type APIController struct {
	BaseController
	inboundController *InboundController
	serverController  *ServerController
	Tgbot             service.Tgbot
}

// NewAPIController creates a new APIController instance and initializes its routes.
func NewAPIController(g *gin.RouterGroup, customGeo *service.CustomGeoService) *APIController {
	a := &APIController{}
	a.initRouter(g, customGeo)
	return a
}

// checkAPIAuth is a middleware that returns 404 for unauthenticated API requests
// to hide the existence of API endpoints from unauthorized users.
//
// A personal API key is the one alternative credential: when the request
// presents one (Authorization: Bearer, or X-Api-Key), the key decides the
// request ALONE. A valid key plants its owner as the request's user (see
// session.SetRequestUser), so every gate downstream — permission middleware,
// ownership checks, reseller scoping — applies to the key exactly as it
// would to the owner's session. An unknown or revoked key, or one whose
// owner is gone or disabled, is a 401: the caller DID try to authenticate,
// so the 404 cloak for the merely-anonymous would only confuse a script
// holding a dead key. With no key header at all, session auth runs untouched.
func (a *APIController) checkAPIAuth(c *gin.Context) {
	// The sales-bot API (phase 2.4) answers authentication failures in its
	// own envelope: a bot holding a dead key, or no key, needs a
	// machine-readable 401 UNAUTHORIZED, not the panel's login message or
	// the anonymous 404 cloak below.
	botPath := isBotAPIPath(c)
	if presented := presentedApiKey(c); presented != "" {
		var apiKeyService service.ApiKeyService
		owner := apiKeyService.Authenticate(presented)
		if owner == nil {
			if botPath {
				botUnauthorized(c)
				return
			}
			pureJsonMsg(c, http.StatusUnauthorized, false, I18nWeb(c, "pages.login.loginAgain"))
			c.Abort()
			return
		}
		session.SetRequestUser(c, owner)
		c.Next()
		return
	}
	if !session.IsLogin(c) {
		if botPath {
			botUnauthorized(c)
			return
		}
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	c.Next()
}

// initRouter sets up the API routes for inbounds, server, and other endpoints.
func (a *APIController) initRouter(g *gin.RouterGroup, customGeo *service.CustomGeoService) {
	// Main API group
	api := g.Group("/panel/api")
	api.Use(a.checkAPIAuth)

	// Inbounds API
	inbounds := api.Group("/inbounds")
	a.inboundController = NewInboundController(inbounds)

	// Clients API: the account-centric read model behind the Clients page. Same
	// claim as the inbounds group because it shows the same accounts from the other
	// side; the rows are narrowed per caller inside the service.
	clients := api.Group("/clients")
	clients.Use(requirePerm(model.PermAccessInbounds))
	NewClientsController(clients)

	// Nodes API: remote data-plane servers that run inbounds for this panel.
	// Guarded by the inbounds permission — nodes are inbound infrastructure
	// (see NodeController's comment for the reasoning).
	nodes := api.Group("/nodes")
	nodes.Use(requirePerm(model.PermAccessInbounds))
	NewNodeController(nodes)

	// Personal API keys: the caller's own keys only (the controller resolves
	// the owner from the authenticated user, never from the request), so no
	// permission bit gates the group — any logged-in user, admin or reseller,
	// may hold keys, and a key's power is its owner's, never more.
	apikeys := api.Group("/apikeys")
	NewApiKeyController(apikeys)

	// Sales-bot API (phase 2.4): the versioned contract external bots drive
	// a reseller account through, authenticated by the personal API keys
	// above. No permission bit gates the group as a whole — each handler
	// resolves the caller and applies the same role, permission and
	// ownership checks the panel's own handlers apply (see botapi.go).
	bot := api.Group("/bot/v1")
	NewBotController(bot)

	// Server API
	server := api.Group("/server")
	a.serverController = NewServerController(server)

	// Custom geo sources feed Xray routing, so they follow the Xray permission. They
	// are ALSO read by the overview's geofiles dialog, which is why the group takes
	// either claim: the Xray bit alone left the dialog unreachable for anyone whose
	// only claim on it is the overview, which is every reseller. The writes inside
	// still ask for the overview bit specifically.
	customGeoGroup := api.Group("/custom-geo")
	customGeoGroup.Use(requireXrayOrOverviewManage())
	NewCustomGeoController(customGeoGroup, customGeo)

	// Extra routes
	// Mails the entire SQLite DB (every admin's inbounds, client credentials, and
	// the users table with its bcrypt hashes) to a Telegram chat: escalation-class.
	api.GET("/backuptotgbot", requireOverviewManage(), a.BackuptoTgbot)
}

// BackuptoTgbot sends a backup of the panel data to Telegram bot admins.
func (a *APIController) BackuptoTgbot(c *gin.Context) {
	a.Tgbot.SendBackupToAdmins()
}
