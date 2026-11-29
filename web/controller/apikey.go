package controller

import (
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-gonic/gin"
)

// ApiKeyController serves the /panel/api/apikeys group: the logged-in user's
// OWN personal API keys. Every handler keys off the session/API-authenticated
// caller (session.GetLoginUser), never off a posted user id, so there is no
// way to name someone else's keys into reach — the service additionally scopes
// every query by owner, so a handler bug here could not widen it either.
//
// The group itself sits behind checkAPIAuth like every other /panel/api
// group, which means these endpoints are reachable BY API key too: a key can
// list and revoke its owner's keys (including itself). Creating a key still
// returns a fresh plaintext, so a leaked key could mint a successor before
// being revoked — the same trade-off every panel with self-service keys
// makes, and the reason revocation is one click and takes effect instantly.
type ApiKeyController struct {
	BaseController
	apiKeyService service.ApiKeyService
}

// NewApiKeyController creates the controller and registers its routes on the
// group the caller provides.
func NewApiKeyController(g *gin.RouterGroup) *ApiKeyController {
	a := &ApiKeyController{}
	a.initRouter(g)
	return a
}

func (a *ApiKeyController) initRouter(g *gin.RouterGroup) {
	g.GET("/list", a.list)
	g.POST("/add", a.add)
	g.POST("/revoke/:id", a.revoke)
}

// apiKeyCreateResult is the create response: the stored row (hash is json:"-"
// on the model, so only metadata crosses) plus the plaintext key, this once.
type apiKeyCreateResult struct {
	Plaintext string `json:"key"`
	Prefix    string `json:"prefix"`
	Name      string `json:"name"`
}

func (a *ApiKeyController) list(c *gin.Context) {
	user := session.GetLoginUser(c)
	if user == nil {
		jsonObj(c, nil, errNotOwned)
		return
	}
	keys, err := a.apiKeyService.List(user.Id)
	jsonObj(c, keys, err)
}

// add creates a key for the CALLER and returns its plaintext exactly once.
// The name arrives as a plain form field; the model is never bound wholesale,
// so a crafted post cannot set KeyHash, Prefix, Revoked or LastUsedAt.
func (a *ApiKeyController) add(c *gin.Context) {
	user := session.GetLoginUser(c)
	if user == nil {
		jsonMsg(c, "add api key", errNotOwned)
		return
	}
	plain, key, err := a.apiKeyService.Generate(user.Id, c.PostForm("name"))
	if err != nil {
		jsonMsg(c, "add api key", err)
		return
	}
	jsonObj(c, apiKeyCreateResult{Plaintext: plain, Prefix: key.Prefix, Name: key.Name}, nil)
}

func (a *ApiKeyController) revoke(c *gin.Context) {
	user := session.GetLoginUser(c)
	if user == nil {
		jsonMsg(c, "revoke api key", errNotOwned)
		return
	}
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "revoke api key", err)
		return
	}
	err = a.apiKeyService.Revoke(user.Id, id)
	jsonMsg(c, "revoke api key", err)
}

// presentedApiKey extracts the personal API key a request carries, if any:
// `Authorization: Bearer <key>` first, then the `X-Api-Key` header. An empty
// result means "no key presented" — session auth decides the request, exactly
// as before keys existed.
func presentedApiKey(c *gin.Context) string {
	if auth := c.GetHeader("Authorization"); auth != "" {
		if scheme, token, ok := strings.Cut(auth, " "); ok && strings.EqualFold(scheme, "Bearer") {
			return strings.TrimSpace(token)
		}
	}
	return strings.TrimSpace(c.GetHeader("X-Api-Key"))
}
