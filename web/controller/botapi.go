package controller

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Sales-bot API (phase 2.4): the official contract an external sales bot
// (Telegram or otherwise) drives a reseller account through. Full contract:
// docs/reseller-bot-api.md.
//
// The design rule is that this file is a TRANSPORT, not a second panel. Every
// write below is the panel's own client write with the JSON body translated
// into the panel's settings-blob shape: PrepareClientCreateFor /
// PrepareClientUpdate price it against the caller's wallet (caps, templates,
// silos, cutoff all live inside those calls), AddInboundClient /
// UpdateInboundClient persist it, and the same membership projection and
// reconcile fan-out the InboundController runs afterwards run here too. A
// rule the panel enforces cannot be skipped by going through the bot,
// because there is no bot-side rulebook to skip it with.
//
// Auth is the phase 2.3 personal API key: the group sits behind checkAPIAuth
// like every other /panel/api group, so a key authenticates as its owner and
// every handler resolves the caller from session.GetLoginUser — never from a
// body field — exactly like the panel handlers. All endpoints are
// reseller-only: the contract is a RESELLER's sales API, so an owner without
// a reseller wallet (an admin key included) gets WALLET_NOT_FOUND.
type BotController struct {
	BaseController
	// ic carries the InboundController helpers the panel's own add/update
	// handlers use for body-named targets (callerOwnsInbound,
	// applyClientMemberships, reconcileForInbounds). Reusing the controller
	// as a helper — rather than re-deriving those checks — is what keeps the
	// bot path and the panel path from drifting apart.
	ic             *InboundController
	settingService service.SettingService
}

// NewBotController creates the controller and registers its routes on the
// group the caller provides (expected: /panel/api/bot/v1 behind
// checkAPIAuth).
func NewBotController(g *gin.RouterGroup) *BotController {
	b := &BotController{}
	// Mirror NewInboundController's wiring: node inbounds push their user
	// deltas to the node agent instead of the local core.
	b.ic = &InboundController{}
	b.ic.inboundService.SetNodeService(&service.NodeService{})
	b.initRouter(g)
	return b
}

func (b *BotController) initRouter(g *gin.RouterGroup) {
	g.GET("/balance", b.balance)
	g.POST("/clients", b.createClient)
	g.POST("/clients/:email/topup", b.topupClient)
	g.GET("/clients/:email", b.clientStatus)
	g.GET("/usage", b.usage)
}

// --- envelope -----------------------------------------------------------------

// botEnvelope is the one wire shape of this API: data on success, a
// machine-readable error on failure. Bots branch on error.code, never on
// message text.
type botEnvelope struct {
	Success bool      `json:"success"`
	Data    any       `json:"data,omitempty"`
	Error   *botError `json:"error,omitempty"`
}

type botError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func botOK(c *gin.Context, status int, data any) {
	c.JSON(status, botEnvelope{Success: true, Data: data})
}

func botFail(c *gin.Context, status int, code, message string) {
	c.JSON(status, botEnvelope{Success: false, Error: &botError{Code: code, Message: message}})
}

// isBotAPIPath reports whether a request targets this API, so checkAPIAuth
// can answer its authentication failures in this API's envelope (a bot
// holding a dead key needs a machine-readable 401, not the panel's login
// message or the anonymous 404 cloak).
func isBotAPIPath(c *gin.Context) bool {
	return strings.Contains(c.Request.URL.Path, "/panel/api/bot/")
}

// botUnauthorized writes the 401 UNAUTHORIZED envelope and aborts. Used by
// checkAPIAuth for bot paths and defensively by the handlers themselves.
func botUnauthorized(c *gin.Context) {
	botFail(c, http.StatusUnauthorized, "UNAUTHORIZED", "a valid personal API key is required")
	c.Abort()
}

// botErr maps an error from the panel's service layer onto the contract's
// machine codes. Every reseller sentinel gets its own code so a bot can tell
// "ask the customer for less" apart from "ask an admin for a recharge";
// anything unrecognised is INTERNAL with a generic message — the underlying
// error is logged, never leaked to the caller.
func botErr(c *gin.Context, err error) {
	status, code := botErrorMapping(err)
	message := err.Error()
	if code == "INTERNAL" {
		logger.Warning("bot api: unmapped error: ", err)
		message = "internal error"
	}
	botFail(c, status, code, message)
}

func botErrorMapping(err error) (int, string) {
	switch {
	case errors.Is(err, service.ErrInsufficientBalance):
		return http.StatusUnprocessableEntity, "INSUFFICIENT_BALANCE"
	case errors.Is(err, service.ErrTooManyClients):
		return http.StatusUnprocessableEntity, "MAX_CLIENTS"
	case errors.Is(err, service.ErrAboveMaxCreate):
		return http.StatusUnprocessableEntity, "MAX_CREATE_GB"
	case errors.Is(err, service.ErrBelowMinCreate):
		return http.StatusUnprocessableEntity, "BELOW_MIN_CREATE"
	case errors.Is(err, service.ErrBelowMinAdd):
		return http.StatusUnprocessableEntity, "BELOW_MIN_ADD"
	case errors.Is(err, service.ErrUnlimitedAccount):
		return http.StatusUnprocessableEntity, "UNLIMITED_ACCOUNT"
	case errors.Is(err, service.ErrInvalidQuota):
		return http.StatusUnprocessableEntity, "INVALID_QUOTA"
	case errors.Is(err, service.ErrSpeedOverCap):
		return http.StatusUnprocessableEntity, "SPEED_OVER_CAP"
	case errors.Is(err, service.ErrIPOverCap):
		return http.StatusUnprocessableEntity, "IP_OVER_CAP"
	case errors.Is(err, service.ErrResellerExpired):
		return http.StatusForbidden, "RESELLER_EXPIRED"
	case errors.Is(err, service.ErrNotAReseller):
		return http.StatusNotFound, "WALLET_NOT_FOUND"
	case errors.Is(err, service.ErrClientNotOwned), errors.Is(err, service.ErrResetNotOwned),
		errors.Is(err, service.ErrResellerNotFound), errors.Is(err, service.ErrTemplateNotFound):
		return http.StatusNotFound, "NOT_FOUND"
	case errors.Is(err, service.ErrTemplateNotAssigned), errors.Is(err, service.ErrInboundNotAssignable):
		return http.StatusForbidden, "FORBIDDEN"
	case errors.Is(err, service.ErrTemplateRequired):
		return http.StatusUnprocessableEntity, "TEMPLATE_REQUIRED"
	case errors.Is(err, service.ErrTemplateInbound):
		return http.StatusUnprocessableEntity, "TEMPLATE_INBOUND"
	case errors.Is(err, service.ErrInvalidSubDomain):
		return http.StatusBadRequest, "VALIDATION"
	}
	if strings.HasPrefix(err.Error(), "Duplicate email") {
		return http.StatusConflict, "EMAIL_TAKEN"
	}
	return http.StatusInternalServerError, "INTERNAL"
}

// botCaller resolves the authenticated caller and the reseller gate every
// endpoint shares. Writes the failure and returns nil when the request must
// stop: no user (defensive — checkAPIAuth already refused those), or an
// owner with no reseller wallet.
func (b *BotController) botCaller(c *gin.Context) *model.User {
	user := session.GetLoginUser(c)
	if user == nil {
		botUnauthorized(c)
		return nil
	}
	if !user.IsReseller {
		botFail(c, http.StatusNotFound, "WALLET_NOT_FOUND", "this account has no reseller wallet")
		return nil
	}
	return user
}

const botGB = float64(int64(1) << 30)

func bytesToGB(n int64) float64 { return float64(n) / botGB }

// --- balance ------------------------------------------------------------------

// botBalance is GET /balance's data: the caller's wallet in bytes and GB,
// with the per-inbound silo breakdown when the reseller has silos.
type botBalance struct {
	Unlimited      bool                  `json:"unlimited"`
	AllowanceBytes int64                 `json:"allowanceBytes"`
	SpentBytes     int64                 `json:"spentBytes"`
	AvailableBytes int64                 `json:"availableBytes"`
	AllowanceGB    float64               `json:"allowanceGB"`
	SpentGB        float64               `json:"spentGB"`
	AvailableGB    float64               `json:"availableGB"`
	Silos          []service.SiloBalance `json:"silos"`
	PricingEnabled bool                  `json:"pricingEnabled"`
	PricePerGB     float64               `json:"pricePerGb"`
	CurrencyLabel  string                `json:"currencyLabel"`
}

func (b *BotController) balance(c *gin.Context) {
	user := b.botCaller(c)
	if user == nil {
		return
	}
	bal := resellerService.BalanceFor(user)
	if !bal.IsReseller {
		botFail(c, http.StatusNotFound, "WALLET_NOT_FOUND", "this account has no reseller wallet")
		return
	}
	silos := bal.Silos
	if silos == nil {
		silos = []service.SiloBalance{}
	}
	botOK(c, http.StatusOK, botBalance{
		Unlimited:      bal.Unlimited,
		AllowanceBytes: bal.AllowanceBytes,
		SpentBytes:     bal.SpentBytes,
		AvailableBytes: bal.AvailableBytes,
		AllowanceGB:    bytesToGB(bal.AllowanceBytes),
		SpentGB:        bytesToGB(bal.SpentBytes),
		AvailableGB:    bytesToGB(bal.AvailableBytes),
		Silos:          silos,
		PricingEnabled: bal.PricingEnabled,
		PricePerGB:     bal.PricePerGB,
		CurrencyLabel:  bal.CurrencyLabel,
	})
}

// --- usage --------------------------------------------------------------------

func (b *BotController) usage(c *gin.Context) {
	user := b.botCaller(c)
	if user == nil {
		return
	}
	report, err := resellerService.UsageReportSelf(user)
	if err != nil {
		botErr(c, err)
		return
	}
	botOK(c, http.StatusOK, report)
}

// --- client status --------------------------------------------------------------

// botClientStatus is the read model for one owned account, shared by the
// create, topup and status responses.
type botClientStatus struct {
	Email            string `json:"email"`
	InboundId        int    `json:"inboundId"`
	Enabled          bool   `json:"enabled"`
	Unlimited        bool   `json:"unlimited"`
	TotalBytes       int64  `json:"totalBytes"`
	UsedBytes        int64  `json:"usedBytes"`
	RemainingBytes   int64  `json:"remainingBytes"`
	AllTimeBytes     int64  `json:"allTimeBytes"`
	ExpiryTime       int64  `json:"expiryTime"` // unix milliseconds, 0 = no expiry
	SubId            string `json:"subId"`
	SubscriptionLink string `json:"subscriptionLink"`
	Online           bool   `json:"online"`
	LastOnline       int64  `json:"lastOnline"` // unix milliseconds
	Comment          string `json:"comment"`
	LimitIP          int    `json:"limitIp"`
}

// clientStatusData builds the status for an account the caller is already
// known to own. A missing traffic row or client entry is NOT_FOUND: the
// account the ledger names has to exist on the data plane too.
func (b *BotController) clientStatusData(email string) (*botClientStatus, error) {
	ct, client, err := b.ic.inboundService.GetClientByEmail(email)
	if err != nil || ct == nil || client == nil {
		return nil, service.ErrClientNotOwned
	}
	used := ct.Up + ct.Down
	remaining := int64(0)
	if ct.Total > 0 && ct.Total > used {
		remaining = ct.Total - used
	}
	online := false
	for _, e := range b.ic.inboundService.GetOnlineClients() {
		if strings.EqualFold(e, ct.Email) {
			online = true
			break
		}
	}
	return &botClientStatus{
		Email:            ct.Email,
		InboundId:        ct.InboundId,
		Enabled:          ct.Enable,
		Unlimited:        ct.Total == 0,
		TotalBytes:       ct.Total,
		UsedBytes:        used,
		RemainingBytes:   remaining,
		AllTimeBytes:     ct.AllTime,
		ExpiryTime:       ct.ExpiryTime,
		SubId:            client.SubID,
		SubscriptionLink: b.subscriptionLink(ct.Email, client.SubID),
		Online:           online,
		LastOnline:       ct.LastOnline,
		Comment:          client.Comment,
		LimitIP:          client.LimitIP,
	}, nil
}

// subscriptionLink builds the account's subscription URL exactly the way the
// panel's own Telegram bot does (web/service/tgbot.go buildSubscriptionURLs):
// the configured sub URI when one is set, otherwise scheme/host/path from the
// subscription settings — and then the owning reseller's SubDomain branding
// is applied by the same service call the panel uses, so a branded reseller's
// links come out on their domain automatically.
func (b *BotController) subscriptionLink(email, subId string) string {
	if subId == "" {
		return ""
	}
	ss := b.settingService
	subURI, _ := ss.GetSubURI()
	var link string
	if subURI != "" {
		link = strings.TrimSuffix(subURI, "/") + "/" + subId
	} else {
		subDomain, _ := ss.GetSubDomain()
		if subDomain == "" {
			if d, err := ss.GetWebDomain(); err == nil && d != "" {
				subDomain = d
			} else {
				subDomain = "localhost"
			}
		}
		subKeyFile, _ := ss.GetSubKeyFile()
		subCertFile, _ := ss.GetSubCertFile()
		tls := subKeyFile != "" && subCertFile != ""
		scheme := "http"
		if tls {
			scheme = "https"
		}
		subPort, _ := ss.GetSubPort()
		host := subDomain
		if !((subPort == 443 && tls) || (subPort == 80 && !tls)) && subPort > 0 {
			host = subDomain + ":" + strconv.Itoa(subPort)
		}
		subPath, _ := ss.GetSubPath()
		if !strings.HasPrefix(subPath, "/") {
			subPath = "/" + subPath
		}
		if !strings.HasSuffix(subPath, "/") {
			subPath += "/"
		}
		link = scheme + "://" + host + subPath + subId
	}
	return resellerService.SubLinkForClient(link, email)
}

func (b *BotController) clientStatus(c *gin.Context) {
	user := b.botCaller(c)
	if user == nil {
		return
	}
	email := c.Param("email")
	owns, err := resellerService.OwnsClientEmail(email, user.Id)
	if err != nil {
		botErr(c, err)
		return
	}
	if !owns {
		// Another reseller's account and a nonexistent one answer identically:
		// this endpoint must not be an existence oracle for other people's
		// customers.
		botFail(c, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	}
	status, err := b.clientStatusData(email)
	if err != nil {
		botErr(c, err)
		return
	}
	botOK(c, http.StatusOK, status)
}

// --- create -------------------------------------------------------------------

// botCreateClientRequest is POST /clients' body. totalGB is in GIGABYTES
// (fractional allowed) — the name means what it says to an API consumer; it
// is converted to the panel's byte-denominated totalGB field before the
// panel path ever sees it. totalBytes is the raw-bytes alternative for
// callers who already count in bytes; when both are sent, totalBytes wins.
type botCreateClientRequest struct {
	InboundId      int     `json:"inboundId"`
	Email          string  `json:"email"`
	TotalGB        float64 `json:"totalGB"`
	TotalBytes     int64   `json:"totalBytes"`
	ExpireDays     int     `json:"expireDays"`
	ExpiryTime     int64   `json:"expiryTime"` // unix milliseconds; wins over expireDays
	TemplateId     int     `json:"templateId"`
	Comment        string  `json:"comment"`
	LimitIP        *int    `json:"limitIp"`
	SpeedLimitDown *int    `json:"speedLimitDown"`
	SpeedLimitUp   *int    `json:"speedLimitUp"`
	Flow           string  `json:"flow"`
}

// mintBotClientCredential fills the protocol credential fields of a new
// client entry, mirroring the minting rules the panel's copy path uses
// (buildTargetClientFromSource): a fresh uuid for the uuid protocols, a
// dashless uuid as the password for the password protocols, the email itself
// as the identity for the email-identity protocols.
func mintBotClientCredential(inbound *model.Inbound, cm map[string]any) {
	dashless := func() string { return strings.ReplaceAll(uuid.NewString(), "-", "") }
	switch inbound.Protocol {
	case model.VMESS:
		cm["id"] = uuid.NewString()
		cm["security"] = "auto"
	case model.VLESS:
		cm["id"] = uuid.NewString()
		if flow, _ := cm["flow"].(string); flow == "" {
			delete(cm, "flow")
		}
	case model.Trojan, model.Shadowsocks, model.ANYTLS, model.NAIVE, model.MASQUE, model.Mieru, model.TrustTunnel:
		cm["password"] = dashless()
		if inbound.Protocol == model.Shadowsocks {
			var settings map[string]any
			if err := json.Unmarshal([]byte(inbound.Settings), &settings); err == nil {
				if method, _ := settings["method"].(string); method != "" {
					cm["method"] = method
				}
			}
		}
	case model.TUIC:
		cm["id"] = uuid.NewString()
		cm["password"] = dashless()
	case model.Hysteria, model.Hysteria2:
		cm["auth"] = dashless()
	case model.L2TP, model.PPTP, model.OPENVPN, model.OPENCONNECT, model.SSTP, model.IKEV2:
		cm["id"] = cm["email"]
		cm["password"] = dashless()
	case model.MTPROTO:
		cm["id"] = cm["email"]
		cm["secret"] = dashless()
	case model.WGC, model.AWG, model.GRE, model.SSH:
		cm["id"] = cm["email"]
	default:
		cm["id"] = uuid.NewString()
	}
}

func (b *BotController) createClient(c *gin.Context) {
	user := b.botCaller(c)
	if user == nil {
		return
	}
	if !user.Can(model.PermCreateClient) {
		botFail(c, http.StatusForbidden, "FORBIDDEN", "this account may not create clients")
		return
	}
	var req botCreateClientRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		botFail(c, http.StatusBadRequest, "VALIDATION", "request body must be valid JSON")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.InboundId <= 0 || req.Email == "" {
		botFail(c, http.StatusBadRequest, "VALIDATION", "inboundId and email are required")
		return
	}
	totalBytes := req.TotalBytes
	if totalBytes == 0 && req.TotalGB != 0 {
		totalBytes = int64(req.TotalGB * botGB)
	}
	if totalBytes < 0 || req.ExpireDays < 0 || req.ExpiryTime < 0 {
		botFail(c, http.StatusBadRequest, "VALIDATION", "totalGB, expireDays and expiryTime must not be negative")
		return
	}
	if totalBytes == 0 && req.TemplateId <= 0 {
		botFail(c, http.StatusBadRequest, "VALIDATION", "totalGB (or totalBytes, or a templateId) is required")
		return
	}

	inbound, err := b.ic.inboundService.GetInbound(req.InboundId)
	if err != nil || inbound == nil {
		botFail(c, http.StatusNotFound, "NOT_FOUND", "inbound not found")
		return
	}
	// The target is a BODY field, so — exactly as in the panel's addClient —
	// the ownership assertion happens here, and an unassigned inbound answers
	// NOT_FOUND rather than admitting it exists.
	if !b.ic.callerOwnsInbound(c, req.InboundId) {
		botFail(c, http.StatusNotFound, "NOT_FOUND", "inbound not found")
		return
	}

	expiry := req.ExpiryTime
	if expiry == 0 && req.ExpireDays > 0 {
		expiry = time.Now().Add(time.Duration(req.ExpireDays) * 24 * time.Hour).UnixMilli()
	}
	cm := map[string]any{
		"email":      req.Email,
		"enable":     true,
		"totalGB":    totalBytes,
		"expiryTime": expiry,
		"subId":      random.Seq(16),
		"comment":    req.Comment,
		"tgId":       int64(0),
		"reset":      0,
	}
	if req.Flow != "" {
		cm["flow"] = req.Flow
	}
	if req.LimitIP != nil {
		cm["limitIp"] = *req.LimitIP
	}
	if req.SpeedLimitDown != nil {
		cm["speedLimitDown"] = *req.SpeedLimitDown
	}
	if req.SpeedLimitUp != nil {
		cm["speedLimitUp"] = *req.SpeedLimitUp
	}
	if req.TemplateId > 0 {
		cm["templateId"] = req.TemplateId
	}
	mintBotClientCredential(inbound, cm)

	settings, err := json.Marshal(map[string]any{"clients": []any{cm}})
	if err != nil {
		botErr(c, err)
		return
	}
	data := &model.Inbound{Id: req.InboundId, Settings: string(settings)}

	// The panel's real create path, in the panel's order: price + reserve
	// against the caller's wallet first (caps, template, silo, cutoff all
	// inside), then the client write, rolling the reservation back if the
	// write fails.
	ticket, err := resellerService.PrepareClientCreateFor(user, data, []int{req.InboundId})
	if err != nil {
		botErr(c, err)
		return
	}
	needRestart, err := b.ic.inboundService.AddInboundClient(data)
	if err != nil {
		if rerr := resellerService.Rollback(ticket); rerr != nil {
			logger.Warning("bot api: rolling back a reseller charge whose client write failed: ", rerr)
		}
		botErr(c, err)
		return
	}
	projected, merr := b.ic.applyClientMemberships(c, req.Email, req.InboundId, []int{req.InboundId}, false)
	if merr != nil {
		logger.Warning("bot api: applying client memberships: ", merr)
	}
	b.ic.reconcileForInbounds(unionInboundIds([]int{req.InboundId}, projected), needRestart)

	status, err := b.clientStatusData(req.Email)
	if err != nil {
		botErr(c, err)
		return
	}
	botOK(c, http.StatusCreated, status)
}

// --- topup ----------------------------------------------------------------------

// botTopupRequest is POST /clients/:email/topup's body. Either field may be
// omitted, but at least one must move the account forward; negative amounts
// are refused (a deduct is a different, refund-priced operation and is not
// part of this contract).
type botTopupRequest struct {
	AddGB      float64 `json:"addGB"`
	AddBytes   int64   `json:"addBytes"`
	ExtendDays int     `json:"extendDays"`
}

func (b *BotController) topupClient(c *gin.Context) {
	user := b.botCaller(c)
	if user == nil {
		return
	}
	if !user.Can(model.PermEditClient) {
		botFail(c, http.StatusForbidden, "FORBIDDEN", "this account may not edit clients")
		return
	}
	email := c.Param("email")
	var req botTopupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		botFail(c, http.StatusBadRequest, "VALIDATION", "request body must be valid JSON")
		return
	}
	addBytes := req.AddBytes
	if addBytes == 0 && req.AddGB != 0 {
		addBytes = int64(req.AddGB * botGB)
	}
	if addBytes < 0 || req.ExtendDays < 0 {
		botFail(c, http.StatusBadRequest, "VALIDATION", "addGB and extendDays must not be negative")
		return
	}
	if addBytes == 0 && req.ExtendDays == 0 {
		botFail(c, http.StatusBadRequest, "VALIDATION", "nothing to top up: send addGB/addBytes and/or extendDays")
		return
	}

	owner, err := resellerService.ClientOwner(email)
	if err != nil {
		botErr(c, err)
		return
	}
	if owner == nil || owner.UserId != user.Id {
		botFail(c, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	}
	if !b.ic.callerOwnsInbound(c, owner.InboundId) {
		botFail(c, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	}
	inbound, err := b.ic.inboundService.GetInbound(owner.InboundId)
	if err != nil || inbound == nil {
		botFail(c, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	}
	clients, err := b.ic.inboundService.GetClients(inbound)
	if err != nil {
		botErr(c, err)
		return
	}
	var stored *model.Client
	for i := range clients {
		if strings.EqualFold(clients[i].Email, email) {
			stored = &clients[i]
			break
		}
	}
	if stored == nil {
		botFail(c, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	}
	// The raw settings entry, so every protocol field the panel stored rides
	// through the edit untouched and only the two topped-up fields move.
	cm := rawClientEntry(inbound.Settings, email)
	if cm == nil {
		botFail(c, http.StatusNotFound, "NOT_FOUND", "client not found")
		return
	}
	if addBytes > 0 {
		cm["totalGB"] = stored.TotalGB + addBytes
	}
	if req.ExtendDays > 0 {
		ms := int64(req.ExtendDays) * 24 * 60 * 60 * 1000
		switch {
		case stored.ExpiryTime > 0:
			base := stored.ExpiryTime
			if now := time.Now().UnixMilli(); base < now {
				base = now // an expired account restarts from now, like the panel's forced-expiry rule
			}
			cm["expiryTime"] = base + ms
		case stored.ExpiryTime < 0:
			// Delayed start ("starts on first use"): extending grows the
			// delay, the same reading the panel's bulk addDays gives it.
			cm["expiryTime"] = stored.ExpiryTime - ms
		default:
			cm["expiryTime"] = time.Now().UnixMilli() + ms
		}
	}
	settings, err := json.Marshal(map[string]any{"clients": []any{cm}})
	if err != nil {
		botErr(c, err)
		return
	}
	data := &model.Inbound{Id: inbound.Id, Settings: string(settings)}
	clientId := b.ic.inboundService.ClientPrimaryKey(inbound.Protocol, *stored)

	// The panel's real update path: PrepareClientUpdate prices the delta
	// against the caller's wallet (min-add, max-create, silo routing by the
	// ledger row), UpdateInboundClient persists, rollback on failure.
	ticket, err := resellerService.PrepareClientUpdate(user, data, clientId)
	if err != nil {
		botErr(c, err)
		return
	}
	needRestart, err := b.ic.inboundService.UpdateInboundClient(data, clientId)
	if err != nil {
		if rerr := resellerService.Rollback(ticket); rerr != nil {
			logger.Warning("bot api: rolling back a reseller charge whose client update failed: ", rerr)
		}
		botErr(c, err)
		return
	}
	projected, merr := b.ic.applyClientMemberships(c, email, inbound.Id, []int{inbound.Id}, false)
	if merr != nil {
		logger.Warning("bot api: applying client memberships after a topup: ", merr)
	}
	b.ic.reconcileForInbounds(unionInboundIds([]int{inbound.Id}, projected), needRestart)

	status, err := b.clientStatusData(email)
	if err != nil {
		botErr(c, err)
		return
	}
	botOK(c, http.StatusOK, status)
}

// rawClientEntry returns the stored settings entry for one account as a raw
// map, or nil when the inbound does not carry it.
func rawClientEntry(settingsJSON, email string) map[string]any {
	var settings map[string]any
	if err := json.Unmarshal([]byte(settingsJSON), &settings); err != nil {
		return nil
	}
	clients, _ := settings["clients"].([]any)
	for _, entry := range clients {
		cm, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if e, _ := cm["email"].(string); strings.EqualFold(e, email) {
			return cm
		}
	}
	return nil
}
