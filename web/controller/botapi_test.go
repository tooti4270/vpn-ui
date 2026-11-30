package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/locale"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
)

// Sales-bot API (phase 2.4), end to end through checkAPIAuth with header-only
// auth, modeled on apikey_test.go.
//
// The property under test is the contract's central promise: the bot API is a
// TRANSPORT over the panel's own paths, so a key driving it gets exactly the
// panel's answers — the wallet is charged by the same Quote, the caps refuse
// with the same sentinels (surfaced as machine codes), an unassigned inbound
// does not exist, and another reseller's customer does not exist either.

type botFixture struct {
	*apiKeyFixture
}

func newBotFixture(t *testing.T) *botFixture {
	t.Helper()
	return &botFixture{apiKeyFixture: newApiKeyFixture(t)}
}

// call drives one JSON request through a router wired like production's
// /panel/api: sessions middleware, the real checkAPIAuth, then the real bot
// controller. The credential is the Authorization header only.
func (f *botFixture) call(t *testing.T, key, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	r.Use(sessions.Sessions("vpn-ui", cookie.NewStore([]byte("test-secret"))))
	r.Use(func(c *gin.Context) {
		c.Set("base_path", "/")
		c.Set("I18n", func(i18nType locale.I18nType, key string, keyParams ...string) string { return key })
		c.Next()
	})
	apiCtrl := &APIController{}
	api := r.Group("/panel/api")
	api.Use(apiCtrl.checkAPIAuth)
	NewBotController(api.Group("/bot/v1"))

	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

type botResp struct {
	Success bool `json:"success"`
	Data    struct {
		Email            string  `json:"email"`
		TotalBytes       int64   `json:"totalBytes"`
		UsedBytes        int64   `json:"usedBytes"`
		RemainingBytes   int64   `json:"remainingBytes"`
		ExpiryTime       int64   `json:"expiryTime"`
		SubscriptionLink string  `json:"subscriptionLink"`
		AllowanceBytes   int64   `json:"allowanceBytes"`
		SpentBytes       int64   `json:"spentBytes"`
		AvailableBytes   int64   `json:"availableBytes"`
		AvailableGB      float64 `json:"availableGB"`
		TotalAllTime     int64   `json:"totalAllTime"`
		ClientCount      int     `json:"clientCount"`
	} `json:"data"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeBot(t *testing.T, w *httptest.ResponseRecorder) botResp {
	t.Helper()
	var resp botResp
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode bot response: %v (body %s)", err, w.Body.String())
	}
	return resp
}

func TestBotAPI(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("a bogus key gets the 401 UNAUTHORIZED envelope", func(t *testing.T) {
		f := newBotFixture(t)
		w := f.call(t, "vk_0000000000000000000000000000000000000000000000000000000000000000",
			http.MethodGet, "/panel/api/bot/v1/balance", "")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d; want 401, body %s", w.Code, w.Body.String())
		}
		resp := decodeBot(t, w)
		if resp.Success || resp.Error == nil || resp.Error.Code != "UNAUTHORIZED" {
			t.Errorf("envelope = %s; want success:false with code UNAUTHORIZED", w.Body.String())
		}
		// And no key at all is the same answer on a bot path (not the panel's
		// 404 cloak): a bot cannot act on a cloak.
		w = f.call(t, "", http.MethodGet, "/panel/api/bot/v1/balance", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("no key: status = %d; want 401", w.Code)
		}
	})

	t.Run("balance reports the caller's wallet", func(t *testing.T) {
		f := newBotFixture(t)
		w := f.call(t, f.saraKey, http.MethodGet, "/panel/api/bot/v1/balance", "")
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
		}
		resp := decodeBot(t, w)
		if !resp.Success {
			t.Fatalf("balance failed: %s", w.Body.String())
		}
		if resp.Data.AllowanceBytes != 100*testGB || resp.Data.SpentBytes != 10*testGB ||
			resp.Data.AvailableBytes != 90*testGB || resp.Data.AvailableGB != 90 {
			t.Errorf("wallet = allowance %d spent %d available %d (%.2f GB); want 100/10/90 GB",
				resp.Data.AllowanceBytes, resp.Data.SpentBytes, resp.Data.AvailableBytes, resp.Data.AvailableGB)
		}
	})

	t.Run("an admin key has no wallet: WALLET_NOT_FOUND", func(t *testing.T) {
		f := newBotFixture(t)
		w := f.call(t, f.aliKey, http.MethodGet, "/panel/api/bot/v1/balance", "")
		resp := decodeBot(t, w)
		if w.Code != http.StatusNotFound || resp.Success || resp.Error == nil ||
			resp.Error.Code != "WALLET_NOT_FOUND" {
			t.Errorf("status %d, envelope %s; want 404 WALLET_NOT_FOUND", w.Code, w.Body.String())
		}
	})

	t.Run("create charges the wallet and returns a subscription link", func(t *testing.T) {
		f := newBotFixture(t)
		body := fmt.Sprintf(`{"inboundId":%d,"email":"bot-buyer","totalGB":5,"expireDays":30}`,
			f.aliInbound.Id)
		w := f.call(t, f.saraKey, http.MethodPost, "/panel/api/bot/v1/clients", body)
		if w.Code != http.StatusCreated {
			t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
		}
		resp := decodeBot(t, w)
		if !resp.Success || resp.Data.Email != "bot-buyer" || resp.Data.TotalBytes != 5*testGB {
			t.Fatalf("create response = %s", w.Body.String())
		}
		if resp.Data.SubscriptionLink == "" || !strings.Contains(resp.Data.SubscriptionLink, "/sub/") {
			t.Errorf("subscription link = %q; want a /sub/ link", resp.Data.SubscriptionLink)
		}
		if resp.Data.ExpiryTime <= 0 {
			t.Errorf("expiryTime = %d; expireDays 30 must land as an absolute deadline", resp.Data.ExpiryTime)
		}
		// The panel's charge, not a bot-side imitation of it: 10 GB seeded
		// spent + the 5 GB just sold.
		if got := f.spent(t); got != 15*testGB {
			t.Errorf("spent = %d; want %d after a charged 5 GB create", got, 15*testGB)
		}
	})

	t.Run("create over the per-account cap is MAX_CREATE_GB and charges nothing", func(t *testing.T) {
		f := newBotFixture(t)
		if err := database.GetDB().Model(&model.ResellerProfile{}).Where("user_id = ?", f.sara.Id).
			Update("max_create_gb", 2).Error; err != nil {
			t.Fatalf("set cap: %v", err)
		}
		body := fmt.Sprintf(`{"inboundId":%d,"email":"bot-too-big","totalGB":5}`, f.aliInbound.Id)
		w := f.call(t, f.saraKey, http.MethodPost, "/panel/api/bot/v1/clients", body)
		resp := decodeBot(t, w)
		if resp.Success || resp.Error == nil || resp.Error.Code != "MAX_CREATE_GB" {
			t.Errorf("envelope = %s; want MAX_CREATE_GB", w.Body.String())
		}
		if got := f.spent(t); got != 10*testGB {
			t.Errorf("spent = %d; a refused create must not move the balance", got)
		}
	})

	t.Run("create beyond the balance is INSUFFICIENT_BALANCE", func(t *testing.T) {
		f := newBotFixture(t)
		body := fmt.Sprintf(`{"inboundId":%d,"email":"bot-too-poor","totalGB":95}`, f.aliInbound.Id)
		w := f.call(t, f.saraKey, http.MethodPost, "/panel/api/bot/v1/clients", body)
		resp := decodeBot(t, w)
		if resp.Success || resp.Error == nil || resp.Error.Code != "INSUFFICIENT_BALANCE" {
			t.Errorf("envelope = %s; want INSUFFICIENT_BALANCE", w.Body.String())
		}
	})

	t.Run("create on an unassigned inbound is NOT_FOUND and charges nothing", func(t *testing.T) {
		f := newBotFixture(t)
		body := fmt.Sprintf(`{"inboundId":%d,"email":"bot-backdoor","totalGB":1}`, f.rezaInbound.Id)
		w := f.call(t, f.saraKey, http.MethodPost, "/panel/api/bot/v1/clients", body)
		resp := decodeBot(t, w)
		if w.Code != http.StatusNotFound || resp.Success || resp.Error == nil ||
			resp.Error.Code != "NOT_FOUND" {
			t.Errorf("status %d, envelope %s; want 404 NOT_FOUND", w.Code, w.Body.String())
		}
		ib := &model.Inbound{}
		database.GetDB().Where("id = ?", f.rezaInbound.Id).First(ib)
		if strings.Contains(ib.Settings, "bot-backdoor") {
			t.Error("a client landed on an inbound never assigned to the reseller")
		}
		if got := f.spent(t); got != 10*testGB {
			t.Errorf("spent = %d; the refused create moved the balance", got)
		}
	})

	t.Run("topup charges the delta and extends the account", func(t *testing.T) {
		f := newBotFixture(t)
		before := decodeBot(t, f.call(t, f.saraKey, http.MethodGet,
			"/panel/api/bot/v1/clients/"+f.saraEmail, "")).Data.ExpiryTime
		w := f.call(t, f.saraKey, http.MethodPost,
			"/panel/api/bot/v1/clients/"+f.saraEmail+"/topup", `{"addGB":2,"extendDays":10}`)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
		}
		resp := decodeBot(t, w)
		if !resp.Success || resp.Data.TotalBytes != 12*testGB {
			t.Fatalf("topup response = %s; want totalBytes 12 GB", w.Body.String())
		}
		if got := f.spent(t); got != 12*testGB {
			t.Errorf("spent = %d; want %d after a 2 GB topup of a 10 GB account", got, 12*testGB)
		}
		if before != 0 && resp.Data.ExpiryTime != before+10*24*60*60*1000 {
			t.Errorf("expiry = %d; want the old deadline + 10 days (%d)", resp.Data.ExpiryTime, before+10*24*60*60*1000)
		}
		if resp.Data.ExpiryTime <= 0 {
			t.Errorf("expiryTime = %d; extendDays must set a deadline", resp.Data.ExpiryTime)
		}
	})

	t.Run("status is owner-scoped and carries the branded sub link", func(t *testing.T) {
		f := newBotFixture(t)
		// Give Sara's seeded account a subId and Sara a SubDomain, so the link
		// has something to brand.
		if err := database.GetDB().Model(&model.ResellerProfile{}).Where("user_id = ?", f.sara.Id).
			Update("sub_domain", "sara.example.com").Error; err != nil {
			t.Fatalf("set sub domain: %v", err)
		}
		if err := database.GetDB().Model(model.Inbound{}).Where("id = ?", f.aliInbound.Id).
			Update("settings", `{"clients":[`+
				`{"id":"ali-uuid","email":"ali-client","enable":true,"totalGB":0},`+
				`{"id":"sara-uuid","email":"sara-client","enable":false,"totalGB":10737418240,"subId":"sarasubid1234567"}]}`).
			Error; err != nil {
			t.Fatalf("seed subId: %v", err)
		}
		w := f.call(t, f.saraKey, http.MethodGet, "/panel/api/bot/v1/clients/"+f.saraEmail, "")
		resp := decodeBot(t, w)
		if !resp.Success || resp.Data.Email != f.saraEmail {
			t.Fatalf("status response = %s", w.Body.String())
		}
		if resp.Data.TotalBytes != 10*testGB || resp.Data.UsedBytes != 2000 ||
			resp.Data.RemainingBytes != 10*testGB-2000 {
			t.Errorf("totals = total %d used %d remaining %d; want 10 GB / 2000 / 10 GB-2000",
				resp.Data.TotalBytes, resp.Data.UsedBytes, resp.Data.RemainingBytes)
		}
		if !strings.Contains(resp.Data.SubscriptionLink, "sara.example.com") ||
			!strings.Contains(resp.Data.SubscriptionLink, "sarasubid1234567") {
			t.Errorf("subscription link = %q; want it on the reseller's SubDomain with her subId",
				resp.Data.SubscriptionLink)
		}

		// Ali's account on the same shared inbound is NOT_FOUND to Sara's key,
		// exactly as if it did not exist.
		w = f.call(t, f.saraKey, http.MethodGet, "/panel/api/bot/v1/clients/"+f.aliEmail, "")
		resp = decodeBot(t, w)
		if w.Code != http.StatusNotFound || resp.Success || resp.Error == nil ||
			resp.Error.Code != "NOT_FOUND" {
			t.Errorf("foreign client: status %d, envelope %s; want 404 NOT_FOUND", w.Code, w.Body.String())
		}
	})

	t.Run("usage returns the caller's report", func(t *testing.T) {
		f := newBotFixture(t)
		w := f.call(t, f.saraKey, http.MethodGet, "/panel/api/bot/v1/usage", "")
		resp := decodeBot(t, w)
		if !resp.Success {
			t.Fatalf("usage failed: %s", w.Body.String())
		}
		if resp.Data.ClientCount != 1 || resp.Data.TotalAllTime != 2000 {
			t.Errorf("usage = clients %d allTime %d; want 1 client, 2000 bytes",
				resp.Data.ClientCount, resp.Data.TotalAllTime)
		}
	})

	t.Run("validation failures are 400 VALIDATION", func(t *testing.T) {
		f := newBotFixture(t)
		w := f.call(t, f.saraKey, http.MethodPost, "/panel/api/bot/v1/clients", `{"email":""}`)
		resp := decodeBot(t, w)
		if w.Code != http.StatusBadRequest || resp.Error == nil || resp.Error.Code != "VALIDATION" {
			t.Errorf("status %d, envelope %s; want 400 VALIDATION", w.Code, w.Body.String())
		}
		w = f.call(t, f.saraKey, http.MethodPost, "/panel/api/bot/v1/clients", `not json`)
		resp = decodeBot(t, w)
		if w.Code != http.StatusBadRequest || resp.Error == nil || resp.Error.Code != "VALIDATION" {
			t.Errorf("bad JSON: status %d, envelope %s; want 400 VALIDATION", w.Code, w.Body.String())
		}
	})
}
