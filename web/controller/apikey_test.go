package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/locale"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
)

// Personal API keys, end to end through checkAPIAuth.
//
// The property under test is not "a key logs you in" — it is that a key is
// EXACTLY its owner and nothing more. Sara the reseller is assigned Ali's
// inbound and sells on it beside Ali's own accounts; Reza's inbound was never
// assigned to her. Her key must inherit all of that: her own accounts on the
// assigned inbound reachable, everything else exactly as unreachable as it
// is for her session. Ali's key likewise carries Ali's admin permissions —
// his own inbound in full, and no grant on Reza's that he never held.

type apiKeyFixture struct {
	*resellerFixture
	saraKey string
	aliKey  string
}

// withKey drives one request through a router wired like production's
// /panel/api: the sessions middleware (so the no-key path can run), the real
// checkAPIAuth, then the real inbound and apikey controllers. The credential
// is the header only — no LOGIN_USER_ROW seeding anywhere, which is the
// whole point: if these pass, the key alone did it.
func (f *apiKeyFixture) withKey(t *testing.T, key, method, path, body string) *httptest.ResponseRecorder {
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
	NewInboundController(api.Group("/inbounds"))
	NewApiKeyController(api.Group("/apikeys"))

	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func newApiKeyFixture(t *testing.T) *apiKeyFixture {
	t.Helper()
	f := newResellerFixture(t)
	var svc service.ApiKeyService
	saraKey, _, err := svc.Generate(f.sara.Id, "sara-script")
	if err != nil {
		t.Fatalf("generate sara key: %v", err)
	}
	aliKey, _, err := svc.Generate(f.ali.Id, "ali-script")
	if err != nil {
		t.Fatalf("generate ali key: %v", err)
	}
	return &apiKeyFixture{resellerFixture: f, saraKey: saraKey, aliKey: aliKey}
}

func TestApiKeyAuthIntegration(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("no key keeps the anonymous 404 cloak, a bogus key is a 401", func(t *testing.T) {
		f := newApiKeyFixture(t)
		w := f.withKey(t, "", http.MethodGet, "/panel/api/inbounds/list", "")
		if w.Code != http.StatusNotFound {
			t.Errorf("no key: status = %d; want the pre-existing 404 cloak", w.Code)
		}
		w = f.withKey(t, "vk_0000000000000000000000000000000000000000000000000000000000000000",
			http.MethodGet, "/panel/api/inbounds/list", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("bogus key: status = %d; want 401, body %s", w.Code, w.Body.String())
		}
	})

	t.Run("a reseller key accesses her own client on her assigned inbound", func(t *testing.T) {
		f := newApiKeyFixture(t)
		w := f.withKey(t, f.saraKey, http.MethodGet,
			fmt.Sprintf("/panel/api/inbounds/get/%d", f.aliInbound.Id), "")
		body := w.Body.String()
		if !strings.Contains(body, `"success":true`) || !strings.Contains(body, f.saraEmail) {
			t.Fatalf("sara's key could not read her own account on her assigned inbound: %s", body)
		}
		// And the scoping she lives under by session applies to the key too:
		// Ali's account on that same shared inbound stays invisible.
		if strings.Contains(body, f.aliEmail) {
			t.Errorf("sara's key saw Ali's account on the shared inbound: %s", body)
		}
	})

	t.Run("a reseller key cannot create or read on an inbound not assigned to her", func(t *testing.T) {
		f := newApiKeyFixture(t)
		// Read: Reza's inbound does not exist as far as her key is concerned.
		w := f.withKey(t, f.saraKey, http.MethodGet,
			fmt.Sprintf("/panel/api/inbounds/get/%d", f.rezaInbound.Id), "")
		if strings.Contains(w.Body.String(), "reza-uuid") || strings.Contains(w.Body.String(), `"success":true`) {
			t.Errorf("sara's key read an unassigned inbound: %s", w.Body.String())
		}
		// Create: a client posted at the unassigned inbound must not land.
		body := url.Values{
			"id":       {fmt.Sprint(f.rezaInbound.Id)},
			"settings": {`{"clients":[{"id":"sara-backdoor","email":"sara-backdoor","enable":true}]}`},
		}.Encode()
		f.withKey(t, f.saraKey, http.MethodPost, "/panel/api/inbounds/addClient", body)
		ib := &model.Inbound{}
		database.GetDB().Where("id = ?", f.rezaInbound.Id).First(ib)
		if strings.Contains(ib.Settings, "sara-backdoor") {
			t.Error("sara's key provisioned a client on an inbound never assigned to her")
		}
		// No charge for the refused create either.
		if got := f.spent(t); got != 10*testGB {
			t.Errorf("spent = %d; the refused create moved the balance (want %d)", got, 10*testGB)
		}
	})

	t.Run("an admin key works per the admin's own permissions", func(t *testing.T) {
		f := newApiKeyFixture(t)
		// Ali's own inbound, in full — including his own client, which Sara's
		// key above could not see.
		w := f.withKey(t, f.aliKey, http.MethodGet,
			fmt.Sprintf("/panel/api/inbounds/get/%d", f.aliInbound.Id), "")
		if !strings.Contains(w.Body.String(), f.aliEmail) {
			t.Errorf("ali's key could not read his own inbound in full: %s", w.Body.String())
		}
		// But the key is Ali, not a super admin: Reza's inbound was never
		// granted to him, so it stays out of reach for the key too.
		w = f.withKey(t, f.aliKey, http.MethodGet,
			fmt.Sprintf("/panel/api/inbounds/get/%d", f.rezaInbound.Id), "")
		if strings.Contains(w.Body.String(), "reza-uuid") {
			t.Errorf("ali's key reached an inbound Ali was never granted: %s", w.Body.String())
		}
	})

	t.Run("a revoked key and a disabled owner's key both die at the door", func(t *testing.T) {
		f := newApiKeyFixture(t)
		var svc service.ApiKeyService
		keys, err := svc.List(f.sara.Id)
		if err != nil || len(keys) != 1 {
			t.Fatalf("list sara keys: %v (%d)", err, len(keys))
		}
		if err := svc.Revoke(f.sara.Id, keys[0].Id); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		w := f.withKey(t, f.saraKey, http.MethodGet, "/panel/api/inbounds/list", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("revoked key: status = %d; want 401", w.Code)
		}

		// Disable Ali (the Phase 1 cutoff lever) and his key dies with him.
		if err := database.GetDB().Model(model.User{}).Where("id = ?", f.ali.Id).
			Update("enable", false).Error; err != nil {
			t.Fatalf("disable ali: %v", err)
		}
		w = f.withKey(t, f.aliKey, http.MethodGet, "/panel/api/inbounds/list", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("disabled owner's key: status = %d; want 401", w.Code)
		}
	})

	t.Run("the X-Api-Key header authenticates too, and key management is owner-scoped", func(t *testing.T) {
		f := newApiKeyFixture(t)
		// X-Api-Key instead of the Bearer header.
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
		NewApiKeyController(api.Group("/apikeys"))
		req := httptest.NewRequest(http.MethodGet, "/panel/api/apikeys/list", nil)
		req.Header.Set("X-Api-Key", f.saraKey)
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		body := w.Body.String()
		if !strings.Contains(body, "sara-script") {
			t.Fatalf("sara's key could not list her own keys via X-Api-Key: %s", body)
		}
		if strings.Contains(body, "ali-script") {
			t.Errorf("sara's key listed Ali's keys: %s", body)
		}
	})
}
