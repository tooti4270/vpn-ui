package controller

import (
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/locale"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
	"github.com/op/go-logging"
)

// The reseller history / usage endpoints, end to end through the real router:
// the history of one admin's reseller must read as not-found to another admin,
// and the self usage endpoint must refuse anyone who is not a reseller. Same
// seeded-session pattern as idor_test.go.

type resellerHistoryFixture struct {
	creator  *model.User
	other    *model.User
	reseller *model.User
}

func (f *resellerHistoryFixture) as(t *testing.T, user *model.User, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("LOGIN_USER_ROW", user)
		c.Set("base_path", "/")
		c.Set("I18n", func(i18nType locale.I18nType, key string, keyParams ...string) string { return key })
		c.Next()
	})
	NewResellerController(r.Group("/panel"))
	req := httptest.NewRequest("GET", path, strings.NewReader(""))
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func newResellerHistoryFixture(t *testing.T) *resellerHistoryFixture {
	t.Helper()
	logger.InitLogger(logging.CRITICAL)
	if err := database.InitDB(filepath.Join(t.TempDir(), "reseller-history.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()
	creator := &model.User{Username: "rh-creator", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	other := &model.User{Username: "rh-other", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	for _, u := range []*model.User{creator, other} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create admin: %v", err)
		}
	}
	var svc service.ResellerService
	reseller, err := svc.AddReseller(creator, service.ResellerSpec{
		Username: "rh-reseller", Password: "secret", Enable: true, AllowanceGB: 10,
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	return &resellerHistoryFixture{creator: creator, other: other, reseller: reseller}
}

func TestResellerHistoryEndpointIDOR(t *testing.T) {
	f := newResellerHistoryFixture(t)
	historyPath := fmt.Sprintf("/panel/resellers/history/%d", f.reseller.Id)
	usagePath := fmt.Sprintf("/panel/resellers/usage/%d", f.reseller.Id)

	// The creator reads the history (it holds the create row) and the report.
	if w := f.as(t, f.creator, historyPath); !strings.Contains(w.Body.String(), `"success":true`) ||
		!strings.Contains(w.Body.String(), `"create"`) {
		t.Errorf("creator history = %s; want success with the create row", w.Body.String())
	}
	if w := f.as(t, f.creator, usagePath); !strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("creator usage = %s; want success", w.Body.String())
	}
	// Another admin holding the same permission bit gets not-found on both:
	// the endpoints must not even confirm the reseller exists.
	for _, path := range []string{historyPath, usagePath} {
		if w := f.as(t, f.other, path); strings.Contains(w.Body.String(), `"success":true`) {
			t.Errorf("non-creator read %s: %s", path, w.Body.String())
		}
	}
}

func TestResellerMyUsageEndpoint(t *testing.T) {
	f := newResellerHistoryFixture(t)
	// The reseller reads his own report (no id in the path to aim elsewhere).
	if w := f.as(t, f.reseller, "/panel/resellers/myUsage"); !strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("reseller myUsage = %s; want success", w.Body.String())
	}
	// An admin is not a reseller: refused, not served someone else's report.
	if w := f.as(t, f.creator, "/panel/resellers/myUsage"); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("admin myUsage = %s; want refusal", w.Body.String())
	}
}
