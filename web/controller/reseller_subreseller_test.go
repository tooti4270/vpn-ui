package controller

import (
	"fmt"
	"net/http/httptest"
	"net/url"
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

// The sub-reseller endpoints, end to end through the real router (phase
// 2.5): they sit OUTSIDE the PermManageResellers group, so the caller's
// parenthood — checked in the service — is the only authorization. A
// parent creates and funds a sub; an admin (not a reseller) is refused the
// self endpoints, and another reseller aiming at the sub's id gets the
// same not-found as everywhere else.

type subEndpointFixture struct {
	admin  *model.User
	parent *model.User
	other  *model.User
}

func (f *subEndpointFixture) request(t *testing.T, user *model.User, method, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("LOGIN_USER_ROW", user)
		c.Set("base_path", "/")
		c.Set("I18n", func(i18nType locale.I18nType, key string, keyParams ...string) string { return key })
		c.Next()
	})
	NewResellerController(r.Group("/panel"))
	body := ""
	if form != nil {
		body = form.Encode()
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func newSubEndpointFixture(t *testing.T) *subEndpointFixture {
	t.Helper()
	logger.InitLogger(logging.CRITICAL)
	if err := database.InitDB(filepath.Join(t.TempDir(), "reseller-subs.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()
	admin := &model.User{Username: "sub-ep-admin", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	if err := db.Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	var svc service.ResellerService
	parent, err := svc.AddReseller(admin, service.ResellerSpec{
		Username: "sub-ep-parent", Password: "secret", Enable: true,
		AllowanceGB: 100, AllowSubResellers: true,
	})
	if err != nil {
		t.Fatalf("AddReseller parent: %v", err)
	}
	other, err := svc.AddReseller(admin, service.ResellerSpec{
		Username: "sub-ep-other", Password: "secret", Enable: true,
		AllowanceGB: 100, AllowSubResellers: true,
	})
	if err != nil {
		t.Fatalf("AddReseller other: %v", err)
	}
	return &subEndpointFixture{admin: admin, parent: parent, other: other}
}

func TestSubResellerEndpoints(t *testing.T) {
	f := newSubEndpointFixture(t)

	// The parent creates a sub with a 10 GB carve.
	add := url.Values{
		"username": {"sub-ep-child"}, "password": {"secret"}, "enable": {"true"},
		"allowanceGb": {"10"},
	}
	if w := f.request(t, f.parent, "POST", "/panel/resellers/subs/add", add); !strings.Contains(w.Body.String(), `"success":true`) {
		t.Fatalf("parent add sub = %s; want success", w.Body.String())
	}
	// The sub is listed for its parent, with the subtree aggregate.
	w := f.request(t, f.parent, "GET", "/panel/resellers/mySubs", nil)
	if !strings.Contains(w.Body.String(), `"success":true`) ||
		!strings.Contains(w.Body.String(), `"username":"sub-ep-child"`) ||
		!strings.Contains(w.Body.String(), `"subCount":1`) {
		t.Errorf("parent mySubs = %s; want success with the sub and a subtree count of 1", w.Body.String())
	}
	// The carve landed on the parent's spent.
	var svc service.ResellerService
	bal := svc.BalanceFor(f.parent)
	if bal.SpentBytes != 10*1024*1024*1024 {
		t.Errorf("parent spent after HTTP carve = %d; want 10 GB", bal.SpentBytes)
	}

	// An admin is not a reseller: the self endpoints refuse him.
	if w := f.request(t, f.admin, "GET", "/panel/resellers/mySubs", nil); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("admin mySubs = %s; want refusal", w.Body.String())
	}
	if w := f.request(t, f.admin, "POST", "/panel/resellers/subs/add", add); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("admin add sub = %s; want refusal (admins do not create subs)", w.Body.String())
	}

	// Another reseller cannot recharge this parent's sub by id.
	var subId int
	if err := database.GetDB().Model(&model.User{}).
		Where("username = ?", "sub-ep-child").Pluck("id", &subId).Error; err != nil {
		t.Fatalf("find sub id: %v", err)
	}
	recharge := url.Values{"gb": {"5"}}
	path := fmt.Sprintf("/panel/resellers/subs/recharge/%d", subId)
	if w := f.request(t, f.other, "POST", path, recharge); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("other reseller recharge = %s; want not-found refusal", w.Body.String())
	}
	// The real parent can.
	if w := f.request(t, f.parent, "POST", path, recharge); !strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("parent recharge = %s; want success", w.Body.String())
	}
	if bal := svc.BalanceFor(f.parent); bal.SpentBytes != 15*1024*1024*1024 {
		t.Errorf("parent spent after HTTP recharge = %d; want 15 GB", bal.SpentBytes)
	}
}
