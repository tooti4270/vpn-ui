package controller

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/locale"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
	"github.com/op/go-logging"
)

// Phase 1.11, end to end through the real routers: an admin's Clients and
// Inbounds lists hide a reseller's customers until explicitly asked, and the
// per-reseller view off the Resellers page is gated like every other
// reseller endpoint — creator yes, fellow admin not-found, reseller refused.
// Same seeded-session pattern as idor_test.go.

type hideClientsFixture struct {
	creator  *model.User
	other    *model.User
	reseller *model.User
}

func (f *hideClientsFixture) as(t *testing.T, user *model.User, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("LOGIN_USER_ROW", user)
		c.Set("base_path", "/")
		c.Set("I18n", func(i18nType locale.I18nType, key string, keyParams ...string) string { return key })
		c.Next()
	})
	NewClientsController(r.Group("/panel/api/clients"))
	NewInboundController(r.Group("/panel/api/inbounds"))
	req := httptest.NewRequest("GET", path, strings.NewReader(""))
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func newHideClientsFixture(t *testing.T) *hideClientsFixture {
	t.Helper()
	logger.InitLogger(logging.CRITICAL)
	// MigrationAccounts takes a pre-flight backup of config.GetDBPath(), so
	// the test DB has to live there (the newAccountsDB pattern in the service
	// tests) or the migration silently skips and no accounts exist to list.
	dir := t.TempDir()
	t.Setenv("VPNUI_DB_FOLDER", dir)
	if err := database.InitDB(config.GetDBPath()); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()

	all := model.Permission(0)
	for _, d := range model.AllPermissions {
		all |= d.Bit
	}
	creator := &model.User{Username: "hc-creator", Password: "x", Enable: true, Permissions: all}
	other := &model.User{Username: "hc-other", Password: "x", Enable: true, Permissions: all}
	for _, u := range []*model.User{creator, other} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create admin: %v", err)
		}
	}

	inbound := &model.Inbound{
		UserId: creator.Id, Tag: "inbound-42001", Port: 42001, Protocol: model.VMESS, Enable: true,
		Settings: `{"clients":[{"id":"house-uuid","email":"house@example.com","enable":true},` +
			`{"id":"sold-uuid","email":"sold@example.com","enable":true}]}`,
	}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	// The admins hold the inbound first: AddReseller may only assign inbounds
	// its caller already holds, and it grants the reseller from that set.
	var adminService service.AdminService
	for _, u := range []*model.User{creator, other} {
		if err := adminService.GrantInbound(u.Id, inbound.Id); err != nil {
			t.Fatalf("grant to %s: %v", u.Username, err)
		}
	}
	var resellerService service.ResellerService
	reseller, err := resellerService.AddReseller(creator, service.ResellerSpec{
		Username: "hc-reseller", Password: "secret", Enable: true, AllowanceGB: 10,
		InboundIds: []int{inbound.Id},
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}

	var accountService service.AccountService
	accountService.MigrationAccounts()
	if err := db.Create(&model.ResellerClient{
		Email: "sold@example.com", InboundId: inbound.Id, UserId: reseller.Id, ChargedBytes: 100,
	}).Error; err != nil {
		t.Fatalf("create ownership row: %v", err)
	}
	return &hideClientsFixture{creator: creator, other: other, reseller: reseller}
}

type listAnswer struct {
	Success bool `json:"success"`
	Obj     struct {
		Rows []struct {
			Email string `json:"email"`
		} `json:"rows"`
		Total        int    `json:"total"`
		ResellerName string `json:"resellerName"`
	} `json:"obj"`
}

func decodeList(t *testing.T, w *httptest.ResponseRecorder) listAnswer {
	t.Helper()
	var answer listAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		t.Fatalf("decode list answer: %v\n%s", err, w.Body.String())
	}
	return answer
}

func TestClientsListHidesResellerClientsByDefault(t *testing.T) {
	f := newHideClientsFixture(t)

	answer := decodeList(t, f.as(t, f.creator, "/panel/api/clients/list"))
	if !answer.Success {
		t.Fatalf("default list refused the creator admin")
	}
	if answer.Obj.Total != 1 {
		t.Errorf("default list total = %d, want 1: the reseller's customer is in "+
			"the count as well as the rows", answer.Obj.Total)
	}
	body := f.as(t, f.creator, "/panel/api/clients/list").Body.String()
	if strings.Contains(body, "sold@example.com") {
		t.Errorf("default list leaks the reseller's customer:\n%s", body)
	}
	if !strings.Contains(body, "house@example.com") {
		t.Errorf("default list lost the house account:\n%s", body)
	}

	answer = decodeList(t, f.as(t, f.creator, "/panel/api/clients/list?showResellerClients=true"))
	if !answer.Success || answer.Obj.Total != 2 {
		t.Errorf("opt-in list total = %d (success %v), want 2", answer.Obj.Total, answer.Success)
	}
}

func TestClientsListPerResellerView(t *testing.T) {
	f := newHideClientsFixture(t)
	path := fmt.Sprintf("/panel/api/clients/list?resellerId=%d", f.reseller.Id)

	// The creator gets exactly that reseller's accounts, named.
	answer := decodeList(t, f.as(t, f.creator, path))
	if !answer.Success || answer.Obj.Total != 1 {
		t.Fatalf("creator's per-reseller view: success %v, total %d; want one row",
			answer.Success, answer.Obj.Total)
	}
	if answer.Obj.Rows[0].Email != "sold@example.com" {
		t.Errorf("per-reseller view row = %s, want the reseller's customer", answer.Obj.Rows[0].Email)
	}
	if answer.Obj.ResellerName != "hc-reseller" {
		t.Errorf("per-reseller view names %q, want hc-reseller", answer.Obj.ResellerName)
	}

	// A fellow admin holding the same permission bit gets not-found: the
	// endpoint must not confirm another admin's reseller exists.
	if w := f.as(t, f.other, path); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("non-creator read the per-reseller view: %s", w.Body.String())
	}
	// A reseller caller is refused outright: their derived mask never holds
	// PermManageResellers.
	if w := f.as(t, f.reseller, path); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("reseller caller read the per-reseller view: %s", w.Body.String())
	}
	// And an id that is not a reseller at all is not-found to its own creator.
	bogus := fmt.Sprintf("/panel/api/clients/list?resellerId=%d", f.creator.Id)
	if w := f.as(t, f.creator, bogus); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("per-reseller view of a non-reseller id answered: %s", w.Body.String())
	}
}

// A reseller caller's Clients list is identical with and without the
// parameter: it is an admin's ask and must not move their view.
func TestClientsListResellerCallerUnaffectedByParameter(t *testing.T) {
	f := newHideClientsFixture(t)
	for _, path := range []string{
		"/panel/api/clients/list",
		"/panel/api/clients/list?showResellerClients=true",
		"/panel/api/clients/list?showResellerClients=false",
	} {
		answer := decodeList(t, f.as(t, f.reseller, path))
		if !answer.Success || answer.Obj.Total != 1 || answer.Obj.Rows[0].Email != "sold@example.com" {
			t.Errorf("reseller list %s: success %v, total %d; want exactly their own account",
				path, answer.Success, answer.Obj.Total)
		}
	}
}

func TestInboundsListHidesResellerClientsByDefault(t *testing.T) {
	f := newHideClientsFixture(t)

	body := f.as(t, f.creator, "/panel/api/inbounds/list").Body.String()
	if strings.Contains(body, "sold@example.com") {
		t.Errorf("default inbounds list leaks the reseller's customer:\n%s", body)
	}
	if !strings.Contains(body, "house@example.com") {
		t.Errorf("default inbounds list lost the house client:\n%s", body)
	}

	body = f.as(t, f.creator, "/panel/api/inbounds/list?showResellerClients=true").Body.String()
	if !strings.Contains(body, "sold@example.com") {
		t.Errorf("opt-in inbounds list is missing the reseller's customer:\n%s", body)
	}

	// The reseller's own list shows their client and not the house's,
	// whatever the parameter says.
	for _, path := range []string{"/panel/api/inbounds/list", "/panel/api/inbounds/list?showResellerClients=true"} {
		body = f.as(t, f.reseller, path).Body.String()
		if !strings.Contains(body, "sold@example.com") || strings.Contains(body, "house@example.com") {
			t.Errorf("reseller inbounds list %s is not exactly their own clients:\n%s", path, body)
		}
	}
}
