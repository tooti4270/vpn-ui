package controller

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"

	"github.com/gin-gonic/gin"
)

// Ingress route scoping (inbound phase 2.2): the routes are gated like
// inbound update — PermEditInbound + requireInboundAccess on the ENTRY
// inbound — so a fully permissioned admin without a grant for the entry
// is refused, while the granted admin's route CRUD works. The service's
// own validation (same-host targets) is covered in web/service; this
// pins the wiring.
func TestIngressRouteScoping(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newIdorFixture(t)
	db := database.GetDB()

	// A same-host target for Ali's entry (both local, NodeId 0).
	target := &model.Inbound{
		UserId: f.ali.Id, Tag: "inbound-41009", Port: 41009, Protocol: model.VLESS, Enable: true,
		Settings: `{"clients":[{"id":"t-uuid","email":"t-client","enable":true}]}`,
	}
	if err := db.Create(target).Error; err != nil {
		t.Fatalf("create target: %v", err)
	}

	path := fmt.Sprintf("/panel/api/inbounds/%d/ingress/routes", f.aliInbound.Id)
	form := url.Values{
		"matchType":       {"sni"},
		"value":           {"a.example.com"},
		"targetInboundId": {fmt.Sprint(target.Id)},
		"enable":          {"true"},
	}.Encode()

	// Reza holds every permission bit but no grant for Ali's inbound.
	w := f.as(t, f.reza, http.MethodPost, path, form)
	if hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatal("Reza created an ingress route on Ali's inbound")
	}
	w = f.as(t, f.reza, http.MethodGet, fmt.Sprintf("/panel/api/inbounds/%d/ingress", f.aliInbound.Id), "")
	if hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatal("Reza read the ingress view of Ali's inbound")
	}

	// Ali (granted, permissioned) can create, read and delete.
	w = f.as(t, f.ali, http.MethodPost, path, form)
	if !hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatalf("Ali could not create an ingress route on his own inbound: %s", w.Body.String())
	}
	w = f.as(t, f.ali, http.MethodGet, fmt.Sprintf("/panel/api/inbounds/%d/ingress", f.aliInbound.Id), "")
	if !hostRespSuccess(t, w.Body.Bytes()) || !strings.Contains(w.Body.String(), "a.example.com") {
		t.Fatalf("Ali could not read his ingress view: %s", w.Body.String())
	}
	var routes []model.IngressRoute
	if err := db.Find(&routes).Error; err != nil || len(routes) != 1 {
		t.Fatalf("routes in DB: %v n=%d", err, len(routes))
	}
	route := routes[0]
	if route.EntryInboundId != f.aliInbound.Id || route.TargetInboundId != target.Id || route.MatchType != "sni" {
		t.Fatalf("stored route wrong: %+v", route)
	}
	w = f.as(t, f.reza, http.MethodPost, fmt.Sprintf("%s/del/%d", path, route.Id), "")
	if hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatal("Reza deleted an ingress route on Ali's inbound")
	}
	w = f.as(t, f.ali, http.MethodPost, fmt.Sprintf("%s/del/%d", path, route.Id), "")
	if !hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatalf("Ali could not delete his ingress route: %s", w.Body.String())
	}
	var count int64
	if err := db.Model(&model.IngressRoute{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("after delete: count=%d err=%v", count, err)
	}
}
