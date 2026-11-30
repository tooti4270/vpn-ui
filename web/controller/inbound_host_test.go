package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"

	"github.com/gin-gonic/gin"
)

// Host route scoping (inbound phase 1.1): the routes are gated like
// inbound update — PermEditInbound + requireInboundAccess — so a fully
// permissioned admin without a grant for the inbound, and a reseller
// (whose derived mask holds no *Inbound bit at all), are both refused,
// while the granted admin's CRUD works.

func hostRespSuccess(t *testing.T, body []byte) bool {
	t.Helper()
	var resp struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("response is not the panel JSON shape: %v (%s)", err, body)
	}
	return resp.Success
}

func TestInboundHostRouteScoping(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newIdorFixture(t)
	path := fmt.Sprintf("/panel/api/inbounds/%d/hosts", f.aliInbound.Id)
	form := url.Values{
		"remark":  {"cdn"},
		"address": {"cdn.example"},
		"port":    {"443"},
		"enable":  {"true"},
	}.Encode()

	// Reza holds every permission bit but no grant for Ali's inbound.
	w := f.as(t, f.reza, http.MethodPost, path, form)
	if hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatal("Reza created a host on Ali's inbound")
	}
	w = f.as(t, f.reza, http.MethodGet, path, "")
	if hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatal("Reza listed hosts on Ali's inbound")
	}

	// A reseller, even WITH a grant for the inbound, holds no
	// PermEditInbound bit: host writes are refused by the permission gate.
	db := database.GetDB()
	reseller := &model.User{Username: "seller", Password: "x", Enable: true, IsReseller: true}
	if err := db.Create(reseller).Error; err != nil {
		t.Fatalf("create reseller: %v", err)
	}
	if err := db.Create(&model.InboundAccess{UserId: reseller.Id, InboundId: f.aliInbound.Id}).Error; err != nil {
		t.Fatalf("grant reseller: %v", err)
	}
	w = f.as(t, reseller, http.MethodPost, path, form)
	if hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatal("a reseller created a host on an assigned inbound")
	}

	var count int64
	if err := db.Model(&model.InboundHost{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("refused writes still landed: count=%d err=%v", count, err)
	}

	// Ali (granted, permissioned) can create, list, update and delete.
	w = f.as(t, f.ali, http.MethodPost, path, form)
	if !hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatalf("Ali could not create a host on his own inbound: %s", w.Body.String())
	}
	w = f.as(t, f.ali, http.MethodGet, path, "")
	if !hostRespSuccess(t, w.Body.Bytes()) || !strings.Contains(w.Body.String(), "cdn.example") {
		t.Fatalf("Ali could not list his hosts: %s", w.Body.String())
	}
	var hosts []model.InboundHost
	if err := db.Find(&hosts).Error; err != nil || len(hosts) != 1 {
		t.Fatalf("hosts in DB: %v n=%d", err, len(hosts))
	}
	host := hosts[0]
	if host.InboundId != f.aliInbound.Id || host.Address != "cdn.example" || host.Port != 443 {
		t.Fatalf("stored host wrong: %+v", host)
	}
	upd := url.Values{"address": {"new.example"}}.Encode()
	w = f.as(t, f.ali, http.MethodPost, fmt.Sprintf("%s/update/%d", path, host.Id), upd)
	if !hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatalf("Ali could not update his host: %s", w.Body.String())
	}
	// Reza still cannot delete it.
	w = f.as(t, f.reza, http.MethodPost, fmt.Sprintf("%s/del/%d", path, host.Id), "")
	if hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatal("Reza deleted a host on Ali's inbound")
	}
	w = f.as(t, f.ali, http.MethodPost, fmt.Sprintf("%s/del/%d", path, host.Id), "")
	if !hostRespSuccess(t, w.Body.Bytes()) {
		t.Fatalf("Ali could not delete his host: %s", w.Body.String())
	}
	if err := db.Model(&model.InboundHost{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("after delete: count=%d err=%v", count, err)
	}
}
