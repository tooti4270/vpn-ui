package controller

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// The silo endpoints, end to end through the real router (phase 2.2): the
// managing admin reads his reseller's silos, another admin holding the same
// permission bit gets not-found, and the reseller's own read-only endpoint
// serves only a reseller.

func TestResellerSiloEndpointsIDOR(t *testing.T) {
	f := newResellerHistoryFixture(t)
	db := database.GetDB()
	inbound := &model.Inbound{
		UserId: f.creator.Id, Tag: "inbound-42201", Port: 42201,
		Protocol: model.VMESS, Enable: true, Settings: `{"clients":[]}`,
	}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	if err := db.Create(&model.InboundAccess{UserId: f.reseller.Id, InboundId: inbound.Id}).Error; err != nil {
		t.Fatalf("grant inbound: %v", err)
	}
	if err := db.Create(&model.ResellerSilo{
		ResellerId: f.reseller.Id, InboundId: inbound.Id,
		AllowanceBytes: 10 << 30, Coefficient: 2,
	}).Error; err != nil {
		t.Fatalf("create silo: %v", err)
	}

	listPath := fmt.Sprintf("/panel/resellers/silos/%d", f.reseller.Id)
	if w := f.as(t, f.creator, listPath); !strings.Contains(w.Body.String(), `"success":true`) ||
		!strings.Contains(w.Body.String(), `"inboundId"`) {
		t.Errorf("creator silo list = %s; want success with the silo", w.Body.String())
	}
	if w := f.as(t, f.other, listPath); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("non-creator silo list = %s; want not-found refusal", w.Body.String())
	}
	// The reseller reads his own silos with no id in the path.
	if w := f.as(t, f.reseller, "/panel/resellers/mySilos"); !strings.Contains(w.Body.String(), `"success":true`) ||
		!strings.Contains(w.Body.String(), `"coefficient":2`) {
		t.Errorf("reseller mySilos = %s; want success with his silo", w.Body.String())
	}
	if w := f.as(t, f.creator, "/panel/resellers/mySilos"); strings.Contains(w.Body.String(), `"success":true`) {
		t.Errorf("admin mySilos = %s; want refusal", w.Body.String())
	}
}
