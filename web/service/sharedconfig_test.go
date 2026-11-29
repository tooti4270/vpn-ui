package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// PPTP inbounds share one pptpd options file, so a second inbound whose
// DNS/MTU disagree with the first must be refused at save time — before this
// check existed it saved cleanly and the first inbound's values silently won.
func TestCheckPptpSharedConflicts(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()

	first := &model.Inbound{
		UserId: 1, Enable: true, Remark: "pptp-first", Protocol: model.PPTP,
		Settings: `{"dns1":"1.1.1.1","dns2":"1.0.0.1","mtu":1400,"clients":[]}`,
	}
	if err := db.Create(first).Error; err != nil {
		t.Fatalf("create first inbound: %v", err)
	}

	conflicting := &model.Inbound{
		UserId: 1, Enable: true, Remark: "pptp-second", Protocol: model.PPTP,
		Settings: `{"dns1":"8.8.8.8","dns2":"1.0.0.1","mtu":1400,"clients":[]}`,
	}
	err := CheckSharedDaemonConflicts(conflicting, 0)
	if err == nil {
		t.Fatal("conflicting PPTP DNS was accepted; want a shared-daemon conflict")
	}
	if !strings.Contains(err.Error(), "PPTP") || !strings.Contains(err.Error(), "pptp-first") {
		t.Fatalf("conflict error should name the protocol and the owning inbound; got %q", err.Error())
	}

	mtuConflicting := &model.Inbound{
		UserId: 1, Enable: true, Remark: "pptp-mtu", Protocol: model.PPTP,
		Settings: `{"dns1":"1.1.1.1","dns2":"1.0.0.1","mtu":1500,"clients":[]}`,
	}
	if err := CheckSharedDaemonConflicts(mtuConflicting, 0); err == nil {
		t.Fatal("conflicting PPTP MTU was accepted; want a shared-daemon conflict")
	}

	agreeing := &model.Inbound{
		UserId: 1, Enable: true, Remark: "pptp-agree", Protocol: model.PPTP,
		Settings: `{"dns1":"1.1.1.1","dns2":"1.0.0.1","mtu":1400,"clients":[]}`,
	}
	if err := CheckSharedDaemonConflicts(agreeing, 0); err != nil {
		t.Fatalf("agreeing PPTP inbound refused: %v", err)
	}

	// Editing the first inbound itself must not conflict with itself.
	if err := CheckSharedDaemonConflicts(first, first.Id); err != nil {
		t.Fatalf("self-edit refused: %v", err)
	}

	// A disabled inbound imposes nothing and is imposed on by nothing.
	disabled := &model.Inbound{
		UserId: 1, Enable: false, Remark: "pptp-off", Protocol: model.PPTP,
		Settings: `{"dns1":"9.9.9.9","clients":[]}`,
	}
	if err := CheckSharedDaemonConflicts(disabled, 0); err != nil {
		t.Fatalf("disabled PPTP inbound refused: %v", err)
	}
}
