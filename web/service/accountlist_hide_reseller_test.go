package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Phase 1.11: reseller customers are hidden from ADMIN account lists by
// default, and only an explicit ask brings them back. These pin the three
// halves of that: the default, the opt-in, and that a reseller caller's list
// does not move no matter what the options say.

const (
	houseEmail = "house@example.com"
	soldEmail  = "sold@example.com"
)

// hideFixture seeds one inbound serving one house account and one account a
// reseller sold, plus the reseller's user row and ledger entry.
func hideFixture(t *testing.T) (*AccountService, *model.User, *model.Inbound) {
	t.Helper()
	svc := newAccountsDB(t)
	inbound := seedInboundWithClients(t, model.VLESS, 47401, []map[string]any{
		{"id": "3fa85f64-5717-4562-b3fc-2c963f66afa6", "email": houseEmail, "enable": true},
		{"id": "9c1e4b7a-2f3d-4c5e-8a6b-7d8e9f0a1b2c", "email": soldEmail, "enable": true},
	})
	svc.MigrationAccounts()

	reseller := &model.User{Username: "seller-one", Password: "x", Enable: true, IsReseller: true}
	if err := database.GetDB().Create(reseller).Error; err != nil {
		t.Fatalf("create reseller: %v", err)
	}
	if err := database.GetDB().Create(&model.ResellerClient{
		Email: soldEmail, InboundId: inbound.Id, UserId: reseller.Id, ChargedBytes: 100,
	}).Error; err != nil {
		t.Fatalf("create ownership row: %v", err)
	}
	return svc, reseller, inbound
}

func rowEmails(result *AccountListResult) []string {
	out := make([]string, 0, len(result.Rows))
	for _, row := range result.Rows {
		out = append(out, row.Email)
	}
	return out
}

func TestAdminAccountListHidesResellerClientsByDefault(t *testing.T) {
	svc, _, _ := hideFixture(t)
	super := &model.User{Id: 1, Enable: true, IsSuperAdmin: true}

	hidden, err := svc.ListAccountsFiltered(super, 1, 50, "", "", AccountListOptions{})
	if err != nil {
		t.Fatalf("ListAccountsFiltered (default): %v", err)
	}
	if hidden.Total != 1 || !listed(rowEmails(hidden), houseEmail) || listed(rowEmails(hidden), soldEmail) {
		t.Errorf("default list = %v (total %d), want only %s: a reseller's customer "+
			"crowded the admin's list without being asked for", rowEmails(hidden), hidden.Total, houseEmail)
	}

	shown, err := svc.ListAccountsFiltered(super, 1, 50, "", "",
		AccountListOptions{ShowResellerClients: true})
	if err != nil {
		t.Fatalf("ListAccountsFiltered (shown): %v", err)
	}
	if shown.Total != 2 || !listed(rowEmails(shown), soldEmail) {
		t.Errorf("opt-in list = %v (total %d), want both accounts", rowEmails(shown), shown.Total)
	}

	// The un-optioned entry point keeps its historical answer: non-list
	// callers were never the crowded surface.
	legacy, err := svc.ListAccounts(super, 1, 50, "", "")
	if err != nil {
		t.Fatalf("ListAccounts: %v", err)
	}
	if legacy.Total != 2 {
		t.Errorf("ListAccounts total = %d, want 2: the legacy default changed", legacy.Total)
	}
}

// The narrowing is in the same pass as search and paging, so a search for the
// hidden account finds nothing and the totals cannot disagree with the rows.
func TestHiddenResellerClientsStayOutOfSearchAndTotals(t *testing.T) {
	svc, _, _ := hideFixture(t)
	super := &model.User{Id: 1, Enable: true, IsSuperAdmin: true}

	found, err := svc.ListAccountsFiltered(super, 1, 50, "sold", "", AccountListOptions{})
	if err != nil {
		t.Fatalf("search hidden: %v", err)
	}
	if found.Total != 0 || len(found.Rows) != 0 {
		t.Errorf("searching for the hidden account returned %v (total %d): the search "+
			"leaked what the list hides", rowEmails(found), found.Total)
	}

	found, err = svc.ListAccountsFiltered(super, 1, 50, "sold", "",
		AccountListOptions{ShowResellerClients: true})
	if err != nil {
		t.Fatalf("search shown: %v", err)
	}
	if found.Total != 1 || !listed(rowEmails(found), soldEmail) {
		t.Errorf("searching with the opt-in returned %v (total %d), want just %s",
			rowEmails(found), found.Total, soldEmail)
	}

	// Paging cuts AFTER the narrowing: page 2 of the shown list is the second
	// account, and the hidden list has no page 2 at all.
	page2, err := svc.ListAccountsFiltered(super, 2, 1, "", "",
		AccountListOptions{ShowResellerClients: true})
	if err != nil {
		t.Fatalf("page 2 shown: %v", err)
	}
	if page2.Total != 2 || len(page2.Rows) != 1 {
		t.Errorf("page 2 = %v (total %d), want one row of two", rowEmails(page2), page2.Total)
	}
	page2, err = svc.ListAccountsFiltered(super, 2, 1, "", "", AccountListOptions{})
	if err != nil {
		t.Fatalf("page 2 hidden: %v", err)
	}
	if page2.Total != 1 || len(page2.Rows) != 0 {
		t.Errorf("hidden page 2 = %v (total %d), want no rows of one", rowEmails(page2), page2.Total)
	}
}

// The per-reseller view: exactly that reseller's accounts, named in the
// result so the page can say whose they are.
func TestAccountListResellerIdFilter(t *testing.T) {
	svc, reseller, _ := hideFixture(t)
	super := &model.User{Id: 1, Enable: true, IsSuperAdmin: true}

	result, err := svc.ListAccountsFiltered(super, 1, 50, "", "",
		AccountListOptions{ResellerId: reseller.Id})
	if err != nil {
		t.Fatalf("ListAccountsFiltered (resellerId): %v", err)
	}
	if result.Total != 1 || !listed(rowEmails(result), soldEmail) || listed(rowEmails(result), houseEmail) {
		t.Errorf("per-reseller list = %v (total %d), want only %s",
			rowEmails(result), result.Total, soldEmail)
	}
	if result.ResellerId != reseller.Id || result.ResellerName != "seller-one" {
		t.Errorf("result names reseller %d / %q, want %d / seller-one: the page would "+
			"present these customers without saying whose they are",
			result.ResellerId, result.ResellerName, reseller.Id)
	}

	// A reseller id with no accounts is an empty list, not an error.
	empty, err := svc.ListAccountsFiltered(super, 1, 50, "", "",
		AccountListOptions{ResellerId: reseller.Id + 1000})
	if err != nil {
		t.Fatalf("ListAccountsFiltered (unknown resellerId): %v", err)
	}
	if empty.Total != 0 {
		t.Errorf("unknown reseller's list total = %d, want 0", empty.Total)
	}
}

// A reseller caller's list is their own accounts under EVERY option set:
// the parameter is an admin's ask and must not become a way to shrink (or,
// with another reseller's id, redirect) a reseller's own view.
func TestResellerAccountListIgnoresTheHideOptions(t *testing.T) {
	svc, reseller, _ := hideFixture(t)

	for name, opts := range map[string]AccountListOptions{
		"default": {},
		"shown":   {ShowResellerClients: true},
		"own id":  {ResellerId: reseller.Id},
		"other":   {ResellerId: reseller.Id + 1000},
	} {
		result, err := svc.ListAccountsFiltered(reseller, 1, 50, "", "", opts)
		if err != nil {
			t.Fatalf("reseller list (%s): %v", name, err)
		}
		if result.Total != 1 || !listed(rowEmails(result), soldEmail) {
			t.Errorf("reseller list (%s) = %v (total %d), want exactly their own %s",
				name, rowEmails(result), result.Total, soldEmail)
		}
		if result.ResellerId != 0 {
			t.Errorf("reseller list (%s) claims a per-reseller view of %d: the option "+
				"was not the reseller's to be answered", name, result.ResellerId)
		}
	}
}

// An ordinary admin is narrowed the same way as a super admin: the default
// is about the caller's role as an admin, not about their rank.
func TestOrdinaryAdminAccountListHidesResellerClientsToo(t *testing.T) {
	svc, _, inbound := hideFixture(t)
	admin := &model.User{Username: "plain-admin", Password: "x", Enable: true,
		Permissions: model.PermAccessInbounds}
	if err := database.GetDB().Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	var adminService AdminService
	if err := adminService.GrantInbound(admin.Id, inbound.Id); err != nil {
		t.Fatalf("grant inbound: %v", err)
	}

	result, err := svc.ListAccountsFiltered(admin, 1, 50, "", "", AccountListOptions{})
	if err != nil {
		t.Fatalf("admin list: %v", err)
	}
	if result.Total != 1 || listed(rowEmails(result), soldEmail) {
		t.Errorf("ordinary admin's default list = %v (total %d), want the reseller's "+
			"customer hidden there too", rowEmails(result), result.Total)
	}
}
