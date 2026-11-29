package service

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// The reseller's subscription domain is typed by an admin and concatenated
// into customer links, so normalization is where a malformed value has to
// die: anything stored here would otherwise be handed to customers verbatim.
func TestNormalizeSubDomain(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"  ", "", false},
		{"sub.example.com", "sub.example.com", false},
		{"Sub.Example.COM", "sub.example.com", false},
		{"https://sub.example.com", "sub.example.com", false},
		{"http://sub.example.com/", "sub.example.com", false},
		{"sub.example.com:8443", "sub.example.com:8443", false},
		{"sub.example.com/path", "", true},
		{"sub.example.com?q=1", "", true},
		{"user@sub.example.com", "", true},
		{"sub example.com", "", true},
		{"sub.example.com:99999", "", true},
		{"sub.example.com:abc", "", true},
		{".sub.example.com", "", true},
		{"sub..example.com", "", true},
		{"https://", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeSubDomain(tc.in)
		if tc.wantErr {
			if !errors.Is(err, ErrInvalidSubDomain) {
				t.Errorf("NormalizeSubDomain(%q): err = %v; want ErrInvalidSubDomain", tc.in, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeSubDomain(%q): unexpected err %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("NormalizeSubDomain(%q) = %q; want %q", tc.in, got, tc.want)
		}
	}
}

// The rewrite touches ONLY the host: scheme, port rules and path are the
// panel's, because the reseller domain points at the same subscription
// server the default link does.
func TestRewriteSubHost(t *testing.T) {
	cases := []struct {
		name, url, domain, want string
	}{
		{"bare domain keeps non-default port",
			"http://panel.example.com:2096/sub/", "sub.reseller.com",
			"http://sub.reseller.com:2096/sub/"},
		{"bare domain, default https port dropped",
			"https://panel.example.com/sub/", "sub.reseller.com",
			"https://sub.reseller.com/sub/"},
		{"domain with its own port wins",
			"http://panel.example.com:2096/sub/", "sub.reseller.com:8443",
			"http://sub.reseller.com:8443/sub/"},
		{"full link keeps the subId path",
			"http://panel.example.com:2096/sub/abc123", "sub.reseller.com",
			"http://sub.reseller.com:2096/sub/abc123"},
		{"empty domain is a no-op",
			"http://panel.example.com:2096/sub/", "",
			"http://panel.example.com:2096/sub/"},
		{"unparseable url is a no-op",
			"not a url", "sub.reseller.com", "not a url"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RewriteSubHost(tc.url, tc.domain); got != tc.want {
				t.Errorf("RewriteSubHost(%q, %q) = %q; want %q", tc.url, tc.domain, got, tc.want)
			}
		})
	}
}

// seedBrandedReseller creates one reseller (with the given SubDomain) owning
// one account, plus one house account, on one inbound.
func seedBrandedReseller(t *testing.T, subDomain string) (ownedEmail, houseEmail string) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()
	reseller := &model.User{Username: "branded", IsReseller: true, Enable: true}
	if err := db.Create(reseller).Error; err != nil {
		t.Fatalf("create reseller: %v", err)
	}
	if err := db.Create(&model.ResellerProfile{UserId: reseller.Id, SubDomain: subDomain}).Error; err != nil {
		t.Fatalf("create profile: %v", err)
	}
	inbound := &model.Inbound{
		Remark:   "branded-test",
		Settings: `{"clients":[{"email":"owned@x.com","subId":"sub-owned"},{"email":"house@x.com","subId":"sub-house"}]}`,
	}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	if err := db.Create(&model.ResellerClient{
		Email: "owned@x.com", UserId: reseller.Id, InboundId: inbound.Id,
	}).Error; err != nil {
		t.Fatalf("create ownership row: %v", err)
	}
	return "owned@x.com", "house@x.com"
}

// A reseller-owned account's link is generated on the reseller's domain; a
// reseller without a domain, and every house account, keep the panel default
// byte for byte.
func TestSubLinkForClientUsesResellerDomain(t *testing.T) {
	owned, house := seedBrandedReseller(t, "sub.reseller.com")
	var s ResellerService
	const base = "http://panel.example.com:2096/sub/"

	if got := s.SubLinkForClient(base+"sub-owned", owned); got != "http://sub.reseller.com:2096/sub/sub-owned" {
		t.Errorf("owned client link = %q; want the reseller domain", got)
	}
	if got := s.SubLinkForClient(base+"sub-house", house); got != base+"sub-house" {
		t.Errorf("house client link = %q; want the panel default %q", got, base+"sub-house")
	}
}

func TestSubLinkForClientWithoutDomainKeepsDefault(t *testing.T) {
	owned, _ := seedBrandedReseller(t, "")
	var s ResellerService
	const link = "http://panel.example.com:2096/sub/sub-owned"
	if got := s.SubLinkForClient(link, owned); got != link {
		t.Errorf("link = %q; want unchanged %q", got, link)
	}
}

// The browser builds links as base + subId, so the defaultSettings map is
// the hook: it must carry a branded base for the reseller's account and
// NOTHING for the house account on the same inbound.
func TestResellerSubURIs(t *testing.T) {
	seedBrandedReseller(t, "sub.reseller.com")
	var s ResellerService
	const base = "http://panel.example.com:2096/sub/"
	got, err := s.ResellerSubURIs(base)
	if err != nil {
		t.Fatalf("ResellerSubURIs: %v", err)
	}
	if got["sub-owned"] != "http://sub.reseller.com:2096/sub/" {
		t.Errorf("map[sub-owned] = %q; want the branded base", got["sub-owned"])
	}
	if _, ok := got["sub-house"]; ok {
		t.Errorf("house account present in the branded map: %v", got)
	}
}

// The subscription page's branding comes from the same ownership resolution
// as the domain: the reseller's title/support for their own account, and NO
// override (the page then renders the globals) for a house account.
func TestBrandingForClientEmail(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()
	reseller := &model.User{Username: "brander", IsReseller: true, Enable: true}
	if err := db.Create(reseller).Error; err != nil {
		t.Fatalf("create reseller: %v", err)
	}
	if err := db.Create(&model.ResellerProfile{
		UserId:     reseller.Id,
		SubTitle:   "Reseller VPN",
		SupportUrl: "https://t.me/reseller_support",
	}).Error; err != nil {
		t.Fatalf("create profile: %v", err)
	}
	if err := db.Create(&model.ResellerClient{Email: "owned@x.com", UserId: reseller.Id}).Error; err != nil {
		t.Fatalf("create ownership row: %v", err)
	}

	var s ResellerService
	got := s.BrandingForClientEmail("owned@x.com")
	if got.Title != "Reseller VPN" || got.SupportUrl != "https://t.me/reseller_support" {
		t.Errorf("owned client branding = %+v; want the reseller's title and support URL", got)
	}
	if got := s.BrandingForClientEmail("house@x.com"); got != (SubBranding{}) {
		t.Errorf("house client branding = %+v; want no override", got)
	}
}

// The three branding fields travel the whole admin path — spec → profile on
// create, and spec → profile on update — with the domain normalized on the
// way in, so what the list shows is exactly what link generation will use.
func TestResellerBrandingFieldsRoundTrip(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()
	admin := &model.User{}
	if err := db.Model(model.User{}).Where("is_super_admin = ?", true).First(admin).Error; err != nil {
		t.Fatalf("seeded super admin: %v", err)
	}

	var s ResellerService
	user, err := s.AddReseller(admin, ResellerSpec{
		Username: "branded2", Password: "pw", Enable: true,
		SubDomain: "https://Sub.Reseller.com/", SubTitle: "  My VPN  ", SupportUrl: " https://t.me/help ",
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	profile, err := s.ProfileFor(user.Id)
	if err != nil {
		t.Fatalf("ProfileFor: %v", err)
	}
	if profile.SubDomain != "sub.reseller.com" {
		t.Errorf("SubDomain = %q; want normalized %q", profile.SubDomain, "sub.reseller.com")
	}
	if profile.SubTitle != "My VPN" || profile.SupportUrl != "https://t.me/help" {
		t.Errorf("branding = %q / %q; want trimmed values", profile.SubTitle, profile.SupportUrl)
	}

	if err := s.UpdateReseller(admin, user.Id, ResellerSpec{
		Username: "branded2", Enable: true,
		SubDomain: "", SubTitle: "New Title", SupportUrl: "",
	}); err != nil {
		t.Fatalf("UpdateReseller: %v", err)
	}
	profile, err = s.ProfileFor(user.Id)
	if err != nil {
		t.Fatalf("ProfileFor after update: %v", err)
	}
	if profile.SubDomain != "" || profile.SubTitle != "New Title" || profile.SupportUrl != "" {
		t.Errorf("after update = %q / %q / %q; want cleared domain/support and the new title",
			profile.SubDomain, profile.SubTitle, profile.SupportUrl)
	}

	if _, err := s.AddReseller(admin, ResellerSpec{
		Username: "branded3", Password: "pw", Enable: true, SubDomain: "not a host",
	}); !errors.Is(err, ErrInvalidSubDomain) {
		t.Errorf("AddReseller with a bad domain: err = %v; want ErrInvalidSubDomain", err)
	}
}
