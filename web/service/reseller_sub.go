package service

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// --- per-reseller subscription branding -----------------------------------------
//
// A reseller's customers should see the RESELLER's brand, not the panel's: their
// subscription links live on the reseller's domain (SubDomain), and their
// subscription page carries the reseller's title and support link (SubTitle /
// SupportUrl, resolved by BrandingForClientEmail below).
//
// Both halves resolve the same way: client email → ResellerClient row → the
// owning reseller's profile. No row means a house account, and a house account
// always gets the panel defaults, byte for byte.

var ErrInvalidSubDomain = errors.New("that subscription domain is not a usable host")

// NormalizeSubDomain tidies an admin-entered subscription domain into the bare
// host[:port] form the profile stores. A scheme and a trailing slash are
// accepted and dropped — the scheme belongs to the subscription SERVER (its
// TLS is a panel setting, not a per-domain one), so keeping an entered one
// would promise a protocol the listener may not speak. Anything that is not
// a plain host — a path, a query, userinfo, spaces — is refused rather than
// stored, because it would be concatenated into customer links verbatim.
func NormalizeSubDomain(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	if d == "" {
		return "", nil
	}
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	d = strings.TrimSuffix(d, "/")
	if d == "" || strings.ContainsAny(d, "/?#@ \t") {
		return "", ErrInvalidSubDomain
	}
	host := d
	if h, port, err := net.SplitHostPort(d); err == nil {
		if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
			return "", ErrInvalidSubDomain
		}
		host = h
	} else if strings.Contains(d, ":") {
		return "", ErrInvalidSubDomain
	}
	host = strings.ToLower(host)
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") ||
		strings.Contains(host, "..") {
		return "", ErrInvalidSubDomain
	}
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			continue
		}
		return "", ErrInvalidSubDomain
	}
	if strings.Contains(d, ":") {
		return host + ":" + strings.SplitN(d, ":", 2)[1], nil
	}
	return host, nil
}

// RewriteSubHost swaps the host of a subscription URL (a base URI or a full
// link — only the host is touched) for a reseller's SubDomain. The scheme and
// path survive; the port is the domain's own when it carries one, otherwise
// the URL's, dropped when it is the scheme's default. An empty domain, or a
// URL that will not parse, returns the input unchanged: a branding nicety
// must never break a working link.
func RewriteSubHost(rawURL, subDomain string) string {
	if subDomain == "" || rawURL == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return rawURL
	}
	host := subDomain
	if h, _, err := net.SplitHostPort(subDomain); err == nil {
		host = h
	}
	port := ""
	if _, p, err := net.SplitHostPort(subDomain); err == nil {
		port = p
	} else if p := u.Port(); p != "" && !isDefaultPort(u.Scheme, p) {
		port = p
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else {
		u.Host = host
	}
	return u.String()
}

func isDefaultPort(scheme, port string) bool {
	return (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
}

// ProfileForClientEmail resolves an account's owning reseller profile: email →
// ResellerClient row → profile. A nil profile (and no error) is a house
// account — absence of the row IS the house case, as everywhere in the ledger.
func (s *ResellerService) ProfileForClientEmail(email string) (*model.ResellerProfile, error) {
	owner, err := s.ClientOwner(email)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, nil
	}
	profile, err := s.ProfileFor(owner.UserId)
	if errors.Is(err, ErrNotAReseller) {
		// A ledger row whose profile is gone: the account is effectively the
		// house's now, and branding it with a dead reseller's domain would be
		// worse than the default.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return profile, nil
}

// SubLinkForClient rewrites a generated subscription link (or base URI) onto
// the owning reseller's SubDomain. House accounts, resellers without a
// domain, and any resolution failure return the link untouched.
func (s *ResellerService) SubLinkForClient(link, email string) string {
	profile, err := s.ProfileForClientEmail(email)
	if err != nil || profile == nil || profile.SubDomain == "" {
		return link
	}
	return RewriteSubHost(link, profile.SubDomain)
}

// ResellerSubURIs maps subId → branded base URI for every reseller-owned
// account whose reseller set a SubDomain, so the panel pages (which build
// links in the browser as baseURI + subId) can pick the right base per
// client. Only accounts that DIFFER from the panel default are listed; a
// subId absent from the map uses the default base. The subId → email join
// comes from the inbound settings themselves, the same projection the
// account list renders from.
func (s *ResellerService) ResellerSubURIs(baseURI string) (map[string]string, error) {
	out := map[string]string{}
	if baseURI == "" {
		return out, nil
	}
	db := database.GetDB()
	var inbounds []*model.Inbound
	if err := db.Model(&model.Inbound{}).Select("id", "settings").Find(&inbounds).Error; err != nil {
		return nil, err
	}
	profiles := map[int]*model.ResellerProfile{}
	for _, inbound := range inbounds {
		clients, ok := parseSettingsClients(inbound.Settings)
		if !ok {
			continue
		}
		for _, entry := range clients {
			subId, _ := entry["subId"].(string)
			email, _ := entry["email"].(string)
			if subId == "" || email == "" {
				continue
			}
			if _, done := out[subId]; done {
				continue
			}
			owner, err := s.ClientOwner(email)
			if err != nil {
				return nil, err
			}
			if owner == nil {
				continue
			}
			profile, cached := profiles[owner.UserId]
			if !cached {
				p, err := s.ProfileFor(owner.UserId)
				if err != nil {
					if errors.Is(err, ErrNotAReseller) {
						profiles[owner.UserId] = nil
						continue
					}
					return nil, err
				}
				profile = p
				profiles[owner.UserId] = p
			}
			if profile == nil || profile.SubDomain == "" {
				continue
			}
			if branded := RewriteSubHost(baseURI, profile.SubDomain); branded != baseURI {
				out[subId] = branded
			}
		}
	}
	return out, nil
}

// SubBranding is a reseller's subscription-page overrides. An empty field
// means "no override": the page keeps the global default for that slot.
type SubBranding struct {
	Title      string
	SupportUrl string
}

// BrandingForClientEmail resolves the subscription-page branding for the
// account behind an email: the owning reseller's SubTitle / SupportUrl, or
// zeroes for a house account. Resolution failures degrade to no override —
// the page must still render with the globals.
func (s *ResellerService) BrandingForClientEmail(email string) SubBranding {
	profile, err := s.ProfileForClientEmail(email)
	if err != nil || profile == nil {
		return SubBranding{}
	}
	return SubBranding{Title: profile.SubTitle, SupportUrl: profile.SupportUrl}
}
