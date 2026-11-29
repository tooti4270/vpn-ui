package sub

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-json"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// Host templates (inbound phase 1.2).
//
// A host's Remark and Address are TEMPLATES, expanded at delivery time
// at the shared read points in hosts.go (hostAddress / hostRemark), so
// every format — share links, JSON, Clash — sees the same expansion.
//
// Token list (spellings follow PasarGuard/Marzban, which the fork's
// operators already know; the fork had no global remark tokens to stay
// compatible with — remarkModel is only an ordering string):
//
//	{USERNAME}            client email (the account identity)
//	{DATA_USAGE}          used traffic, human size (e.g. "1.50GB")
//	{DATA_LIMIT}          total traffic, human size, or "∞" when unlimited
//	{DATA_LEFT}           remaining traffic, human size, or "∞"
//	{USAGE_PERCENTAGE}    used/limit as a percentage number, or "∞"
//	{DAYS_LEFT}           whole days until expiry, or "∞" when no expiry
//	{TIME_LEFT}           e.g. "3 days", or "∞"
//	{EXPIRE_DATE}         Gregorian expiry, "2006-01-02", or "∞"
//	{JALALI_EXPIRE_DATE}  Jalali (Persian) expiry, "1404/09/07", or "∞"
//	{STATUS}              Active / Disabled / Expired / Limited
//	{STATUS_EMOJI}        ✅ / ⛔ / ⌛ / 🚫 matching {STATUS}
//	{PROTOCOL}            the inbound's protocol
//	{TRANSPORT}           the inbound's stream network (ws, grpc, ...)
//	{KEY}                 any admin custom variable (see below)
//
// Admin custom variables: the panel-level "subHostCustomVars" setting
// (Settings → Subscription) holds one KEY=value per line; each KEY
// becomes a {KEY} token. Built-in tokens win over a custom key of the
// same name. Unknown tokens are left exactly as written (PasarGuard's
// FormatVariables behaviour), never blanked.
//
// "*" wildcard: any "*" left in the template after token expansion is
// replaced by the client's HostSalt — a stable per-user random string,
// minted once and persisted (see hostSalt). It is NOT a glob.

var hostTokenRe = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// parseHostCustomVars parses the subHostCustomVars setting: one
// KEY=value per line, blank lines and "#" comments skipped, keys
// upper-cased (tokens are matched case-insensitively by upper-casing
// the token name at expansion). Lines without "=" are ignored.
func parseHostCustomVars(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		out[k] = strings.TrimSpace(v)
	}
	return out
}

// hostCustomVars reads and parses the admin custom variables, caching
// the raw setting on the (per-response) service so a multi-host,
// multi-format render hits the settings table once.
func (s *SubService) hostCustomVars() map[string]string {
	if s.hostVars != nil {
		return s.hostVars
	}
	vars := map[string]string{}
	if database.GetDB() != nil {
		if raw, err := s.settingService.GetSubHostCustomVars(); err == nil && raw != "" {
			vars = parseHostCustomVars(raw)
		}
	}
	s.hostVars = vars
	return vars
}

// hostTemplateContext builds the token values for one (inbound, client).
// Figures come from resolveTraffic, the same source genRemark's Show
// Info suffix uses, so a template and the suffix never disagree. With
// no traffic row the account reads as a fresh unlimited one.
func (s *SubService) hostTemplateContext(inbound *model.Inbound, email string) map[string]string {
	ctx := map[string]string{}
	// Custom variables first: built-ins below overwrite on collision.
	for k, v := range s.hostCustomVars() {
		ctx[k] = v
	}

	stats, _, statsExist := s.resolveTraffic(inbound, email)
	var used, total, expiry int64
	enabled := true
	if statsExist {
		used = stats.Up + stats.Down
		total = stats.Total
		expiry = stats.ExpiryTime / 1000 // ms → s
		enabled = stats.Enable
	}

	ctx["USERNAME"] = email
	ctx["DATA_USAGE"] = common.FormatTraffic(used)
	if total > 0 {
		left := total - used
		if left < 0 {
			left = 0
		}
		ctx["DATA_LIMIT"] = common.FormatTraffic(total)
		ctx["DATA_LEFT"] = common.FormatTraffic(left)
		ctx["USAGE_PERCENTAGE"] = strconv.FormatFloat(float64(used)/float64(total)*100, 'f', 2, 64)
	} else {
		ctx["DATA_LIMIT"] = "∞"
		ctx["DATA_LEFT"] = "∞"
		ctx["USAGE_PERCENTAGE"] = "∞"
	}

	status := "Active"
	switch {
	case !enabled:
		status = "Disabled"
	case expiry > 0 && expiry <= time.Now().Unix():
		status = "Expired"
	case total > 0 && used >= total:
		status = "Limited"
	}
	ctx["STATUS"] = status
	ctx["STATUS_EMOJI"] = map[string]string{
		"Active": "✅", "Disabled": "⛔", "Expired": "⌛", "Limited": "🚫",
	}[status]

	if expiry > 0 {
		t := time.Unix(expiry, 0)
		ctx["EXPIRE_DATE"] = t.Format("2006-01-02")
		jy, jm, jd := gregorianToJalali(t.Year(), int(t.Month()), t.Day())
		ctx["JALALI_EXPIRE_DATE"] = fmt.Sprintf("%d/%02d/%02d", jy, jm, jd)
		days := (expiry - time.Now().Unix()) / 86400
		if days < 0 {
			days = 0
		}
		ctx["DAYS_LEFT"] = strconv.FormatInt(days, 10)
		ctx["TIME_LEFT"] = fmt.Sprintf("%d days", days)
	} else {
		ctx["EXPIRE_DATE"] = "∞"
		ctx["JALALI_EXPIRE_DATE"] = "∞"
		ctx["DAYS_LEFT"] = "∞"
		ctx["TIME_LEFT"] = "∞"
	}

	ctx["PROTOCOL"] = string(inbound.Protocol)
	ctx["TRANSPORT"] = hostTransport(inbound)
	return ctx
}

// hostTransport reads the stream network out of an inbound's
// streamSettings JSON ("tcp" when absent/unparseable).
func hostTransport(inbound *model.Inbound) string {
	var stream map[string]any
	if err := json.Unmarshal([]byte(inbound.StreamSettings), &stream); err == nil {
		if n, ok := stream["network"].(string); ok && n != "" {
			return n
		}
	}
	return "tcp"
}

// expandHostTemplate expands {TOKEN}s in tmpl from ctx. Unknown tokens
// are left as-is. When salt is non-empty, every remaining "*" is
// replaced by it.
func expandHostTemplate(tmpl string, ctx map[string]string, salt string) string {
	out := hostTokenRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		name := strings.ToUpper(hostTokenRe.FindStringSubmatch(m)[1])
		if v, ok := ctx[name]; ok {
			return v
		}
		return m
	})
	if salt != "" {
		out = strings.ReplaceAll(out, "*", salt)
	}
	return out
}

// expandForClient is the shared entry point hosts.go calls: it only
// builds a context (a traffic lookup) when the template actually
// carries a token or a "*", so plain hosts render exactly as before.
func (s *SubService) expandForClient(inbound *model.Inbound, email, tmpl string) string {
	if !strings.ContainsAny(tmpl, "{*") {
		return tmpl
	}
	salt := ""
	if strings.Contains(tmpl, "*") {
		salt = s.hostSalt(inbound, email)
	}
	return expandHostTemplate(tmpl, s.hostTemplateContext(inbound, email), salt)
}

const hostSaltAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// newHostSalt mints a fresh 8-character alphanumeric salt.
func newHostSalt() string {
	var b strings.Builder
	max := big.NewInt(int64(len(hostSaltAlphabet)))
	for i := 0; i < 8; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			// crypto/rand failing is catastrophic and not expected; fall
			// back to a time-derived value rather than an empty salt,
			// which would silently merge every client's "*".
			return fmt.Sprintf("%08x", time.Now().UnixNano()%0xffffffff)
		}
		b.WriteByte(hostSaltAlphabet[n.Int64()])
	}
	return b.String()
}

// hostSalt returns the client's stable salt, minting and persisting it
// on first need. Resolution order: this response's cache → the Account
// row (the cross-inbound anchor) → the client entry on this inbound →
// mint. A mint is persisted to the account row when one exists and
// spliced into this inbound's client entry, so later requests — and
// other inbounds of the same account — read the same value back.
func (s *SubService) hostSalt(inbound *model.Inbound, email string) string {
	if s.scope != nil {
		if salt, ok := s.scope.salt(email); ok {
			return salt
		}
	}
	var account *model.Account
	if s.scope != nil {
		account = s.scope.account(email)
	}
	if account != nil && account.HostSalt != "" {
		s.cacheSalt(email, account.HostSalt)
		return account.HostSalt
	}
	if clients, err := s.inboundService.GetClients(inbound); err == nil {
		for _, c := range clients {
			if strings.EqualFold(strings.TrimSpace(c.Email), strings.TrimSpace(email)) && c.HostSalt != "" {
				if account != nil {
					s.persistAccountSalt(account, c.HostSalt)
				}
				s.cacheSalt(email, c.HostSalt)
				return c.HostSalt
			}
		}
	}
	salt := newHostSalt()
	if account != nil {
		s.persistAccountSalt(account, salt)
	}
	s.persistClientSalt(inbound, email, salt)
	s.cacheSalt(email, salt)
	return salt
}

func (s *SubService) cacheSalt(email, salt string) {
	if s.scope != nil {
		s.scope.setSalt(email, salt)
	}
}

func (s *SubService) persistAccountSalt(account *model.Account, salt string) {
	account.HostSalt = salt
	if db := database.GetDB(); db != nil && account.Id > 0 {
		_ = db.Model(&model.Account{}).Where("id = ?", account.Id).
			Update("host_salt", salt).Error
	}
}

// persistClientSalt splices hostSalt into the matching client entry of
// the inbound's settings JSON, in memory and (when a DB is present) in
// the stored row. Best-effort: a failed write only means the NEXT
// request mints again — the response cache keeps this request stable.
func (s *SubService) persistClientSalt(inbound *model.Inbound, email, salt string) {
	if inbound == nil || inbound.Settings == "" {
		return
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(inbound.Settings), &root); err != nil || root == nil {
		return
	}
	clients, ok := root["clients"].([]any)
	if !ok {
		return
	}
	changed := false
	for _, raw := range clients {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		e, _ := entry["email"].(string)
		if strings.EqualFold(strings.TrimSpace(e), strings.TrimSpace(email)) {
			if cur, _ := entry["hostSalt"].(string); cur == "" {
				entry["hostSalt"] = salt
				changed = true
			}
		}
	}
	if !changed {
		return
	}
	bs, err := json.Marshal(root)
	if err != nil {
		return
	}
	inbound.Settings = string(bs)
	if db := database.GetDB(); db != nil && inbound.Id > 0 {
		_ = db.Model(&model.Inbound{}).Where("id = ?", inbound.Id).
			Update("settings", inbound.Settings).Error
	}
}
