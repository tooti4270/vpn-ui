package job

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	ldaputil "github.com/mhsanaei/3x-ui/v2/util/ldap"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/google/uuid"
)

var DefaultTruthyValues = []string{"true", "1", "yes", "on"}

// ldapManagedComment marks clients created by this sync job.
const ldapManagedComment = "ldap-sync"

type LdapSyncJob struct {
	settingService service.SettingService
	inboundService service.InboundService
	xrayService    service.XrayService
}

func NewLdapSyncJob() *LdapSyncJob {
	return new(LdapSyncJob)
}

// ldapSettings carries every setting the job needs, read once up front.
// The previous implementation read them through mustGet* helpers that
// panicked on any settings error — inside a cron goroutine with no recovery
// that took the whole panel process down on a transient DB error.
type ldapSettings struct {
	cfg           ldaputil.Config
	inboundTags   []string
	autoCreate    bool
	autoDelete    bool
	defGB         int
	defExpiryDays int
	defLimitIP    int
}

func (j *LdapSyncJob) readSettings() (*ldapSettings, error) {
	s := &ldapSettings{}
	var err error
	getS := func(fn func() (string, error), dst *string) {
		if err == nil {
			*dst, err = fn()
		}
	}
	getI := func(fn func() (int, error), dst *int) {
		if err == nil {
			*dst, err = fn()
		}
	}
	getB := func(fn func() (bool, error), dst *bool) {
		if err == nil {
			*dst, err = fn()
		}
	}

	var truthyRaw, tagsRaw string
	getS(j.settingService.GetLdapHost, &s.cfg.Host)
	getI(j.settingService.GetLdapPort, &s.cfg.Port)
	getB(j.settingService.GetLdapUseTLS, &s.cfg.UseTLS)
	getS(j.settingService.GetLdapBindDN, &s.cfg.BindDN)
	getS(j.settingService.GetLdapPassword, &s.cfg.Password)
	getS(j.settingService.GetLdapBaseDN, &s.cfg.BaseDN)
	getS(j.settingService.GetLdapUserFilter, &s.cfg.UserFilter)
	getS(j.settingService.GetLdapUserAttr, &s.cfg.UserAttr)
	getS(j.settingService.GetLdapFlagField, &s.cfg.FlagField)
	if s.cfg.FlagField == "" {
		getS(j.settingService.GetLdapVlessField, &s.cfg.FlagField)
	}
	getS(j.settingService.GetLdapTruthyValues, &truthyRaw)
	getB(j.settingService.GetLdapInvertFlag, &s.cfg.Invert)
	getS(j.settingService.GetLdapInboundTags, &tagsRaw)
	getB(j.settingService.GetLdapAutoCreate, &s.autoCreate)
	getB(j.settingService.GetLdapAutoDelete, &s.autoDelete)
	getI(j.settingService.GetLdapDefaultTotalGB, &s.defGB)
	getI(j.settingService.GetLdapDefaultExpiryDays, &s.defExpiryDays)
	getI(j.settingService.GetLdapDefaultLimitIP, &s.defLimitIP)
	if err != nil {
		return nil, err
	}

	s.cfg.TruthyVals = splitCsv(truthyRaw)
	if len(s.cfg.TruthyVals) == 0 {
		// The truthy-values list is the one place an empty setting means
		// "use the defaults" — everywhere else empty means empty.
		s.cfg.TruthyVals = DefaultTruthyValues
	}
	s.inboundTags = splitCsv(tagsRaw)
	return s, nil
}

func (j *LdapSyncJob) Run() {
	logger.Info("LDAP sync job started")

	enabled, err := j.settingService.GetLdapEnable()
	if err != nil || !enabled {
		logger.Warning("LDAP disabled or failed to fetch flag")
		return
	}

	st, err := j.readSettings()
	if err != nil {
		logger.Warning("LDAP settings read failed, skipping sync:", err)
		return
	}

	flags, err := ldaputil.FetchVlessFlags(st.cfg)
	if err != nil {
		logger.Warning("LDAP fetch failed:", err)
		return
	}
	logger.Infof("Fetched %d LDAP flags", len(flags))

	inbounds, err := j.inboundService.GetAllInbounds()
	if err != nil {
		logger.Warning("Failed to get inbounds:", err)
		return
	}

	inboundMap := map[string]*model.Inbound{} // tag -> inbound
	for _, ib := range inbounds {
		inboundMap[ib.Tag] = ib
	}

	// Only tags that resolve to a real inbound participate. Previously an
	// empty tags setting silently became the truthy-values list
	// ("true","1","yes","on") and a typo'd tag dereferenced a nil inbound.
	tags := make([]string, 0, len(st.inboundTags))
	for _, tag := range st.inboundTags {
		if _, ok := inboundMap[tag]; ok {
			tags = append(tags, tag)
		} else {
			logger.Warningf("LDAP sync: inbound tag %q not found, skipping it", tag)
		}
	}
	if len(tags) == 0 {
		logger.Warning("LDAP sync: no valid inbound tags configured, skipping sync")
		return
	}

	// Load clients once, remembering which inbounds each email lives on and
	// which inbounds failed to read. A failed read must exclude that inbound
	// from every mutation below: treating its clients as absent would
	// duplicate-create them and let auto-delete reason about a partial view.
	allClients := map[string]*model.Client{}  // email -> client
	emailTags := map[string]map[string]bool{} // email -> set of inbound tags
	failedTags := map[string]bool{}
	for _, tag := range tags {
		ib := inboundMap[tag]
		clients, err := j.inboundService.GetClients(ib)
		if err != nil {
			logger.Warningf("LDAP sync: failed to load clients of inbound %s: %v", ib.Tag, err)
			failedTags[tag] = true
			continue
		}
		for i := range clients {
			c := clients[i]
			if allClients[c.Email] == nil {
				cc := c
				allClients[c.Email] = &cc
			}
			if emailTags[c.Email] == nil {
				emailTags[c.Email] = map[string]bool{}
			}
			emailTags[c.Email][tag] = true
		}
	}

	clientsToCreate := map[string][]model.Client{} // tag -> []new clients
	clientsToEnable := map[string][]string{}       // tag -> []email
	clientsToDisable := map[string][]string{}      // tag -> []email

	for email, allowed := range flags {
		existing := allClients[email]
		for _, tag := range tags {
			if failedTags[tag] {
				continue
			}
			if existing == nil {
				if allowed && st.autoCreate {
					clientsToCreate[tag] = append(clientsToCreate[tag],
						j.buildClient(inboundMap[tag], email, st.defGB, st.defExpiryDays, st.defLimitIP))
				}
				continue
			}
			// Enable/disable only applies where the client actually lives;
			// issuing it against every tagged inbound could create stub
			// clients in inbounds the user was never on.
			if !emailTags[email][tag] {
				continue
			}
			if allowed && !existing.Enable {
				clientsToEnable[tag] = append(clientsToEnable[tag], email)
			} else if !allowed && existing.Enable {
				clientsToDisable[tag] = append(clientsToDisable[tag], email)
			}
		}
	}

	// --- Execute batch create ---
	for tag, newClients := range clientsToCreate {
		if len(newClients) == 0 {
			continue
		}
		payload := &model.Inbound{Id: inboundMap[tag].Id}
		payload.Settings = clientsToJSON(newClients)
		if _, err := j.inboundService.AddInboundClient(payload); err != nil {
			logger.Warningf("Failed to add clients for tag %s: %v", tag, err)
		} else {
			logger.Infof("LDAP auto-create: %d clients for %s", len(newClients), tag)
			j.xrayService.SetToNeedRestart()
		}
	}

	// --- Execute enable/disable batch ---
	for tag, emails := range clientsToEnable {
		j.batchSetEnable(inboundMap[tag], emails, true)
	}
	for tag, emails := range clientsToDisable {
		j.batchSetEnable(inboundMap[tag], emails, false)
	}

	// --- Auto delete clients not in LDAP ---
	if st.autoDelete {
		j.autoDelete(flags, tags, inboundMap, failedTags)
	}
}

// autoDelete removes clients on tagged inbounds whose email is absent from
// the directory. Three guards keep a bad directory view from becoming a
// mass deletion:
//   - an empty fetch never deletes anything (an emptied subtree or a changed
//     BaseDN/filter looks exactly like "everyone was removed");
//   - an inbound whose clients failed to load is skipped;
//   - an inbound where more than half the clients (and more than 10) would
//     be deleted is skipped with a loud warning — normal churn never looks
//     like that, a partial directory view does.
func (j *LdapSyncJob) autoDelete(flags map[string]bool, tags []string, inboundMap map[string]*model.Inbound, failedTags map[string]bool) {
	if len(flags) == 0 {
		logger.Warning("LDAP auto-delete skipped: directory returned no users")
		return
	}
	ldapEmailSet := map[string]struct{}{}
	for e := range flags {
		ldapEmailSet[e] = struct{}{}
	}

	restartNeeded := false
	for _, tag := range tags {
		if failedTags[tag] {
			continue
		}
		ib := inboundMap[tag]
		clients, err := j.inboundService.GetClients(ib)
		if err != nil {
			logger.Warningf("LDAP auto-delete: failed to get clients for inbound %s: %v", ib.Tag, err)
			continue
		}

		toDelete := []model.Client{}
		for _, c := range clients {
			if _, ok := ldapEmailSet[c.Email]; !ok {
				toDelete = append(toDelete, c)
			}
		}
		if len(toDelete) == 0 {
			continue
		}
		if len(toDelete) > 10 && len(toDelete)*2 > len(clients) {
			logger.Warningf("LDAP auto-delete: refusing to delete %d of %d clients on inbound %s — the directory view is probably incomplete",
				len(toDelete), len(clients), ib.Tag)
			continue
		}

		for _, c := range toDelete {
			var clientKey string
			switch ib.Protocol {
			case model.Trojan:
				clientKey = c.Password
			case model.Shadowsocks:
				clientKey = c.Email
			default: // vless/vmess
				clientKey = c.ID
			}
			if _, err := j.inboundService.DelInboundClient(ib.Id, clientKey); err != nil {
				logger.Warningf("Failed to delete client %s from inbound id=%d(tag=%s): %v",
					c.Email, ib.Id, ib.Tag, err)
			} else {
				logger.Infof("Deleted client %s from inbound id=%d(tag=%s)", c.Email, ib.Id, ib.Tag)
				restartNeeded = true
			}
		}
	}

	if restartNeeded {
		j.xrayService.SetToNeedRestart()
		logger.Info("Xray restart scheduled after batch deletion")
	}
}

// splitCsv splits a comma-separated setting. Empty input means an empty
// list — callers that want a default apply it themselves.
func splitCsv(s string) []string {
	out := make([]string, 0)
	for _, p := range strings.Split(s, ",") {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// buildClient creates a new client for auto-create.
func (j *LdapSyncJob) buildClient(ib *model.Inbound, email string, defGB, defExpiryDays, defLimitIP int) model.Client {
	c := model.Client{
		Email:   email,
		Enable:  true,
		LimitIP: defLimitIP,
		Comment: ldapManagedComment,
		// TotalGB is bytes everywhere else in the panel (the bot multiplies
		// GB by 1024^3); the setting is labelled GB. Passing the raw number
		// gave every LDAP-created client a quota of a few bytes.
		TotalGB: int64(defGB) * 1024 * 1024 * 1024,
	}
	if defExpiryDays > 0 {
		c.ExpiryTime = time.Now().Add(time.Duration(defExpiryDays) * 24 * time.Hour).UnixMilli()
	}
	switch ib.Protocol {
	case model.Trojan, model.Shadowsocks:
		c.Password = uuid.NewString()
	default:
		c.ID = uuid.NewString()
	}
	return c
}

// batchSetEnable enables/disables clients in batch through a single call.
func (j *LdapSyncJob) batchSetEnable(ib *model.Inbound, emails []string, enable bool) {
	if ib == nil || len(emails) == 0 {
		return
	}

	clients := make([]model.Client, 0, len(emails))
	for _, email := range emails {
		clients = append(clients, model.Client{
			Email:  email,
			Enable: enable,
		})
	}

	payload := &model.Inbound{
		Id:       ib.Id,
		Settings: clientsToJSON(clients),
	}

	if _, err := j.inboundService.AddInboundClient(payload); err != nil {
		logger.Warningf("Batch set enable failed for inbound %s: %v", ib.Tag, err)
		return
	}

	logger.Infof("Batch set enable=%v for %d clients in inbound %s", enable, len(emails), ib.Tag)
	j.xrayService.SetToNeedRestart()
}

// clientsToJSON serializes clients for the inbound settings payload. Built
// with encoding/json: the previous hand-rolled builder interpolated emails
// unescaped, so a directory-controlled value containing a quote broke the
// JSON (or injected extra fields).
func clientsToJSON(clients []model.Client) string {
	list := make([]map[string]any, 0, len(clients))
	for _, c := range clients {
		m := map[string]any{
			"email":   c.Email,
			"enable":  c.Enable,
			"limitIp": c.LimitIP,
			"totalGB": c.TotalGB,
		}
		if c.ID != "" {
			m["id"] = c.ID
		}
		if c.Password != "" {
			m["password"] = c.Password
		}
		if c.ExpiryTime > 0 {
			m["expiryTime"] = c.ExpiryTime
		}
		if c.Comment != "" {
			m["comment"] = c.Comment
		}
		list = append(list, m)
	}
	data, err := json.Marshal(map[string]any{"clients": list})
	if err != nil {
		return `{"clients":[]}`
	}
	return string(data)
}
