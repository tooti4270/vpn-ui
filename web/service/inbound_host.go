package service

import (
	"errors"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// InboundHostService owns the CRUD for model.InboundHost (inbound phase
// 1.1). Hosts are delivery-only: no daemon or core ever reads them, so
// writes here need no restart and no node push — they change what the
// subscription layer renders, nothing else.
//
// Authorization is NOT done here: the controller gates every host route
// with the same permission + inbound-access middleware as inbound update,
// so by the time a method runs the caller may edit that inbound. The
// scoping test (web/controller/inbound_host_test.go) pins that wiring.
type InboundHostService struct{}

// NormalizeInboundHost folds a submitted host onto the stored vocabulary:
// security "" means inherit, kind defaults to "standard" (item 1.6 adds
// "front"), and free-text fields are trimmed. Address and Remark are
// otherwise stored RAW — template expansion (1.2) and pools (1.3) read
// them verbatim at delivery time.
func NormalizeInboundHost(h *model.InboundHost) {
	if h == nil {
		return
	}
	h.Remark = strings.TrimSpace(h.Remark)
	h.Address = strings.TrimSpace(h.Address)
	h.SNI = strings.TrimSpace(h.SNI)
	h.HostHeader = strings.TrimSpace(h.HostHeader)
	h.Path = strings.TrimSpace(h.Path)
	h.ALPN = strings.TrimSpace(h.ALPN)
	h.Fingerprint = strings.TrimSpace(h.Fingerprint)
	h.PinnedCert = strings.TrimSpace(h.PinnedCert)
	switch strings.ToLower(strings.TrimSpace(h.Security)) {
	case "", "inherit", "same":
		h.Security = "inherit"
	case "tls", "none":
		h.Security = strings.ToLower(strings.TrimSpace(h.Security))
	default:
		h.Security = "inherit"
	}
	// Kind (1.6): "standard" or "front" (a CDN front delivery point —
	// same table, same delivery; the kind only drives the form's hint
	// and any format-specific front shaping). Anything else folds to
	// standard. There is deliberately NO cap on the number of front
	// hosts (Nexora caps at 4; this panel's model is unlimited hosts).
	switch strings.ToLower(strings.TrimSpace(h.Kind)) {
	case "front":
		h.Kind = "front"
	default:
		h.Kind = "standard"
	}
	if h.Port < 0 || h.Port > 65535 {
		h.Port = 0
	}
	// Rotation (1.3): fold onto the two stored modes; a bad TTL reads as
	// 0 ("sticky forever" in sticky mode, ignored in random mode).
	switch strings.ToLower(strings.TrimSpace(h.RotationMode)) {
	case "sticky":
		h.RotationMode = "sticky"
	default:
		h.RotationMode = "random"
	}
	if h.RotationTTLMinutes < 0 {
		h.RotationTTLMinutes = 0
	}
}

// GetHosts returns every host of an inbound (enabled or not), in delivery
// order: SortOrder, then id so equal orders stay stable.
func (s *InboundHostService) GetHosts(inboundId int) ([]*model.InboundHost, error) {
	db := database.GetDB()
	var hosts []*model.InboundHost
	err := db.Model(model.InboundHost{}).Where("inbound_id = ?", inboundId).
		Order("sort_order ASC, id ASC").Find(&hosts).Error
	return hosts, err
}

// GetEnabledHosts is the delivery view: enabled hosts only, same order.
func (s *InboundHostService) GetEnabledHosts(inboundId int) ([]*model.InboundHost, error) {
	db := database.GetDB()
	var hosts []*model.InboundHost
	err := db.Model(model.InboundHost{}).Where("inbound_id = ? AND enable = ?", inboundId, true).
		Order("sort_order ASC, id ASC").Find(&hosts).Error
	return hosts, err
}

// HostCounts answers "how many hosts does each of these inbounds have"
// for the inbounds-list badge, in one query.
func (s *InboundHostService) HostCounts(inboundIds []int) (map[int]int, error) {
	out := map[int]int{}
	if len(inboundIds) == 0 {
		return out, nil
	}
	type row struct {
		InboundId int
		Cnt       int64
	}
	var rows []row
	err := database.GetDB().Model(model.InboundHost{}).
		Select("inbound_id, count(*) as cnt").Where("inbound_id IN ?", inboundIds).
		Group("inbound_id").Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.InboundId] = int(r.Cnt)
	}
	return out, nil
}

func (s *InboundHostService) GetHost(id int) (*model.InboundHost, error) {
	db := database.GetDB()
	host := &model.InboundHost{}
	err := db.Model(model.InboundHost{}).First(host, id).Error
	return host, err
}

// validateHostClientSettings rejects a malformed ClientSettings blob
// (phase 1.4) with a clean error before it can be stored: delivery
// parses the blob leniently, so the write path is the one place a bad
// shape can be refused.
// validateHostClientTemplates rejects a malformed per-host client
// template pin (phase 2.7) at the write path, with the same render-based
// validation the global templates get at settings save: delivery falls
// back leniently, so the write path is the one place a bad pin is refused.
func validateHostClientTemplates(host *model.InboundHost) error {
	if host == nil {
		return nil
	}
	for _, tpl := range []struct {
		format ClientTemplateFormat
		text   string
	}{
		{ClientTemplateClash, host.ClashTemplate},
		{ClientTemplateSingbox, host.SingboxTemplate},
		{ClientTemplateJSON, host.JsonTemplate},
	} {
		if err := ValidateClientTemplate(tpl.format, tpl.text); err != nil {
			return err
		}
	}
	return nil
}

func validateHostClientSettings(host *model.InboundHost) error {
	if host == nil {
		return nil
	}
	host.ClientSettings = strings.TrimSpace(host.ClientSettings)
	if host.ClientSettings == "" {
		return nil
	}
	_, err := model.ParseHostClientSettings(host.ClientSettings)
	return err
}

// AddHost creates a host on an existing inbound.
func (s *InboundHostService) AddHost(host *model.InboundHost) (*model.InboundHost, error) {
	if host == nil || host.InboundId <= 0 {
		return nil, errors.New("host: inbound id is required")
	}
	if err := validateHostClientSettings(host); err != nil {
		return nil, err
	}
	if err := validateHostClientTemplates(host); err != nil {
		return nil, err
	}
	if _, err := (&InboundService{}).GetInbound(host.InboundId); err != nil {
		return nil, err
	}
	NormalizeInboundHost(host)
	host.Id = 0
	// Enable carries gorm:"default:1", so GORM writes 1 for a submitted
	// false on Create — and writes that 1 back into the struct, hiding the
	// submission (the Account.Enable trap). Capture it before Create and
	// force it through after: a host created disabled must stay disabled.
	wantEnable := host.Enable
	if err := database.GetDB().Create(host).Error; err != nil {
		return nil, err
	}
	if !wantEnable {
		host.Enable = false
		if err := database.GetDB().Model(model.InboundHost{}).Where("id = ?", host.Id).
			Update("enable", false).Error; err != nil {
			return nil, err
		}
	}
	return host, nil
}

// UpdateHost rewrites the host named by host.Id, refusing to move it to a
// different inbound than the one it already belongs to (the route's :id
// inbound is authoritative; a body naming another inbound is a bug or an
// attempt to smuggle a host across an ownership boundary).
func (s *InboundHostService) UpdateHost(host *model.InboundHost) (*model.InboundHost, error) {
	if host == nil || host.Id <= 0 {
		return nil, errors.New("host: id is required")
	}
	stored, err := s.GetHost(host.Id)
	if err != nil {
		return nil, err
	}
	if err := validateHostClientSettings(host); err != nil {
		return nil, err
	}
	if err := validateHostClientTemplates(host); err != nil {
		return nil, err
	}
	host.InboundId = stored.InboundId
	NormalizeInboundHost(host)
	// Copy onto the stored row and Save, rather than an Updates map keyed
	// by column name: GORM's naming for SNI/HostHeader is not worth
	// guessing, and Save writes zero values too (clearing a field works).
	*stored = *host
	if err := database.GetDB().Save(stored).Error; err != nil {
		return nil, err
	}
	return s.GetHost(host.Id)
}

// DelHost deletes one host, scoped to its inbound so a mismatched pair is
// a not-found rather than a cross-inbound delete.
func (s *InboundHostService) DelHost(inboundId, hostId int) error {
	res := database.GetDB().Where("id = ? AND inbound_id = ?", hostId, inboundId).
		Delete(&model.InboundHost{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return errors.New("host: not found")
	}
	return nil
}

// FillHostCounts stamps HostCount onto a batch of inbounds (list badge).
// Best-effort: a failed count leaves zeroes, which reads as "no hosts".
func FillHostCounts(inbounds []*model.Inbound) {
	if len(inbounds) == 0 {
		return
	}
	ids := make([]int, 0, len(inbounds))
	for _, ib := range inbounds {
		ids = append(ids, ib.Id)
	}
	var svc InboundHostService
	counts, err := svc.HostCounts(ids)
	if err != nil {
		return
	}
	for _, ib := range inbounds {
		ib.HostCount = counts[ib.Id]
	}
}
