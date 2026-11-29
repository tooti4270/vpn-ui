package service

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm"
)

// NodeService is the panel side of the node feature (node-plan.md Part 3): CRUD
// for model.Node rows, the HTTPS client that talks to a node's agent, the
// config/user pushes that replace the local Xray API calls for node inbounds,
// and the per-tick reconcile (status poll + traffic fetch + drift heal) the
// traffic job drives.
//
// The service is stateless apart from the in-memory last-pushed hash map, so a
// zero value is fully usable — which matters because services in this codebase
// are value structs constructed all over the place.
type NodeService struct {
	settingService SettingService
}

// --- Token encryption at rest ---------------------------------------------
//
// The panel must SEND the node token to the agent, so unlike a password it
// cannot be stored hashed. It is encrypted with AES-256-GCM under a key
// derived as SHA-256 of the panel `secret` setting (SettingService.GetSecret),
// and stored as base64(nonce || ciphertext).
//
// ROTATION CAVEAT (plan Part 7): if the operator rotates the panel secret,
// every stored node token becomes undecryptable and must be re-pasted into
// the node's edit form. decryptToken failing is therefore a configuration
// error to surface in the node status, never a reason to crash a write path:
// every caller below logs and moves on.

func nodeTokenKey(settingService *SettingService) ([]byte, error) {
	secret, err := settingService.GetSecret()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(secret)
	return sum[:], nil
}

func encryptTokenWithKey(key []byte, plain string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptTokenWithKey(key []byte, stored string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("stored node token is too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// encryptToken encrypts a PLAIN node token for storage. See the block comment
// above for the key derivation and the rotation caveat.
func (s *NodeService) encryptToken(plain string) (string, error) {
	key, err := nodeTokenKey(&s.settingService)
	if err != nil {
		return "", err
	}
	return encryptTokenWithKey(key, plain)
}

// decryptToken reverses encryptToken. An empty stored token decrypts to "".
func (s *NodeService) decryptToken(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	key, err := nodeTokenKey(&s.settingService)
	if err != nil {
		return "", err
	}
	return decryptTokenWithKey(key, stored)
}

// --- CRUD -------------------------------------------------------------------

// loadNodeRaw returns the stored row INCLUDING the encrypted token. It is the
// internal loader for the agent client and the write paths; the public getters
// below blank the token so no caller can mistake ciphertext for a usable
// credential.
func (s *NodeService) loadNodeRaw(id int) (*model.Node, error) {
	node := &model.Node{}
	err := database.GetDB().Model(model.Node{}).First(node, id).Error
	if err != nil {
		return nil, err
	}
	return node, nil
}

// GetNodeRaw returns the stored row including the (encrypted) token, for
// callers that need to talk to the agent (the controller's test endpoint).
// It must never be serialized to the UI — model.Node.Token is json:"-" and
// the value is ciphertext besides.
func (s *NodeService) GetNodeRaw(id int) (*model.Node, error) {
	return s.loadNodeRaw(id)
}

// GetAllNodes returns every node with its Token blanked: the stored value is
// ciphertext and is never handed to callers (the controller serializes these
// rows straight to the UI).
func (s *NodeService) GetAllNodes() ([]*model.Node, error) {
	var nodes []*model.Node
	err := database.GetDB().Model(model.Node{}).Order("id ASC").Find(&nodes).Error
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		n.Token = ""
		n.ProxyPass = ""
	}
	return nodes, nil
}

// GetNode is GetAllNodes for one row: token blanked, same reasoning.
func (s *NodeService) GetNode(id int) (*model.Node, error) {
	node, err := s.loadNodeRaw(id)
	if err != nil {
		return nil, err
	}
	node.Token = ""
	return node, nil
}

// EnabledNodeCount is the traffic job's cheap no-op guard: with no enabled
// nodes (the common case, and every panel before this feature) the whole node
// step of a tick is skipped.
func (s *NodeService) EnabledNodeCount() int64 {
	var count int64
	if err := database.GetDB().Model(model.Node{}).Where("enable = ?", true).Count(&count).Error; err != nil {
		return 0
	}
	return count
}

// InboundCount reports how many inbounds run on a node (it is one of
// their targets, phase 2.1), for the list endpoint and the delete refusal.
func (s *NodeService) InboundCount(nodeId int) (int64, error) {
	ids, err := inboundIdsTargeting(database.GetDB(), nodeId)
	if err != nil {
		return 0, err
	}
	return int64(len(ids)), nil
}

func validateNode(node *model.Node) error {
	if strings.TrimSpace(node.Name) == "" {
		return common.NewError("node name is required")
	}
	if strings.TrimSpace(node.Host) == "" {
		return common.NewError("node host is required")
	}
	if node.AgentPort <= 0 || node.AgentPort > 65535 {
		return common.NewError("node agent port is out of range")
	}
	// An unposted multiplier binds as 0; that means "no coefficient", not an
	// error — the form always posts it, so a 0 only arrives from callers
	// that predate the field.
	if node.Multiplier == 0 {
		node.Multiplier = 1
	}
	if node.Multiplier < 1 || node.Multiplier > 100 {
		return common.NewError("node traffic multiplier must be between 1 and 100")
	}
	if node.DataLimit < 0 {
		return common.NewError("node data limit cannot be negative")
	}
	if node.ProxyEnabled {
		if strings.TrimSpace(node.ProxyHost) == "" {
			return common.NewError("node proxy host is required when the proxy is enabled")
		}
		if node.ProxyPort <= 0 || node.ProxyPort > 65535 {
			return common.NewError("node proxy port is out of range")
		}
		// Anything that is not exactly "http" is the default, socks5: the
		// form offers the two, and a hand-made request gets the safer one.
		if node.ProxyType != "http" {
			node.ProxyType = "socks5"
		}
	}
	return nil
}

// nodeOverDataLimit reports whether the node has served its whole DataLimit
// quota. An over-limit node's render carries no inbounds (see
// GetNodeXrayConfig), so the drift heal stops its core serving anyone until
// the operator raises the limit or resets the node's usage.
func nodeOverDataLimit(node *model.Node) bool {
	return node.DataLimit > 0 && node.UsedTraffic >= node.DataLimit
}

// AddNode stores a new node, encrypting the plain token the form posted before
// it touches the database.
func (s *NodeService) AddNode(node *model.Node) error {
	if err := validateNode(node); err != nil {
		return err
	}
	if node.Token != "" {
		enc, err := s.encryptToken(node.Token)
		if err != nil {
			return err
		}
		node.Token = enc
	}
	// The proxy password is sealed with the same box as the token: it too
	// must come back out (into the rendered config), so it cannot be hashed.
	if node.ProxyPass != "" {
		enc, err := s.encryptToken(node.ProxyPass)
		if err != nil {
			return err
		}
		node.ProxyPass = enc
	}
	// A new node has no status yet; the poller fills these in.
	node.LastSeen, node.Version, node.CoreUp = 0, "", false
	return database.GetDB().Create(node).Error
}

// UpdateNode saves an edit. An EMPTY posted token keeps the stored one (the UI
// never receives the token back, so an edit form can only ever post it empty
// or as a replacement). The status cache is preserved from the stored row for
// the same reason SortOrder has no form tag: a bind must not reset live
// status.
func (s *NodeService) UpdateNode(node *model.Node) error {
	if err := validateNode(node); err != nil {
		return err
	}
	old, err := s.loadNodeRaw(node.Id)
	if err != nil {
		return err
	}
	if node.Token == "" {
		node.Token = old.Token
	} else {
		enc, err := s.encryptToken(node.Token)
		if err != nil {
			return err
		}
		node.Token = enc
	}
	if node.ProxyPass == "" {
		node.ProxyPass = old.ProxyPass
	} else {
		enc, err := s.encryptToken(node.ProxyPass)
		if err != nil {
			return err
		}
		node.ProxyPass = enc
	}
	node.LastSeen, node.Version, node.CoreUp = old.LastSeen, old.Version, old.CoreUp
	// UsedTraffic is preserved for the same reason: it has no form tag, so a
	// bind leaves it 0 and Save would zero the node's accumulated quota
	// charge on every edit. (The multiplier E2E caught exactly this: an
	// update reset a live node's usage to zero.)
	node.UsedTraffic = old.UsedTraffic
	return database.GetDB().Save(node).Error
}

// DelNode deletes a node — but REFUSES while any inbound is still assigned to
// it. Deleting the row would orphan those inbounds onto a server that no
// longer exists in the panel: their config would never be pushed anywhere and
// their subscription links would keep pointing at the node's host. The
// operator moves the inbounds first (the inbound form's Server select).
func (s *NodeService) DelNode(id int) error {
	count, err := s.InboundCount(id)
	if err != nil {
		return err
	}
	if count > 0 {
		return common.NewErrorf("node still has %d inbound(s) assigned; move them to another server first", count)
	}
	return database.GetDB().Delete(model.Node{}, id).Error
}

// --- Agent client -------------------------------------------------------------
//
// The agent API (plan Part 2) is HTTPS with a self-signed certificate, a bearer
// token, and the certificate's SHA-256 fingerprint PINNED in Node.CertFP.
// InsecureSkipVerify turns off CA/expiry validation and
// VerifyPeerCertificate replaces it with the pin check: the pin, not the CA
// system, is the trust anchor, exactly like the operator pasting the install
// block into the Add Node form.

// AgentStatus mirrors GET /node/v1/status on the agent.
type AgentStatus struct {
	Version    string `json:"version"`
	CoreUp     bool   `json:"coreUp"`
	ConfigHash string `json:"configHash"`
	APIPort    int    `json:"apiPort"`
	UptimeSec  int64  `json:"uptimeSec"`
	// Engines is the auxiliary engine set the agent carries (fix
	// section 3); absent on agents older than 1.2.0.
	Engines []string `json:"engines"`
}

// AgentApplyResult mirrors the reply of POST /node/v1/apply.
type AgentApplyResult struct {
	Applied bool   `json:"applied"`
	Hash    string `json:"hash"`
}

// AgentTraffic mirrors GET /node/v1/traffic: the same shapes the local core's
// GetTraffic returns, so the job can fold node counters through the exact same
// AddTraffic sink as local ones. AuxClientTraffics carries the node's
// sing-box per-user counters under the same fetch-then-reset discipline,
// and DaemonCounters the daemon families' CUMULATIVE counters, which
// ReconcileNodes folds against persisted baselines (fix section 3).
type AgentTraffic struct {
	InboundTraffics   []*xray.Traffic       `json:"inboundTraffics"`
	ClientTraffics    []*xray.ClientTraffic `json:"clientTraffics"`
	AuxClientTraffics []*xray.ClientTraffic `json:"auxClientTraffics"`
	DaemonCounters    []AgentDaemonCounter  `json:"daemonCounters"`
}

// AgentDaemonCounter mirrors one cumulative per-user counter row from
// a node's mita / TrustTunnel endpoint daemon.
type AgentDaemonCounter struct {
	Engine    string `json:"engine"`
	InboundId int    `json:"inboundId"`
	Email     string `json:"email"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
}

// normalizeCertFP canonicalizes a fingerprint for comparison: lowercase hex,
// colons and spaces stripped. Install output and openssl both print colon-
// separated uppercase; the pin check must not care.
func normalizeCertFP(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return fp
}

// agentClient builds the pinned HTTPS client for one node and returns the
// PLAIN token to present. A decrypt failure (rotated panel secret — see the
// crypto comment) is an error the caller surfaces as node status.
func (s *NodeService) agentClient(node *model.Node) (*http.Client, string, error) {
	token, err := s.decryptToken(node.Token)
	if err != nil {
		return nil, "", fmt.Errorf("decrypting node %d token (panel secret rotated?): %w", node.Id, err)
	}
	wantFP := normalizeCertFP(node.CertFP)
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // pin check below replaces CA verification
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("agent presented no certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				if got := hex.EncodeToString(sum[:]); got != wantFP {
					return fmt.Errorf("agent certificate fingerprint mismatch: got %s, pinned %s", got, wantFP)
				}
				return nil
			},
		},
	}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second}, token, nil
}

func (s *NodeService) agentURL(node *model.Node, path string) string {
	return fmt.Sprintf("https://%s:%d%s", node.Host, node.AgentPort, path)
}

// agentDo performs one agent call and JSON-decodes the reply into out (nil to
// ignore the body). Errors are ordinary errors: callers log them or surface
// them as node status, never as a panel 500.
func (s *NodeService) agentDo(node *model.Node, method, path string, body []byte, out any) error {
	client, token, err := s.agentClient(node)
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, s.agentURL(node, path), reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("agent %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("agent %s %s: decoding reply: %w", method, path, err)
		}
	}
	return nil
}

// AgentStatus fetches the node's live status.
func (s *NodeService) AgentStatus(node *model.Node) (*AgentStatus, error) {
	var status AgentStatus
	if err := s.agentDo(node, http.MethodGet, "/node/v1/status", nil, &status); err != nil {
		return nil, err
	}
	return &status, nil
}

// AgentApply pushes the node's FULL rendered config. The agent writes it and
// restarts its core only if the hash changed (idempotent apply, plan Part 6).
func (s *NodeService) AgentApply(node *model.Node, configJSON []byte) (*AgentApplyResult, error) {
	var result AgentApplyResult
	if err := s.agentDo(node, http.MethodPost, "/node/v1/apply", configJSON, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// AgentAddUser applies one account delta through the agent's Xray API — no
// core restart, unlike a full config push. The protocol rides as its own
// field, mirroring xray.XrayAPI.AddUser(protocol, tag, user): the agent needs
// it to pick the credential field, and the user map itself stays exactly the
// map the local API would have received.
func (s *NodeService) AgentAddUser(node *model.Node, protocol, inboundTag string, user map[string]any) error {
	body, err := json.Marshal(map[string]any{"inboundTag": inboundTag, "protocol": protocol, "user": user})
	if err != nil {
		return err
	}
	return s.agentDo(node, http.MethodPost, "/node/v1/users/add", body, nil)
}

// AgentRemoveUser removes one account from the node's core by email.
func (s *NodeService) AgentRemoveUser(node *model.Node, inboundTag, email string) error {
	body, err := json.Marshal(map[string]any{"inboundTag": inboundTag, "email": email})
	if err != nil {
		return err
	}
	return s.agentDo(node, http.MethodPost, "/node/v1/users/remove", body, nil)
}

// AgentTraffic fetches the node's counters WITHOUT resetting them. The reset
// is a separate confirm (AgentTrafficReset) sent only after the panel has
// folded the counters into its DB — the local spill discipline's equivalent:
// if folding fails, the counters keep accumulating on the node and the next
// tick fetches them again, so no byte is ever lost between fetch and fold.
func (s *NodeService) AgentTraffic(node *model.Node) (*AgentTraffic, error) {
	var traffic AgentTraffic
	if err := s.agentDo(node, http.MethodGet, "/node/v1/traffic", nil, &traffic); err != nil {
		return nil, err
	}
	return &traffic, nil
}

// AgentTrafficReset confirms a successful fold: the agent may now zero the
// counters AgentTraffic returned.
func (s *NodeService) AgentTrafficReset(node *model.Node) error {
	return s.agentDo(node, http.MethodPost, "/node/v1/traffic/reset", nil, nil)
}

// AgentSpeedLimits delivers the node's speed-limit sidecar document (the
// same speedlimits.json the panel publishes for its own core, computed over
// only this node's inbounds). The agent writes it beside its core, whose
// limiter watches the file — a rate change therefore needs no config push
// and no core restart, exactly as locally.
func (s *NodeService) AgentSpeedLimits(node *model.Node, doc []byte) error {
	return s.agentDo(node, http.MethodPost, "/node/v1/speedlimits", doc, nil)
}

// AgentEngines delivers the node's complete auxiliary state (fix
// section 3): the rendered sing-box config + TLS files, the per-inbound
// mita configs and the per-inbound TrustTunnel endpoint files. The
// agent applies each family independently and restarts an engine only
// when its payload changed.
func (s *NodeService) AgentEngines(node *model.Node, doc *agentEnginesDoc) (*agentEnginesResult, error) {
	body, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var result agentEnginesResult
	if err := s.agentDo(node, http.MethodPost, "/node/v1/engines", body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// AgentAuxLimits delivers the node's resolved auxiliary limits (fix
// section 3): per-account IP caps for its sing-box inbounds and the
// per-port speed shapes for all three families, computed by
// NodeAuxLimitsDocument. The agent stores the document, runs the
// IP-limit worker against it and reconciles its tc tree.
func (s *NodeService) AgentAuxLimits(node *model.Node, doc *agentAuxLimitsDoc) error {
	body, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return s.agentDo(node, http.MethodPost, "/node/v1/auxlimits", body, nil)
}

// --- Rendering and pushes -----------------------------------------------------

// GetNodeXrayConfig renders ONE node's complete Xray config: the same
// template the local core starts from and the SAME per-inbound pipeline
// (XrayService.appendNativeInboundConfigs), over ONLY this node's inbounds.
//
// The deliberate differences from the local render, all consequences of the
// config running on another box:
//   - no applySshOutbounds / applyVpnOutboundsWith: those synthesize outbounds
//     for tunnels terminated on THIS server (panel-local egress) and mean
//     nothing on the node;
//   - no AddTraffic(nil, nil) side effect: that call belongs to the local
//     core's accounting tick, not to rendering a remote config;
//   - no dokodemo/socks pairings for the non-native protocols: phase 1 is
//     Xray-native protocols only, and the shared loop already skips the rest.
func (s *NodeService) GetNodeXrayConfig(node *model.Node) (*xray.Config, error) {
	var xs XrayService
	templateConfig, err := xs.settingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}
	xrayConfig := &xray.Config{}
	if err := json.Unmarshal([]byte(templateConfig), xrayConfig); err != nil {
		return nil, err
	}
	// A node that has served its DataLimit renders EMPTY: the drift heal
	// pushes this and the node's core stops serving anyone. Raising the
	// limit or resetting the node's usage renders the inbounds again and
	// the same heal restores service — no operator action on the node.
	if nodeOverDataLimit(node) {
		return xrayConfig, nil
	}
	inbounds, err := xs.inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	enableByEmail, err := xs.inboundService.EnableStateByEmail()
	if err != nil {
		return nil, err
	}
	// Multi-node (phase 2.1): the node's set is every inbound that has
	// this node among its targets, not just the ones whose primary it is.
	targetsByInbound, terr := loadAllInboundTargets(database.GetDB())
	if terr != nil {
		return nil, terr
	}
	own := make([]*model.Inbound, 0, len(inbounds))
	for _, inbound := range inbounds {
		if targetsContain(targetsOfInbound(targetsByInbound, inbound), node.Id) {
			own = append(own, inbound)
		}
	}
	if err := xs.appendNativeInboundConfigsWithCaps(xrayConfig, own, enableByEmail, nodeMasqueSupported(node)); err != nil {
		return nil, err
	}
	if node.ProxyEnabled {
		if err := s.applyNodeProxy(xrayConfig, node, own); err != nil {
			return nil, err
		}
	}
	return xrayConfig, nil
}

// applyNodeProxy rewrites a rendered node config so every one of the
// node's inbounds egresses through the node's upstream proxy instead of
// directly: it adds (or replaces) a "node-proxy" outbound and prepends a
// routing rule matching the node's inbound tags, so the rule wins over
// whatever the template's rules would have done with that traffic. The
// panel's own traffic is untouched — this runs only on node renders.
//
// A failure (an undecryptable proxy password after a panel-secret
// rotation, a malformed template section) fails the whole render on
// purpose: the drift heal then keeps the node's LAST config, proxy
// included, rather than pushing a render that silently drops the proxy
// and sends the node's users out direct.
func (s *NodeService) applyNodeProxy(config *xray.Config, node *model.Node, own []*model.Inbound) error {
	tags := make([]string, 0, len(own))
	for _, inbound := range own {
		if inbound.Enable && inbound.Tag != "" {
			tags = append(tags, inbound.Tag)
		}
	}
	if len(tags) == 0 {
		return nil
	}
	pass, err := s.decryptToken(node.ProxyPass)
	if err != nil {
		return fmt.Errorf("node %d proxy password: %w", node.Id, err)
	}
	server := map[string]any{"address": node.ProxyHost, "port": node.ProxyPort}
	if node.ProxyUser != "" || pass != "" {
		server["users"] = []any{map[string]any{"user": node.ProxyUser, "pass": pass}}
	}
	protocol := "socks"
	if node.ProxyType == "http" {
		protocol = "http"
	}
	proxyOutbound := map[string]any{
		"tag":      "node-proxy",
		"protocol": protocol,
		"settings": map[string]any{"servers": []any{server}},
	}

	var obs []map[string]any
	if len(config.OutboundConfigs) > 0 {
		if err := json.Unmarshal(config.OutboundConfigs, &obs); err != nil {
			return fmt.Errorf("node %d proxy: parse template outbounds: %w", node.Id, err)
		}
	}
	replaced := false
	for i, ob := range obs {
		if tag, _ := ob["tag"].(string); tag == "node-proxy" {
			obs[i] = proxyOutbound
			replaced = true
			break
		}
	}
	if !replaced {
		obs = append(obs, proxyOutbound)
	}
	out, err := json.Marshal(obs)
	if err != nil {
		return err
	}
	config.OutboundConfigs = out

	routing := map[string]any{}
	if len(config.RouterConfig) > 0 {
		if err := json.Unmarshal(config.RouterConfig, &routing); err != nil {
			return fmt.Errorf("node %d proxy: parse template routing: %w", node.Id, err)
		}
	}
	rule := map[string]any{"type": "field", "inboundTag": tags, "outboundTag": "node-proxy"}
	rules, _ := routing["rules"].([]any)
	routing["rules"] = append([]any{rule}, rules...)
	rawRouting, err := json.Marshal(routing)
	if err != nil {
		return err
	}
	config.RouterConfig = rawRouting
	return nil
}

// lastPushedHash remembers, per node, the SHA-256 of the config the panel last
// pushed successfully. It is what lets the traffic tick heal drift cheaply:
// render, hash, compare, push only on a difference. In-memory only on
// purpose — after a panel restart every node simply gets one fresh push,
// which is harmless because apply is idempotent on the agent.
//
// Package-level because NodeService is a value struct copied across the
// codebase; a field here would give every copy its own map and the drift
// check would never agree with itself.
var (
	lastPushedMu   sync.Mutex
	lastPushedHash = map[int]string{}
	// lastSpeedHash is the same memory for the speed-limit sidecar: the
	// hash of the document last delivered to each node's agent.
	lastSpeedHash = map[int]string{}
	// lastEnginesHash / lastAuxHash are the same memory for the
	// auxiliary engines document and the aux-limits document (fix
	// section 3): neither rides the Xray config hash, so each gets its
	// own compare-and-push beside the drift heal.
	lastEnginesHash = map[int]string{}
	lastAuxHash     = map[int]string{}
)

func configHash(configJSON []byte) string {
	sum := sha256.Sum256(configJSON)
	return hex.EncodeToString(sum[:])
}

func getLastPushedHash(nodeId int) string {
	lastPushedMu.Lock()
	defer lastPushedMu.Unlock()
	return lastPushedHash[nodeId]
}

func setLastPushedHash(nodeId int, hash string) {
	lastPushedMu.Lock()
	defer lastPushedMu.Unlock()
	lastPushedHash[nodeId] = hash
}

func getLastSpeedHash(nodeId int) string {
	lastPushedMu.Lock()
	defer lastPushedMu.Unlock()
	return lastSpeedHash[nodeId]
}

func setLastSpeedHash(nodeId int, hash string) {
	lastPushedMu.Lock()
	defer lastPushedMu.Unlock()
	lastSpeedHash[nodeId] = hash
}

func getLastEnginesHash(nodeId int) string {
	lastPushedMu.Lock()
	defer lastPushedMu.Unlock()
	return lastEnginesHash[nodeId]
}

func setLastEnginesHash(nodeId int, hash string) {
	lastPushedMu.Lock()
	defer lastPushedMu.Unlock()
	lastEnginesHash[nodeId] = hash
}

func getLastAuxHash(nodeId int) string {
	lastPushedMu.Lock()
	defer lastPushedMu.Unlock()
	return lastAuxHash[nodeId]
}

func setLastAuxHash(nodeId int, hash string) {
	lastPushedMu.Lock()
	defer lastPushedMu.Unlock()
	lastAuxHash[nodeId] = hash
}

// PushConfig renders the node's config and pushes it to its agent. Called
// from the inbound write hooks whenever a touched inbound lives on a node.
//
// Errors are LOGGED, never propagated: the DB write that triggered the push
// has already committed, and failing it because a node is offline would both
// lie to the operator and lose the edit. An offline node heals on the next
// successful push — the traffic tick's drift check re-pushes whenever the
// rendered hash differs from the last pushed one.
func (s *NodeService) PushConfig(nodeId int) {
	if nodeId == 0 {
		return
	}
	node, err := s.loadNodeRaw(nodeId)
	if err != nil {
		logger.Warningf("node push: node %d not found: %v", nodeId, err)
		return
	}
	if !node.Enable {
		return
	}
	config, err := s.GetNodeXrayConfig(node)
	if err != nil {
		logger.Warningf("node push: rendering node %d (%s) config failed: %v", node.Id, node.Name, err)
		return
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		logger.Warningf("node push: marshaling node %d config failed: %v", node.Id, err)
		return
	}
	if _, err := s.AgentApply(node, configJSON); err != nil {
		logger.Warningf("node push: applying config to node %d (%s) failed: %v", node.Id, node.Name, err)
		return
	}
	setLastPushedHash(nodeId, configHash(configJSON))
	// The auxiliary state rides along (fix section 3): an inbound write
	// that touched this node may have changed its engine set even when
	// the Xray render did not move (an auxiliary inbound never appears
	// in the Xray render at all). Both pushes are hash-gated and
	// log-only, like everything in this path.
	s.pushNodeEngines(node)
	s.pushNodeAuxLimits(node)
}

// pushNodeEngines renders the node's auxiliary state and pushes it
// when its hash differs from the last delivered one. Called from
// PushConfig and from the reconcile tick (which is how state changes
// that no write hook sees — a quota sweep disabling a client, a node
// coming back — still reach the node). An agent too old for the
// endpoint answers 404; the failure is logged and retried on the next
// change, never fatal to the caller.
func (s *NodeService) pushNodeEngines(node *model.Node) {
	doc, err := s.GetNodeEnginesDoc(node)
	if err != nil {
		logger.Warningf("node engines: rendering node %d (%s) failed: %v", node.Id, node.Name, err)
		return
	}
	body, err := json.Marshal(doc)
	if err != nil {
		logger.Warningf("node engines: marshaling node %d document failed: %v", node.Id, err)
		return
	}
	if hash := configHash(body); hash != getLastEnginesHash(node.Id) {
		if _, err := s.AgentEngines(node, doc); err != nil {
			logger.Warningf("node engines: pushing to node %d (%s) failed: %v", node.Id, node.Name, err)
			return
		}
		setLastEnginesHash(node.Id, hash)
	}
}

// pushNodeAuxLimits is pushNodeEngines for the resolved limits
// document: the caps and shapes change with rates, overrides and
// arming — none of which move either config hash — so they get their
// own compare-and-push.
func (s *NodeService) pushNodeAuxLimits(node *model.Node) {
	doc, err := s.NodeAuxLimitsDocument(node)
	if err != nil {
		logger.Warningf("node aux limits: computing node %d (%s) failed: %v", node.Id, node.Name, err)
		return
	}
	body, err := json.Marshal(doc)
	if err != nil {
		logger.Warningf("node aux limits: marshaling node %d document failed: %v", node.Id, err)
		return
	}
	if hash := configHash(body); hash != getLastAuxHash(node.Id) {
		if err := s.AgentAuxLimits(node, doc); err != nil {
			logger.Warningf("node aux limits: pushing to node %d (%s) failed: %v", node.Id, node.Name, err)
			return
		}
		setLastAuxHash(node.Id, hash)
	}
}

// PushUserDelta forwards one account add/remove on a node inbound to the
// agent's user endpoints instead of the local core's API. Errors are logged
// only, for the same reason as PushConfig: the DB write already committed,
// and the next full PushConfig heals any delta the agent missed.
func (s *NodeService) PushUserDelta(nodeId int, add bool, protocol, inboundTag string, user map[string]any, email string) {
	if nodeId == 0 {
		return
	}
	node, err := s.loadNodeRaw(nodeId)
	if err != nil {
		logger.Warningf("node user delta: node %d not found: %v", nodeId, err)
		return
	}
	if !node.Enable {
		return
	}
	if add {
		if user == nil {
			user = map[string]any{}
		}
		err = s.AgentAddUser(node, protocol, inboundTag, user)
	} else {
		err = s.AgentRemoveUser(node, inboundTag, email)
	}
	if err != nil {
		logger.Warningf("node user delta: node %d (%s) add=%v email=%s failed: %v", node.Id, node.Name, add, email, err)
	}
}

// --- Reconcile (traffic tick) -------------------------------------------------

// NodeTraffic is one node's fetched counters, handed to the traffic job for
// folding. The job owns the fold: it merges these into the same AddTraffic
// call as the local counters and calls ConfirmNodeTraffic only for the nodes
// whose counters were actually folded.
type NodeTraffic struct {
	Node            *model.Node
	InboundTraffics []*xray.Traffic
	ClientTraffics  []*xray.ClientTraffic
	// RawTotal is the sum of the inbound counters EXACTLY as the agent
	// reported them, captured before the multiplier scaling below mutates
	// the slices: it is what the node really served, and it is what the
	// node's DataLimit quota is charged with (ConfirmNodeTraffic).
	RawTotal int64
}

// ReconcileNodes runs one tick of node upkeep for every ENABLED node:
//
//	(a) status poll — the node's status cache row (LastSeen/Version/CoreUp) is
//	    refreshed via a dedicated column update; on error the node is marked
//	    CoreUp=false and the rest of its tick is skipped;
//	(b) traffic fetch — counters are returned to the caller (the traffic job)
//	    for folding, NOT folded here, and NOT reset: the reset is the job's
//	    ConfirmNodeTraffic after a successful fold;
//	(c) drift heal — the node's config is re-rendered and re-pushed if its
//	    hash differs from the last successfully pushed one, so a push missed
//	    while the node (or the panel) was down heals with no operator action.
func (s *NodeService) ReconcileNodes() []NodeTraffic {
	var nodes []*model.Node
	if err := database.GetDB().Model(model.Node{}).Where("enable = ?", true).Order("id ASC").Find(&nodes).Error; err != nil {
		logger.Warning("node reconcile: listing nodes failed:", err)
		return nil
	}
	var out []NodeTraffic
	for _, node := range nodes {
		status, err := s.AgentStatus(node)
		if err != nil {
			logger.Warningf("node reconcile: node %d (%s) status failed: %v", node.Id, node.Name, err)
			if uerr := database.GetDB().Model(model.Node{}).Where("id = ?", node.Id).
				Updates(map[string]any{"core_up": false}).Error; uerr != nil {
				logger.Warning("node reconcile: marking node offline failed:", uerr)
			}
			continue
		}
		if uerr := database.GetDB().Model(model.Node{}).Where("id = ?", node.Id).
			Updates(map[string]any{
				"last_seen": time.Now().Unix(),
				"version":   status.Version,
				"core_up":   status.CoreUp,
				// The engine set the capability gate consults (fix
				// section 3): refreshed with every poll, so a node
				// that gains or loses an engine binary is gated on
				// what it actually carries now.
				"engines": strings.Join(status.Engines, ","),
			}).Error; uerr != nil {
			logger.Warning("node reconcile: updating node status cache failed:", uerr)
		}
		node.LastSeen, node.Version, node.CoreUp = time.Now().Unix(), status.Version, status.CoreUp
		node.Engines = strings.Join(status.Engines, ",")

		traffic, terr := s.AgentTraffic(node)
		if terr != nil {
			logger.Warningf("node reconcile: node %d (%s) traffic fetch failed: %v", node.Id, node.Name, terr)
		} else {
			// The node's raw served volume this fetch, summed BEFORE the
			// multiplier scaling below mutates the counters: the DataLimit
			// quota is charged with what the node really carried. The
			// in-memory copy of UsedTraffic is bumped now so this same
			// tick's drift heal already sees a crossing; the DB total is
			// only written in ConfirmNodeTraffic, after the fold succeeds,
			// so a failed fold never double-charges the quota when the
			// counters are re-fetched next tick.
			var rawTotal int64
			for _, t := range traffic.InboundTraffics {
				rawTotal += t.Up + t.Down
			}
			// The auxiliary engines' counters fold through the SAME
			// path as the core's (fix section 3): the sing-box per-user
			// counters join the client set (their inbound totals are
			// already inside InboundTraffics, merged agent-side), and
			// the daemon families' cumulative counters become delta
			// records against the persisted baselines — both BEFORE
			// the raw total and the multiplier scaling below, so
			// auxiliary bytes are charged to the node quota and billed
			// by the coefficient exactly like Xray bytes.
			if len(traffic.AuxClientTraffics) > 0 {
				traffic.ClientTraffics = append(traffic.ClientTraffics, traffic.AuxClientTraffics...)
			}
			if len(traffic.DaemonCounters) > 0 {
				deltas := s.foldNodeDaemonCounters(node, traffic.DaemonCounters)
				for _, d := range deltas {
					rawTotal += d.Up + d.Down
				}
				traffic.ClientTraffics = append(traffic.ClientTraffics, deltas...)
			}
			node.UsedTraffic += rawTotal

			// The node's traffic coefficient: scale the fetched counters
			// BEFORE the job folds them, so every byte this node carried is
			// billed Multiplier times. Only this fetched copy is scaled —
			// the agent's own counters stay raw and the job's reset
			// confirmation is unaffected. The per-inbound multiplier still
			// applies downstream, on top of this, from the source inbound.
			if m := node.Multiplier; m > 1 {
				for _, t := range traffic.InboundTraffics {
					t.Up *= int64(m)
					t.Down *= int64(m)
				}
				for _, t := range traffic.ClientTraffics {
					t.Up *= int64(m)
					t.Down *= int64(m)
				}
			}
			out = append(out, NodeTraffic{Node: node, InboundTraffics: traffic.InboundTraffics, ClientTraffics: traffic.ClientTraffics, RawTotal: rawTotal})
		}

		// Drift heal. A render failure is logged inside the render path's
		// caller contract — here it just means "try again next tick".
		if config, rerr := s.GetNodeXrayConfig(node); rerr == nil {
			if configJSON, merr := json.Marshal(config); merr == nil {
				if configHash(configJSON) != getLastPushedHash(node.Id) {
					s.PushConfig(node.Id)
				}
			}
		}

		// Speed-limit sidecar sync: the node's document changes whenever a
		// rate, an override or a "Limit After" arming changes — none of
		// which move the config hash — so it gets its own compare-and-push
		// beside the drift heal. An agent too old for the endpoint answers
		// 404 and the push is simply retried next change; the config path
		// above is unaffected either way.
		if doc, derr := NodeSpeedLimitDocument(node.Id); derr == nil && doc != nil {
			if hash := configHash(doc); hash != getLastSpeedHash(node.Id) {
				if aerr := s.AgentSpeedLimits(node, doc); aerr != nil {
					logger.Warningf("node reconcile: node %d (%s) speed limit push failed: %v", node.Id, node.Name, aerr)
				} else {
					setLastSpeedHash(node.Id, hash)
				}
			}
		}

		// Auxiliary engines + limits sync (fix section 3): both
		// documents are hash-gated inside their push helpers, and the
		// tick is what carries state changes no inbound write hook saw
		// (a client disabled by the quota sweep changes the engine
		// render without touching any Xray hash).
		s.pushNodeEngines(node)
		s.pushNodeAuxLimits(node)
	}
	return out
}

// ConfirmNodeTraffic tells the agent it may reset the counters the job has
// just folded, and charges the node's DataLimit quota with the raw bytes
// those counters carried. Called ONLY after AddTraffic succeeded for the
// merged set: if folding failed, no reset is sent, no charge is written and
// the counters keep accumulating on the node, to be fetched — and charged —
// exactly once, next tick.
func (s *NodeService) ConfirmNodeTraffic(nt NodeTraffic) {
	node := nt.Node
	if node == nil {
		return
	}
	if err := s.AgentTrafficReset(node); err != nil {
		logger.Warningf("node traffic: resetting node %d (%s) counters failed: %v", node.Id, node.Name, err)
		return
	}
	if nt.RawTotal > 0 {
		if err := database.GetDB().Model(model.Node{}).Where("id = ?", node.Id).
			UpdateColumn("used_traffic", gorm.Expr("used_traffic + ?", nt.RawTotal)).Error; err != nil {
			logger.Warningf("node traffic: charging node %d (%s) usage failed: %v", node.Id, node.Name, err)
		}
	}
}

// ResetNodeUsage zeroes a node's accumulated UsedTraffic, so an over-limit
// node whose quota the operator wants to reopen serves again on the next
// tick's render. Raising DataLimit instead is the other way back; this is
// the one that keeps the limit and forgives the bytes.
func (s *NodeService) ResetNodeUsage(id int) error {
	return database.GetDB().Model(model.Node{}).Where("id = ?", id).
		UpdateColumn("used_traffic", 0).Error
}

// NodeEmailInboundMap builds the email -> inbound id map for ONE node's
// inbounds, for stamping the source inbound onto that node's client traffic
// records. The semantics mirror stampSourceInbound's "unknown": an email
// served by exactly one inbound on the node maps to it; served by two or
// more, it maps to 0 (ambiguous — the billing then takes the max across the
// account's memberships rather than guessing).
func (s *NodeService) NodeEmailInboundMap(nodeId int) map[string]int {
	ids, err := inboundIdsTargeting(database.GetDB(), nodeId)
	if err != nil || len(ids) == 0 {
		return nil
	}
	var inbounds []*model.Inbound
	if err := database.GetDB().Model(model.Inbound{}).
		Select("id", "settings").
		Where("id IN ? AND enable = ?", ids, true).
		Find(&inbounds).Error; err != nil {
		return nil
	}
	out := map[string]int{}
	ambiguous := map[string]bool{}
	var inboundSvc InboundService
	for _, inbound := range inbounds {
		clients, err := inboundSvc.GetClients(inbound)
		if err != nil {
			continue
		}
		for _, client := range clients {
			key := AccountKeyOf(client.Email)
			if key == "" {
				continue
			}
			if ambiguous[key] {
				continue
			}
			if existing, ok := out[key]; ok && existing != inbound.Id {
				out[key] = 0
				ambiguous[key] = true
				continue
			}
			out[key] = inbound.Id
		}
	}
	return out
}
