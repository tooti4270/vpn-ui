// Package model defines the database models and data structures used by the vpn-ui panel.
package model

import (
	"fmt"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Protocol represents the protocol type for Xray inbounds.
type Protocol string

// Protocol constants for different Xray inbound protocols
const (
	VMESS       Protocol = "vmess"
	VLESS       Protocol = "vless"
	Tunnel      Protocol = "tunnel"
	HTTP        Protocol = "http"
	Trojan      Protocol = "trojan"
	Shadowsocks Protocol = "shadowsocks"
	Mixed       Protocol = "mixed"
	WireGuard   Protocol = "wireguard"
	L2TP        Protocol = "l2tp"
	PPTP        Protocol = "pptp"
	OPENVPN     Protocol = "openvpn"
	OPENCONNECT Protocol = "openconnect"
	SSTP        Protocol = "sstp"
	IKEV2       Protocol = "ikev2"
	WGC         Protocol = "wg-c"
	AWG         Protocol = "awg"
	GRE         Protocol = "gre"
	MTPROTO     Protocol = "mtproto"
	SSH         Protocol = "ssh"
	// Native Xray protocols like vmess/vless/trojan: the core terminates them
	// itself, so they take no dokodemo/socks derivation, no core install and no
	// address pool. See isVpnProtocol / hasDerivedXrayInbound in
	// web/service/inbound.go for the three lists they must stay OUT of.
	ANYTLS Protocol = "anytls"
	TUIC   Protocol = "tuic"
	NAIVE  Protocol = "naive"
	// MASQUE (CONNECT-IP, RFC 9484) is OFFERED. It is native to upstream
	// Xray since v26.9.30, and the bundled core is upstream v26.11.9 plus
	// the local patch set (build/core/PORTING.md), so it carries the
	// masque transport. It was unoffered while the bundled core was the
	// Sir-MmD fork on v26.4.17, which had no masque transport. Full
	// record in web/service/masque.go.
	MASQUE Protocol = "masque"
	// ShadowTLS (v3) and Snell are served by the sing-box sidecar
	// (web/service/singbox.go), never by the Xray core: the core rejects
	// both names outright, and sing-box only gained a snell inbound in
	// v1.14 — which is why the sidecar pin is v1.14.6. Their stored
	// clients keep the panel shape (email identity); the per-client
	// second credentials (Client.ShadowTlsPassword, Client.SnellUserkey)
	// ride the client entry because they belong to the membership, not
	// to the account's shared password.
	ShadowTLS Protocol = "shadowtls"
	Snell     Protocol = "snell"
	// Mieru is served by its own daemon, `mita` (mieru's SERVER binary;
	// the client is `mieru` — note the swap), one panel-managed process
	// per inbound (web/service/mieru.go). Neither the Xray core nor the
	// sing-box sidecar speaks it, so like the VPN/relay families it must
	// stay out of both renders; its stored clients keep the panel shape
	// (email identity + Password credential), which is exactly the
	// name/password pair a mita user entry carries.
	Mieru Protocol = "mieru"
	// TrustTunnel is served by its own daemon too: the TrustTunnel
	// endpoint (github.com/TrustTunnel/TrustTunnel, the AdGuard team's
	// Rust server, pinned v1.3.1), one panel-managed process per inbound
	// (web/service/trusttunnel.go). Neither the Xray core nor the
	// sing-box sidecar speaks it (upstream sing-box has no TrustTunnel
	// outbound at all), so like mieru it must stay out of both renders;
	// its stored clients keep the panel shape (email identity +
	// Password credential), which is exactly the username/password pair
	// a credentials.toml entry carries.
	TrustTunnel Protocol = "trusttunnel"
	// UI stores Hysteria v1 and v2 both as "hysteria" and uses
	// settings.version to discriminate. Imports from outside the panel
	// can carry the literal "hysteria2" string, so IsHysteria below
	// accepts both.
	Hysteria  Protocol = "hysteria"
	Hysteria2 Protocol = "hysteria2"
)

// IsHysteria returns true for both "hysteria" and "hysteria2".
// Use instead of a bare ==model.Hysteria check: a v2 inbound stored
// with the literal v2 string would otherwise fall through (#4081).
func IsHysteria(p Protocol) bool {
	return p == Hysteria || p == Hysteria2
}

// ClientExternalProxy is one alternate endpoint rendered into an account's links
// instead of this server's own address (a relay/CDN in front of the proxy). It
// affects generated links only: no daemon ever reads it.
type ClientExternalProxy struct {
	Dest   string `json:"dest"`
	Port   int    `json:"port"`
	Remark string `json:"remark"`
}

// User represents an admin account in the vpn-ui panel.
//
// Password and TwoFactorToken are secrets and carry json:"-" so they can never be
// serialized out to the browser: the panel's session cookie is signed but NOT
// encrypted, so anything that reaches it is readable client-side. The session
// stores only Id for the same reason (see web/session).
type User struct {
	Id       int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Username string `json:"username" gorm:"uniqueIndex"`
	Password string `json:"-"`

	// Nickname is a human label for the Admins list; it carries no privilege.
	Nickname string `json:"nickname" form:"nickname"`

	// IsSuperAdmin bypasses Permissions entirely and is the only role that may
	// manage admins. Exactly one is seeded from the pre-existing first user.
	IsSuperAdmin bool `json:"isSuperAdmin" gorm:"default:0"`

	// Permissions is the capability bitmask; ignored for a super admin, and
	// ignored for a reseller (whose mask is derived from the role, see Can).
	Permissions Permission `json:"-" gorm:"default:0"`

	// ProfileId names a PermissionProfile whose mask and client scope REPLACE
	// this admin's stored Permissions (see EffectivePermissions). 0 means no
	// profile: the stored mask is used and the client scope is ALL, exactly as
	// before profiles existed. Ignored for a reseller (their mask is derived
	// from the role) and moot for a super admin (who bypasses the mask).
	ProfileId int `json:"profileId" form:"profileId" gorm:"default:0"`

	// ResolvedProfile is the PermissionProfile row ProfileId names, loaded by
	// the session / AdminService when this row is materialized for a request.
	// Transient (gorm:"-"): model.Can cannot query the database (the database
	// package imports this one), so the resolution is populated by the caller
	// that CAN — see session.loadLoginUser and AdminService.ResolveProfile.
	ResolvedProfile *PermissionProfile `json:"-" gorm:"-"`

	// IsReseller marks an account that sells VPN accounts out of a traffic
	// balance. It is a ROLE and not a permission bit because it changes which
	// objects exist for the account rather than what it may do to them: a
	// reseller sees only the clients it created, even on an inbound it shares
	// with an admin. A mask cannot express that.
	//
	// Never true at the same time as IsSuperAdmin; ResellerService enforces it.
	// The quota levers live in ResellerProfile, one row per reseller, so this
	// table (read on EVERY request by session.loadLoginUser) stays narrow.
	IsReseller bool `json:"isReseller" gorm:"default:0"`

	// Enable gates login without deleting the account (and its owned inbounds).
	Enable bool `json:"enable" form:"enable" gorm:"default:1"`

	// Per-admin TOTP. Replaces the panel-global twoFactorEnable/twoFactorToken
	// settings pair, which leaked the shared secret to every logged-in user
	// through GetAllSetting.
	TwoFactorEnable bool   `json:"twoFactorEnable" gorm:"default:0"`
	TwoFactorToken  string `json:"-"`
}

// Client scopes for a PermissionProfile.
const (
	ClientScopeAll = "all"
	ClientScopeOwn = "own"
)

// PermissionProfile is a named, editable permission profile: a Permission
// bitmask plus a client scope, layered OVER an admin's stored mask. An admin
// assigned a profile (User.ProfileId) effectively holds the PROFILE's mask
// and scope, so a super admin can retune a whole class of admins by editing
// one profile instead of every account. Panel-global and super-admin managed
// only (the /admins/profiles routes sit behind requireSuperAdmin).
//
// ClientScope is "all" (the admin owns every client their inbound grants
// reach — the historical behaviour) or "own" (they own only house clients on
// inbounds they can access, plus clients owned by resellers they created).
type PermissionProfile struct {
	Id          int        `json:"id" gorm:"primaryKey;autoIncrement"`
	Name        string     `json:"name" form:"name" gorm:"uniqueIndex"`
	Permissions Permission `json:"-" gorm:"default:0"`
	ClientScope string     `json:"clientScope" form:"clientScope" gorm:"default:all"`
}

// NormalizeClientScope folds any stored/submitted scope onto the two real
// values; anything unrecognized reads as ALL, the historical behaviour.
func NormalizeClientScope(s string) string {
	if s == ClientScopeOwn {
		return ClientScopeOwn
	}
	return ClientScopeAll
}

// InboundAccess grants one admin access to one inbound.
//
// Access is ASSIGNED, not inferred from who created the row. A super admin ticks
// which inbounds each admin can see, and anything unticked does not exist as far as
// that admin is concerned. Inbound.UserId still records the creator (for the Admins
// list and Reassign), but it is bookkeeping: it does not decide access.
//
// Super admins are never listed here; they see every inbound by role.
type InboundAccess struct {
	Id        int `json:"id" gorm:"primaryKey;autoIncrement"`
	UserId    int `json:"userId" gorm:"index:idx_access_user_inbound,unique,priority:1;index"`
	InboundId int `json:"inboundId" gorm:"index:idx_access_user_inbound,unique,priority:2;index"`
}

// ResellerProfile holds one reseller's balance and the levers an admin sets on
// them. Split from User because these fields are meaningless for every admin
// row, and because the balance is written under transaction on every account
// create/edit/delete: keeping those writes off the row that every request reads
// is worth one join on the rare page that needs it.
type ResellerProfile struct {
	Id     int `json:"id" gorm:"primaryKey;autoIncrement"`
	UserId int `json:"userId" gorm:"uniqueIndex"`

	// AllowanceBytes is the cumulative traffic an admin has granted. SpentBytes
	// is what is currently committed to live accounts plus what past accounts
	// burned before being deleted. Available = Allowance - Spent.
	//
	// BYTES, never GB. Client.TotalGB is a byte count despite its name (see
	// web/assets/js/model/inbound.js _totalGB, which divides by ONE_GB purely
	// for display), and a unit mismatch on this pair is free traffic.
	AllowanceBytes int64 `json:"allowanceBytes" gorm:"default:0"`
	SpentBytes     int64 `json:"spentBytes" gorm:"default:0"`
	// Unlimited skips the balance CHECK but not the accrual: SpentBytes keeps
	// climbing, so an admin who later sets a limit correctly accounts for what
	// this reseller already sold. Stored explicitly rather than overloading
	// AllowanceBytes==0, so that an admin who leaves the field blank while
	// creating a reseller does not silently mint an unlimited one.
	Unlimited bool `json:"unlimited" gorm:"default:0"`

	// DaysPerGB > 0 FORCES an account's duration: expiry is GB * DaysPerGB, and
	// the reseller gets no expiry field at all. 0 leaves the choice to them.
	DaysPerGB int `json:"daysPerGb" gorm:"default:0"`
	// MinCreateGB is the smallest account they may create, MinAddGB the smallest
	// top-up in one edit. Whole GB, as an operator sets them; 0 means no floor.
	MinCreateGB int `json:"minCreateGb" gorm:"default:0"`
	MinAddGB    int `json:"minAddGb" gorm:"default:0"`

	// MaxClients caps how many ACTIVE accounts this reseller may hold at once
	// (see ResellerService.ActiveClientCount for what "active" means). 0 means
	// no cap. A whole count of accounts, as an operator sets it, like the GB
	// floors above.
	MaxClients int `json:"maxClients" gorm:"default:0"`

	// MaxCreateGB is the largest account this reseller may hold: a create above
	// it is refused, and so is a top-up that would take an account past it.
	// The ceiling MinCreateGB is the floor of. Whole GB; 0 means no cap.
	MaxCreateGB int `json:"maxCreateGb" gorm:"default:0"`

	// DeleteCreditBytes is the delete credit, in BYTES (unlike the GB levers
	// above, because a credit is compared against a byte-exact consumption
	// figure and a whole-GB rounding would move the boundary): when this
	// reseller deletes an account whose consumed usage (AllTime-based, the
	// figure RefundDeleted settles on) is at most this many bytes, the FULL
	// ChargedBytes are credited back instead of only the unused part. Above
	// the credit the ordinary rule applies and consumed bytes stay burned.
	// 0 disables the credit and is exactly the pre-feature behaviour. The
	// modal edits it in GB (gbToBytes on the way in), like the allowance.
	DeleteCreditBytes int64 `json:"deleteCreditBytes" form:"deleteCreditBytes" gorm:"default:0"`

	// MaxSpeedKBs caps the per-client speed limit (Client.SpeedLimitDown /
	// SpeedLimitUp, KB/s per direction) this reseller may set on an account
	// they create or update. 0 means no ceiling. While a ceiling is set, an
	// account whose per-client speed is explicitly unlimited (a posted 0
	// override) exceeds it and is refused, as is any rate above it; a client
	// that inherits the inbound's rate (no override posted) is not judged
	// here, because that rate is the admin's, not the reseller's to set.
	MaxSpeedKBs int `json:"maxSpeedKbs" form:"maxSpeedKbs" gorm:"column:max_speed_kbs;default:0"`

	// MaxIPCount caps the per-client IP/device limit (Client.LimitIP) this
	// reseller may set on an account they create or update. 0 means no
	// ceiling. LimitIP has no "inherit" state distinct from 0, so while a
	// ceiling is set a LimitIP of 0 (unlimited) exceeds it and is refused,
	// as is any count above it.
	MaxIPCount int `json:"maxIpCount" form:"maxIpCount" gorm:"column:max_ip_count;default:0"`

	// ExpireAt is when the RESELLER themselves expires, in unix SECONDS (the
	// unit an admin-facing deadline is set in; client expiry in this panel is
	// milliseconds and the two must not be mixed). 0 means they never expire.
	// Enforcement is at create time (an expired reseller cannot create new
	// accounts) and in the cutoff worker (AutoDisabled below), which cuts an
	// expired reseller's existing accounts and login.
	ExpireAt int64 `json:"expireAt" gorm:"default:0"`

	// AllowExternalProxy lets the configs and links this reseller generates carry
	// the inbound's external-proxy endpoints. Off strips them.
	AllowExternalProxy bool `json:"allowExternalProxy" gorm:"default:0"`

	// AllowOverview lets this reseller open the panel overview: the reseller's
	// counterpart to PermAccessOverview, which their derived mask can never carry.
	// Off (the default) hides the nav entry entirely rather than greying it, and the
	// route itself refuses them: the overview is a HOST dashboard (kernel, CPU, disk,
	// public IP) and none of it is a reseller's to see unless an operator says so.
	AllowOverview bool `json:"allowOverview" gorm:"default:0"`

	// AllowOverviewManage is the reseller's counterpart to PermOverviewManage: off,
	// the overview they were let into is a read-only showcase. It has no effect
	// unless AllowOverview is on, since there is no page to scope otherwise.
	//
	// What it can actually reveal is narrow, and narrower than the admin bit. Every
	// control on that page requires a permission the reseller role does not carry
	// (resellerPerms holds no Xray, core or panel-settings bit) and the escalation
	// class is super-admin-only, so today this un-hides nothing a reseller could
	// then use. It exists so the two roles are configured the same way, and so the
	// day an action becomes reseller-reachable it is already gated.
	AllowOverviewManage bool `json:"allowOverviewManage" gorm:"default:0"`

	// LowBalancePercent is the low-balance warning threshold, as a percentage of
	// the allowance: when the reseller's AVAILABLE balance falls below this
	// percent of AllowanceBytes, the crossing is recorded in the transaction
	// history and the resellers list badges the reseller. 10 by default; 0
	// disables the warning entirely. Meaningless while Unlimited or while the
	// allowance is 0, and both readers skip it there.
	LowBalancePercent int `json:"lowBalancePercent" gorm:"default:10"`

	// SubDomain is this reseller's own subscription host (a bare host, with an
	// optional port, e.g. "sub.example.com"): subscription links generated for
	// accounts this reseller owns carry it instead of the panel's host. Empty
	// means the panel default. It is a LINK-GENERATION setting only — the
	// domain is expected to point at this panel's subscription server, whose
	// routing and TLS do not change.
	SubDomain string `json:"subDomain" gorm:"default:''"`

	// TemplateOnly restricts this reseller to selling accounts built from an
	// assigned AccountTemplate: a create without one (or naming one they were
	// not assigned, or aimed at an inbound the template does not cover) is
	// refused before any charge. Off, assigned templates are optional
	// shortcuts that still force their volume/expiry when one is named.
	TemplateOnly bool `json:"templateOnly" gorm:"default:0"`

	// SubTitle and SupportUrl brand the subscription PAGE of this reseller's
	// accounts: a non-empty SubTitle replaces the page's title header, and a
	// non-empty SupportUrl is shown as a support link in its header. Empty
	// keeps the panel's global subscription settings. Admin-entered content,
	// not translations.
	SubTitle   string `json:"subTitle" gorm:"default:''"`
	SupportUrl string `json:"supportUrl" gorm:"default:''"`

	// PricingEnabled turns on the optional money/pricing layer (phase 2.7):
	// when on, every positive charge against this reseller's byte balance is
	// ALSO snapshotted as a money amount on its history row (see
	// ResellerTransaction.MoneyAmount), and balances are reported with money
	// equivalents. HARD RULE: money is a reporting veneer only — the byte
	// ledger above remains the only ledger, and no money figure ever gates,
	// blocks or alters a charge.
	PricingEnabled bool `json:"pricingEnabled" form:"pricingEnabled" gorm:"default:0"`
	// PricePerGB is what this reseller charges per GB sold, in major currency
	// units (the panel's currencyLabel setting names the unit). "GB" is the
	// panel's GB everywhere: 1024*1024*1024 bytes (see gbToBytes /
	// SizeFormatter.ONE_GB), NOT 1e9 bytes. 0 means no per-GB price, so a
	// charge snapshots money only when it came from a priced template.
	PricePerGB float64 `json:"pricePerGb" form:"pricePerGb" gorm:"default:0"`

	// AutoDisabled is set by the cutoff worker (web/service/reseller_cutoff.go)
	// when this reseller expired or ran out of balance with live accounts: the
	// worker disabled their login and every live account they own, and it —
	// not an admin — restores both when the reseller is topped up or extended.
	// Internal worker state: no form tag, and UpdateReseller's Updates map
	// deliberately never names these fields, so an admin edit cannot clear or
	// forge the worker's bookkeeping.
	AutoDisabled bool `json:"autoDisabled" gorm:"default:0"`
	// AutoDisabledReason is why the cutoff fired: "expired" or "exhausted".
	AutoDisabledReason string `json:"autoDisabledReason" gorm:"default:''"`
	// CutoffClients is the JSON array of account emails the cutoff disabled,
	// so the restore re-enables exactly those and not accounts that were
	// already off (or manually changed) for other reasons. Pure bookkeeping:
	// never serialized out of the profile.
	CutoffClients string `json:"-" gorm:"default:''"`
	// CutoffHadLogin records whether the reseller's login was enabled when
	// the cutoff fired. The restore re-enables the login only when the cutoff
	// itself disabled it: a login an admin had already switched off stays off.
	CutoffHadLogin bool `json:"-" gorm:"default:0"`

	// CreatedBy is the admin who owns this reseller. A non-super admin holding
	// PermManageResellers sees and edits only their own: without this, one such
	// admin could edit another's reseller balance or reassign their inbounds.
	CreatedBy int `json:"createdBy" gorm:"index"`

	// ParentId names this reseller's PARENT reseller (phase 2.5): the
	// model.User.Id of the top-level reseller who created this one as a
	// sub-reseller and carved its allowance out of their own global wallet.
	// 0 means a top-level reseller, funded by an admin. Exactly one level of
	// nesting exists: a profile with ParentId != 0 can never create a sub of
	// its own (ResellerService.CreateSub refuses), so this column never
	// chains. A sub's CreatedBy is COPIED from its parent's profile, so the
	// admin who manages the parent manages the sub through the ordinary
	// CreatedBy chain (manageable walks this one level as well).
	ParentId int `json:"parentId" form:"parentId" gorm:"default:0;index"`

	// AllowSubResellers lets a TOP-LEVEL reseller create sub-resellers out
	// of their own global wallet (phase 2.5). Admin-set on the parent's
	// profile; meaningless (and forced off on save) on a sub's profile,
	// because nesting stops at one level whatever this flag says.
	AllowSubResellers bool `json:"allowSubResellers" form:"allowSubResellers" gorm:"default:0"`
}

// ResellerTransaction is one entry in a reseller's audit history: a recharge, a
// limit change, a creation, a deletion, or a low-balance crossing. Written by
// ResellerService only, never bound from a form (no form tags on any field, on
// purpose), and a failed write never fails the operation it describes — the
// history is a record OF the ledger, not part of it.
type ResellerTransaction struct {
	Id int `json:"id" gorm:"primaryKey;autoIncrement"`
	// ResellerUserId is the reseller the entry is ABOUT (model.User.Id).
	ResellerUserId int `json:"resellerUserId" gorm:"index"`
	// ActorUserId is who performed it: the managing admin for recharge /
	// limit_change / create / delete, the reseller themselves for a
	// low_balance crossing their own sale caused.
	ActorUserId int `json:"actorUserId"`
	// Type is one of: create, recharge, limit_change, delete, low_balance.
	Type string `json:"type" gorm:"index"`
	// DeltaBytes is the signed allowance movement for a recharge; 0 otherwise.
	// For a sale row (Type "sale") it carries the positive charged bytes the
	// sale sold, so the sales report can total GB sold from the same column.
	DeltaBytes int64 `json:"deltaBytes" gorm:"default:0"`
	// MoneyAmount is the money snapshot of a sale, in major currency units,
	// computed AT CHARGE TIME from the reseller's pricing then in force (a
	// priced template's Price, else charged GB × PricePerGB) and never
	// recomputed afterwards: a later price change must not rewrite past
	// sales. Internal — set by ResellerService code only, never bound from a
	// form (no form tag, on purpose, like every field here). 0 on every
	// non-sale row and on every sale by a reseller whose pricing is off.
	// Deletes and refunds never write a negative MoneyAmount: the sales
	// report counts GROSS sales.
	MoneyAmount float64 `json:"moneyAmount" gorm:"default:0"`
	// Detail is a JSON snapshot of what changed: the resulting allowance for a
	// recharge, field old→new pairs for a limit change, the delete mode for a
	// deletion.
	Detail string `json:"detail"`
	// CreatedAt is unix SECONDS, the unit every admin-facing timestamp here
	// uses (client expiry is milliseconds and the two must not be mixed).
	CreatedAt int64 `json:"createdAt" gorm:"index"`
}

// ResellerDailyUsage is one day's cumulative snapshot of a reseller's owned
// accounts' lifetime usage, written by the traffic job after each successful
// fold. There is no traffic history table anywhere in this panel —
// client_traffics is a single cumulative row per account — so a daily series
// can only exist if something records the cumulative figure once a day; this
// row is that record, and a day's usage is the difference between two days'
// rows. Cumulative (AllTime, monotonic across resets) rather than a delta, so
// a missed day loses resolution, never bytes.
type ResellerDailyUsage struct {
	Id int `json:"id" gorm:"primaryKey;autoIncrement"`
	// ResellerUserId + Day are unique together: one snapshot per reseller per
	// day, refreshed in place as the day's traffic lands.
	ResellerUserId int   `json:"resellerUserId" gorm:"uniqueIndex:idx_reseller_daily,priority:1"`
	Day            int64 `json:"day" gorm:"uniqueIndex:idx_reseller_daily,priority:2"` // unix seconds of the day's start (local)
	AllTimeBytes   int64 `json:"allTimeBytes" gorm:"default:0"`
}

// AccountTemplate is one ready-made account shape an admin defines for
// resellers to sell from: a fixed traffic volume, a fixed duration and the
// inbounds it may be sold on. Which resellers may use one is ResellerTemplate.
//
// TotalGB is BYTES despite its name, exactly like Client.TotalGB: the unit
// every quota in this panel is stored and charged in. The UI enters GB and
// converts at the controller, so a template and the account it forces can
// never disagree about units.
//
// InboundIds is a JSON array of inbound ids stored as text. A string column
// rather than a join table because the list is a property OF the template —
// read whole, written whole, never queried by inbound — the same reasoning
// Node.Tags states for its comma-separated string.
//
// Id and CreatedBy carry NO form tags: neither may be bound from a request.
// CreatedBy is the admin who defined the template; a non-super admin holding
// PermManageResellers sees and manages only their own templates, mirroring
// ResellerProfile.CreatedBy.
type AccountTemplate struct {
	Id           int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Name         string `json:"name"`
	TotalGB      int64  `json:"totalGb" gorm:"default:0"`
	DurationDays int    `json:"durationDays" gorm:"default:0"` // 0 = the account never expires
	// Price is this template's flat sale price in major currency units
	// (phase 2.7): when a priced reseller sells an account from this
	// template and Price > 0, the sale's money snapshot is Price, whatever
	// the volume. 0 falls back to the reseller's per-GB pricing.
	Price      float64 `json:"price" form:"price" gorm:"default:0"`
	InboundIds string  `json:"-"` // JSON array of inbound ids
	CreatedBy  int     `json:"createdBy" gorm:"index"`
}

// ResellerTemplate assigns one AccountTemplate to one reseller: the templates
// a reseller may sell from. A join table rather than a list on either side,
// mirroring InboundAccess (admin × inbound): assignments are replaced as a
// set from the reseller modal, and a template's assignees are a real question
// (deleting a template must take its assignments with it).
type ResellerTemplate struct {
	Id             int `json:"id" gorm:"primaryKey;autoIncrement"`
	ResellerUserId int `json:"resellerUserId" gorm:"uniqueIndex:idx_reseller_template,priority:1;index"`
	TemplateId     int `json:"templateId" gorm:"uniqueIndex:idx_reseller_template,priority:2;index"`
}

// ResellerSilo is one per-inbound balance silo for one reseller (phase 2.2):
// a separate allowance, held apart from the reseller's global wallet
// (ResellerProfile), that ONLY accounts created on its inbound are charged
// against. An account created on an inbound with no silo for its reseller is
// charged to the global wallet exactly as before silos existed.
//
// ResellerId is the reseller's model.User.Id — the same owner identity
// ResellerClient.UserId carries for the accounts this bucket pays for (the
// ledger's owner column is named UserId; the silo's is named ResellerId, but
// both hold the reseller's user id and nothing else).
//
// AllowanceBytes and SpentBytes are in CHARGED UNITS, not raw bytes: a raw
// byte sold on this inbound is weighted by Coefficient before it lands here
// (chargedUnits = ceil(rawBytes × Coefficient)), so SpentBytes is directly
// comparable to AllowanceBytes and Available = Allowance − Spent. The
// profile's Unlimited flag does NOT bypass a silo: a silo is a hard bucket
// an admin carved out, and an unlimited reseller with an exhausted silo
// cannot create on that inbound (they can still create elsewhere).
//
// Coefficient defaults to 1 (raw bytes count 1:1). SpentBytes carries NO
// form tag on purpose (the Node.UsedTraffic lesson): it is internal
// bookkeeping written only by the charging paths, and a form bind / Save()
// must never reset it to zero on an admin edit.
type ResellerSilo struct {
	Id         int `json:"id" gorm:"primaryKey;autoIncrement"`
	ResellerId int `json:"resellerId" form:"resellerId" gorm:"uniqueIndex:idx_reseller_silo,priority:1;index"`
	InboundId  int `json:"inboundId" form:"inboundId" gorm:"uniqueIndex:idx_reseller_silo,priority:2;index"`

	AllowanceBytes int64   `json:"allowanceBytes" form:"allowanceBytes" gorm:"default:0"`
	SpentBytes     int64   `json:"spentBytes" gorm:"default:0"`
	Coefficient    float64 `json:"coefficient" form:"coefficient" gorm:"default:1"`
}

// ResellerClient records that a reseller owns an account, and what that account
// currently costs them. Ownership and charge are one row because they are 1:1
// on the account, so two tables would only be two things to keep in sync.
//
// ABSENCE of a row means the house owns the account. Admins and super admins
// have no balance, so there is nothing to charge and their paths need no ledger
// awareness at all.
type ResellerClient struct {
	Id int `json:"id" gorm:"primaryKey;autoIncrement"`
	// Email is the panel-wide account identity. xray.ClientTraffic.Email carries
	// gorm:"unique", and AdminService.CanAccessClientEmail already keys on it, so
	// this matches the seam that exists rather than inventing a second notion of
	// "which client".
	Email string `json:"email" gorm:"uniqueIndex"`
	// InboundId is the HOME inbound: the one this account was first sold on. It is
	// DISPLAY ONLY, and nothing may decide anything by it.
	//
	// One account is served on N inbounds (see AccountInbound), and this column
	// holds exactly one of them, so every question of the form "which inbound is
	// this account on" has to be answered by resolving the memberships instead
	// (service.servingInboundIds). Reading it as THE inbound is what made deleting
	// a reseller remove one membership of three and leave the rest live and
	// unbilled, and what made deleting the inbound an account really sits on refund
	// nothing because the row named a different one.
	//
	// It is repointed when the inbound it names is deleted while the account lives
	// on elsewhere, so it keeps naming something real.
	InboundId int `json:"inboundId" gorm:"index"`
	UserId    int `json:"userId" gorm:"index"`

	// SiloId names the ResellerSilo this account is charged against (phase
	// 2.2); 0 means the reseller's global wallet (ResellerProfile). Set ONCE
	// at the first charge — when the account is created on an inbound that
	// has a silo for its reseller — and preserved forever: every later delta
	// for this account (edits, resets, bulk ops, the delete refund) routes
	// to the bucket this column names, never to whatever inbound the later
	// request happens to address. Internal: NO form tag, so no bind or Save()
	// can move an account between buckets.
	SiloId int `json:"siloId" gorm:"default:0;index"`

	// ChargedBytes is what this account currently holds against its reseller's
	// balance: raised on create and top-up, lowered on deduct and delete.
	// For a silo account this is in CHARGED UNITS (raw bytes × the silo's
	// coefficient, ceiled), the unit its bucket's SpentBytes is kept in; for
	// a global-wallet account it is raw bytes, exactly as before silos.
	ChargedBytes int64 `json:"chargedBytes" gorm:"default:0"`
	// AllTimeBase is ClientTraffic.AllTime at the moment of the charge, so
	// consumption is measured from the charge and not from the account's whole
	// life. AllTime is used rather than Up+Down because it is monotonic across a
	// traffic reset (see web/service/traffic_accounting_test.go), which is what
	// stops a reset from turning consumed bytes back into a refundable balance.
	AllTimeBase int64 `json:"allTimeBase" gorm:"default:0"`
}

// Inbound represents an Xray inbound configuration with traffic statistics and settings.
type Inbound struct {
	Id                   int    `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`                                                    // Unique identifier
	UserId               int    `json:"-"`                                                                                               // Associated user ID
	Up                   int64  `json:"up" form:"up"`                                                                                    // Upload traffic in bytes
	Down                 int64  `json:"down" form:"down"`                                                                                // Download traffic in bytes
	Total                int64  `json:"total" form:"total"`                                                                              // Total traffic limit in bytes
	AllTime              int64  `json:"allTime" form:"allTime" gorm:"default:0"`                                                         // All-time traffic usage
	Remark               string `json:"remark" form:"remark"`                                                                            // Human-readable remark
	Enable               bool   `json:"enable" form:"enable" gorm:"index:idx_enable_traffic_reset,priority:1"`                           // Whether the inbound is enabled
	ExpiryTime           int64  `json:"expiryTime" form:"expiryTime"`                                                                    // Expiration timestamp
	TrafficReset         string `json:"trafficReset" form:"trafficReset" gorm:"default:never;index:idx_enable_traffic_reset,priority:2"` // Traffic reset schedule
	LastTrafficResetTime int64  `json:"lastTrafficResetTime" form:"lastTrafficResetTime" gorm:"default:0"`                               // Last traffic reset timestamp
	// ClientStats is the accounts this inbound SERVES, each with this inbound's share
	// of their usage. Filled by InboundService.attachClientStats, which is what every
	// list the panel renders goes through.
	//
	// The has-many is still declared, because a handful of callers legitimately want
	// the raw rows (sub/subService.go preloads it for the subscription header), but it
	// must not be trusted as the answer to "who is on this inbound". It joins on
	// client_traffics.inbound_id, which is the account's HOME inbound and nothing
	// more: email is unique panel-wide so there is exactly ONE row per account, and
	// the preload therefore listed each account under a single inbound, holding the
	// whole account's traffic, absent from every other inbound serving it.
	ClientStats []xray.ClientTraffic `gorm:"foreignKey:InboundId;references:Id" json:"clientStats" form:"clientStats"`

	// SortOrder is where this inbound sits in the panel's list, and nothing else. It
	// never reaches Xray, no protocol reads it, and the panel behaves identically
	// whatever it holds: the whole feature is the operator arranging their own table.
	//
	// 0 means "never positioned", and sorts LAST rather than first (see
	// inboundDisplayOrder), which is what makes the column safe to add to a live
	// panel: every existing row stays at 0 and keeps the id order it has always had,
	// and a newly added inbound appends to the end exactly as it used to.
	//
	// Deliberately has no form tag. UpdateInbound copies the editable fields one by
	// one onto the row it loaded, so a field that is not in that list survives an
	// edit; a form tag here would instead let the inbound edit form bind an absent
	// value and silently reset the position to 0 on every save.
	SortOrder int `json:"sortOrder" gorm:"default:0"`

	// Traffic Multiplier: weight a client's usage once they pass a threshold. Below
	// TrafficMultiplierAfter traffic counts 1:1; past it each byte counts
	// TrafficMultiplier times against the client's quota. Applies to every protocol.
	// The multiplier defaults to 1 (not 0) so existing rows keep counting 1:1.
	TrafficMultiplierEnable bool    `json:"trafficMultiplierEnable" form:"trafficMultiplierEnable" gorm:"default:0"` // Whether the multiplier applies
	TrafficMultiplierAfter  int64   `json:"trafficMultiplierAfter" form:"trafficMultiplierAfter" gorm:"default:0"`   // Threshold in bytes, counted on up+down
	TrafficMultiplier       float64 `json:"trafficMultiplier" form:"trafficMultiplier" gorm:"default:1"`             // Weight applied past the threshold

	// Flat Coefficient (inbound phase 1.8): a per-inbound weight applied to
	// EVERY counted byte of this inbound, before the threshold multiplier
	// above evaluates. 1 (the column default) is byte-identical to the
	// pre-coefficient accounting. Valid range 0.01-100, enforced in
	// validateInboundConfig; the accounting layer treats 0/invalid as 1 so a
	// hand-edited row can never zero or NaN a client's bill (see
	// web/service/trafficmultiplier.go, applyCoefficient/billDelta).
	Coefficient float64 `json:"coefficient" form:"coefficient" gorm:"default:1"` // Flat per-inbound traffic weight

	// Speed Limit: throttle each account on this inbound to a fixed rate. Configured
	// per inbound but ENFORCED PER EMAIL: every account gets its OWN bucket at this
	// rate, so this is not a shared pool for the inbound. Applies to every protocol
	// (native Xray and the VPN ones alike) because the enforcement point is Xray's
	// dispatcher, which sits downstream of every inbound.
	//
	// These are columns rather than keys in Settings on purpose. Settings is passed
	// VERBATIM to Xray for native protocols (see GenXrayInboundConfig below), and only
	// settings["clients"] is rewritten on the way out, so a top-level key here would
	// leak into Xray's own config. Columns also give every protocol one shared form
	// instead of a copy per protocol.
	//
	// Rates are KB/s (1 KB = 1024 B) to match the UI. They are converted to bytes/s in
	// exactly one place, where the limiter sidecar is written, so the 1024-vs-1000
	// question lives there and nowhere else. 0 in a direction means that direction is
	// unlimited.
	SpeedLimitEnable   bool  `json:"speedLimitEnable" form:"speedLimitEnable" gorm:"default:0"`     // Whether the limiter applies
	SpeedLimitSeparate bool  `json:"speedLimitSeparate" form:"speedLimitSeparate" gorm:"default:0"` // false = SpeedLimitDown caps BOTH directions
	SpeedLimitDown     int   `json:"speedLimitDown" form:"speedLimitDown" gorm:"default:0"`         // KB/s, 0 = unlimited
	SpeedLimitUp       int   `json:"speedLimitUp" form:"speedLimitUp" gorm:"default:0"`             // KB/s, 0 = unlimited; unused when SpeedLimitSeparate is false
	SpeedLimitAfter    int64 `json:"speedLimitAfter" form:"speedLimitAfter" gorm:"default:0"`       // Threshold in bytes on up+down; 0 = apply immediately

	// IP Limit: the DEFAULT cap on how many distinct client source addresses ONE account
	// on this inbound may hold at once. 0 = no limit.
	//
	// Client.LimitIP (below, and long predating this) overrides it per client, so this is
	// the operator's baseline for the whole inbound rather than a second, competing cap:
	// see resolveIPLimit for the resolution, including why a client-level 0 inherits this
	// default instead of forcing "unlimited".
	//
	// It counts ADDRESSES, not devices: devices behind one NAT share one source address
	// and count as one. That undercount is irreducible rather than a defect (see
	// ip-limiter-plan.md), which is exactly why the name says IP and must keep saying IP.
	IPLimit int `json:"ipLimit" form:"ipLimit" gorm:"default:0"`

	// IP Limit Strategy: what happens when an account already at its IP Limit is seen
	// from a NEW source address. "reject" (the default) refuses the newcomer; "accept"
	// admits it and disconnects that account's oldest address.
	//
	// The words are the VPN User Limit's ("accept"/"reject", see normUserLimitStrategy)
	// on purpose: this is the same question asked at a different enforcement point, and
	// a synonym here would make the three points look like three features.
	//
	// Unlike the cap above, this has NO per-client override, and the asymmetry is
	// deliberate: how many addresses an account may hold is that account's entitlement, so
	// a client may carry its own, but what to do AT the cap is the operator's policy for
	// the whole inbound and not something an individual account should have a say in.
	//
	// A column rather than a key in Settings for the same reason as the SpeedLimit* block
	// above: Settings is passed VERBATIM to Xray for native protocols and only
	// settings["clients"] is rewritten on the way out, so a top-level key there would leak
	// into Xray's own config. AutoMigrate adds the column, and the gorm default is what
	// makes every pre-existing row read back "reject" instead of "" (readers normalize the
	// empty string to reject anyway, so the default is belt-and-braces, not the contract).
	IPLimitStrategy string `json:"ipLimitStrategy" form:"ipLimitStrategy" gorm:"default:reject"`

	// NodeId is WHICH SERVER runs this inbound: 0 (the default) is this server,
	// exactly as before nodes existed; any other value is the Id of a model.Node
	// whose agent receives this inbound's rendered config instead of the local
	// core (see node-plan.md and web/service/node.go).
	//
	// MULTI-NODE (inbound phase 2.1): an inbound may now run on SEVERAL
	// servers at once. The authoritative set is the InboundTarget rows (see
	// below); NodeId is kept as a DENORMALIZED "primary target" — always the
	// FIRST target of the set — maintained by the inbound service on every
	// write, for all the code that predates targets and reads a single
	// server (address-resolution fallback, list filters, ingress pairing).
	// INVARIANT: NodeId == TargetNodeIds[0] whenever targets exist, and
	// every existing inbound has at least one target row. Nothing outside
	// the inbound service may write either one.
	//
	// A COLUMN rather than a key in Settings for the same reason as the
	// SpeedLimit block above: Settings is passed VERBATIM to Xray for native
	// protocols and only settings["clients"] is rewritten on the way out, so a
	// top-level key here would leak into Xray's own config. The operator DOES
	// pick the node in the inbound form, so unlike SortOrder this carries a
	// form tag — and UpdateInbound copies it one by one like the other editable
	// fields, or moving an inbound between servers would silently not stick.
	NodeId int `json:"nodeId" form:"nodeId" gorm:"default:0"`

	// TargetNodeIds is the inbound's full target set (phase 2.1): the
	// InboundTarget rows' NodeIds in stored order, 0 = this server. It is
	// BOTH the form/API payload field (the controller parses the posted
	// `targetNodeIds` into it — see web/controller/inbound_targets.go) and
	// the read model the list/badge and the delivery fan-out consume.
	// Transient: never a column. On UPDATE, a nil slice means "the request
	// did not carry the field — leave the targets unchanged" (the
	// outboundBinding partial-update rule); a non-nil EMPTY slice is
	// invalid, because an inbound must live somewhere. On ADD, nil means
	// "the single target named by NodeId", which is what every pre-2.1
	// caller posts.
	TargetNodeIds []int `json:"targetNodeIds,omitempty" gorm:"-"`

	// IsIngress marks this inbound as an INGRESS ENTRY (inbound phase 2.2):
	// a managed VLESS inbound whose settings.fallbacks are GENERATED at
	// render time from its IngressRoute rows (see web/service/ingress.go),
	// demultiplexing several same-host inbounds onto this inbound's one
	// port by SNI/ALPN/path. Any fallbacks stored in Settings on a marked
	// entry are IGNORED at render — the routes win — so the flag is the
	// whole contract: unmarked inbounds render byte-identically to before.
	//
	// Deliberately NO form tag and NOT copied by UpdateInbound (the
	// SortOrder lesson): the flag is set only through the ingress API, so
	// an ordinary inbound edit can neither create nor clear an entry by
	// accident, and a form bind can never reset it.
	IsIngress bool `json:"isIngress" gorm:"default:0"`

	// Xray configuration fields
	Listen         string   `json:"listen" form:"listen"`
	Port           int      `json:"port" form:"port"`
	Protocol       Protocol `json:"protocol" form:"protocol"`
	Settings       string   `json:"settings" form:"settings"`
	StreamSettings string   `json:"streamSettings" form:"streamSettings"`
	Tag            string   `json:"tag" form:"tag" gorm:"unique"`
	Sniffing       string   `json:"sniffing" form:"sniffing"`

	// HostCount is the number of InboundHost rows this inbound carries,
	// filled by the list/service paths for the inbounds-list badge only.
	// Transient: never a column, never bound from a form.
	HostCount int `json:"hostCount" gorm:"-"`

	// OutboundBinding is the tag of the outbound this inbound's traffic is
	// bound to ("Exit via", inbound phase 2.8), or "" for default routing.
	// DERIVED, never stored on this row: it is read from — and written to —
	// a tag routing rule in the Xray template config (see
	// web/service/inbound_binding.go), so the routing rules stay the one
	// source of truth and the value can never disagree with the config the
	// core actually runs. Transient like HostCount, but bound from the
	// form: the inbound controller applies it after a successful add/update
	// only when the request actually carried the field.
	OutboundBinding string `json:"outboundBinding" form:"outboundBinding" gorm:"-"`
}

// InboundHost is one delivery point ("host") of an inbound (inbound phase
// 1.1): an alternate address/port/SNI/host-header/path/security view of the
// SAME inbound, rendered as its own subscription entry per client. When an
// inbound has at least one ENABLED host, delivery generates one entry per
// host (sorted by SortOrder) and External Proxy entries are ignored for
// that inbound; with no enabled hosts, delivery is exactly the pre-host
// behaviour (address resolution + External Proxy).
//
// Remark and Address are stored RAW: remark-template variable expansion
// (item 1.2) and address pools / `*` wildcards (item 1.3) hook into the
// delivery layer later and read these columns verbatim. Kind is
// "standard" now; item 1.6 adds CDN fronts as Kind="front" rows in this
// same table. ClientSettings is a JSON column left EMPTY by 1.1; item 1.4
// fills it with per-host client settings (mux/fragment/noise/ECH/...).
type InboundHost struct {
	Id         int    `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	InboundId  int    `json:"inboundId" form:"inboundId" gorm:"index"`
	Remark     string `json:"remark" form:"remark"`
	Address    string `json:"address" form:"address"`
	Port       int    `json:"port" form:"port" gorm:"default:0"` // 0 = inherit the inbound port
	SNI        string `json:"sni" form:"sni"`
	HostHeader string `json:"host" form:"host"`
	Path       string `json:"path" form:"path"`
	// Security: "" or "inherit" keeps the inbound's security; "tls" and
	// "none" override it for this delivery point only. REALITY is never a
	// per-host value (it stays an inbound property, as in Rebecca/PasarGuard).
	Security      string `json:"security" form:"security" gorm:"default:inherit"`
	ALPN          string `json:"alpn" form:"alpn"`
	Fingerprint   string `json:"fingerprint" form:"fingerprint"`
	AllowInsecure bool   `json:"allowInsecure" form:"allowInsecure" gorm:"default:0"`
	// PinnedCert is a certificate pin (SHA-256 hex/colon form or PEM),
	// delivered as pinnedPeerCertSha256 where the client format supports
	// pinning, and as allow-insecure semantics where it does not.
	PinnedCert string `json:"pinnedCert" form:"pinnedCert"`
	Kind       string `json:"kind" form:"kind" gorm:"default:standard"`
	// Rotation (phase 1.3): Address, SNI and HostHeader may each hold a
	// comma-separated POOL of values; delivery picks one element per
	// client/request. RotationMode is "random" (a fresh pick per
	// response, memoized within it) or "sticky" (a deterministic
	// hash pick — see sub/host_rotation.go). RotationTTLMinutes is the
	// sticky time-bucket size in minutes; 0 = one bucket forever.
	RotationMode       string `json:"rotationMode" form:"rotationMode" gorm:"default:random"`
	RotationTTLMinutes int    `json:"rotationTTLMinutes" form:"rotationTTLMinutes" gorm:"default:0"`
	Enable             bool   `json:"enable" form:"enable" gorm:"default:1"`
	SortOrder          int    `json:"sortOrder" form:"sortOrder" gorm:"default:0"`
	// ClientSettings: JSON, EMPTY in 1.1 — reserved for item 1.4.
	ClientSettings string `json:"clientSettings" form:"clientSettings"`
	// Client templates pinned to this host (phase 2.7): one template text
	// per subscription format, stored verbatim like the global templates
	// in settings (see web/service/client_template.go). Empty = inherit
	// the global template (or the built-in generator). A pin applies ONLY
	// when a delivered document's entries all come from this one host —
	// see sub/client_template.go for the exact semantics; in a mixed
	// document the global template rules and the pin is ignored.
	ClashTemplate   string `json:"clashTemplate" form:"clashTemplate"`
	SingboxTemplate string `json:"singboxTemplate" form:"singboxTemplate"`
	JsonTemplate    string `json:"jsonTemplate" form:"jsonTemplate"`
}

// IngressRoute is one demultiplexing rule of an ingress entry inbound
// (inbound phase 2.2). Routes are the STORED form; the entry's Xray
// fallbacks are generated from them at render time (see
// web/service/ingress.go) and never stored back into the entry's
// Settings, so there is exactly one writer of the fallback list.
//
// MatchType is "sni" (the TLS/REALITY ClientHello server name), "alpn"
// (the negotiated ALPN) or "path" (the HTTP path of the inner stream);
// Value is the match string for that type. TargetInboundId is the inbound
// the matched stream is handed to, on loopback at that inbound's own
// port; it must share the entry's NodeId (enforced in the service), so a
// route can never point across servers. The fallback with NO matchers —
// the default route — is not a row: the generator always appends it last,
// aimed at the panel's loopback decoy listener.
type IngressRoute struct {
	Id              int    `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	EntryInboundId  int    `json:"entryInboundId" form:"entryInboundId" gorm:"index"`
	MatchType       string `json:"matchType" form:"matchType" gorm:"default:sni"`
	Value           string `json:"value" form:"value"`
	TargetInboundId int    `json:"targetInboundId" form:"targetInboundId"`
	SortOrder       int    `json:"sortOrder" form:"sortOrder" gorm:"default:0"`
	Enable          bool   `json:"enable" form:"enable" gorm:"default:1"`
}

// InboundTarget is one server an inbound runs on (inbound phase 2.1,
// multi-node inbounds). An inbound has ONE OR MORE target rows: NodeId 0
// is the local panel, any other value is a model.Node id. The pair is
// unique — a server either runs the inbound or it does not.
//
// The rows are the authoritative target set; Inbound.NodeId is only the
// denormalized first target (see the invariant on that field). All writes
// go through the inbound service (Add/Update/Delete keep the rows in sync
// transactionally with the inbound row); the backfill in database/db.go
// gives every pre-2.1 inbound exactly one row from its NodeId.
type InboundTarget struct {
	Id        int `json:"id" gorm:"primaryKey;autoIncrement"`
	InboundId int `json:"inboundId" gorm:"index;uniqueIndex:idx_inbound_target,priority:1"`
	NodeId    int `json:"nodeId" gorm:"uniqueIndex:idx_inbound_target,priority:2"`
	// SortOrder keeps the operator's posted order, so the FIRST row is the
	// primary target Inbound.NodeId mirrors and delivery lists targets in
	// a stable, chosen order.
	SortOrder int `json:"sortOrder" gorm:"default:0"`
}

// MieruTrafficState is the last-seen cumulative mita counter pair for one
// (inbound, user) — the delta-fold baseline of the mieru traffic poller
// (web/service/mieru.go). It is a TABLE rather than the in-memory map the
// mtproto scrape keeps because mita's counters are cumulative and persist
// in mita's own metrics dump across daemon restarts: an in-memory baseline
// would re-bill a daemon's whole history on every PANEL restart. Persisted
// per poll, the baseline survives both restarts; a counter that goes
// BACKWARDS (mita's dump was wiped) folds as the new value, the mtproto
// discipline. Purely additive like the tables above it.
type MieruTrafficState struct {
	Id int `json:"id" gorm:"primaryKey;autoIncrement"`
	// NodeId is the server whose mita daemon the counters belong to
	// (0 = this panel's own daemon): since fix section 3 a mieru inbound
	// may run on nodes too, and each server's daemon keeps its OWN
	// cumulative counters, so the baseline is per (node, inbound, user).
	// Pre-section-3 rows are all node 0, which the widened unique index
	// (see migrateDaemonTrafficStateNodes in database/db.go) preserves.
	NodeId    int    `json:"nodeId" gorm:"uniqueIndex:idx_mieru_traffic_state,priority:1;default:0"`
	InboundId int    `json:"inboundId" gorm:"index;uniqueIndex:idx_mieru_traffic_state,priority:2"`
	Email     string `json:"email" gorm:"uniqueIndex:idx_mieru_traffic_state,priority:3"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
}

// TrustTunnelTrafficState is the MieruTrafficState twin for the
// TrustTunnel endpoint: the last-seen cumulative per-user counter pair
// for one (inbound, user), the delta-fold baseline of the trusttunnel
// traffic poller (web/service/trusttunnel.go). The endpoint's counters
// are process-lifetime cumulative, so the same persistence discipline
// applies: an in-memory baseline would re-bill a daemon's whole history
// on every panel restart. Purely additive like the table above it.
type TrustTunnelTrafficState struct {
	Id int `json:"id" gorm:"primaryKey;autoIncrement"`
	// NodeId is the MieruTrafficState twin's node dimension (fix
	// section 3): 0 = this panel's own endpoint daemon, otherwise the
	// node whose endpoint reported the counters.
	NodeId    int    `json:"nodeId" gorm:"uniqueIndex:idx_trusttunnel_traffic_state,priority:1;default:0"`
	InboundId int    `json:"inboundId" gorm:"index;uniqueIndex:idx_trusttunnel_traffic_state,priority:2"`
	Email     string `json:"email" gorm:"uniqueIndex:idx_trusttunnel_traffic_state,priority:3"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
}

// Node is one remote server joined to this panel as a data-plane node (see
// node-plan.md). The node runs ONLY the small vpn-ui-node agent and an Xray
// core: no panel, no accounts DB. This panel stays the single source of truth
// — it renders the node's complete Xray config with the same code that builds
// its own core's config and pushes it to the agent, so render drift between
// panel and node is impossible by construction.
//
// An inbound runs on a node when one of its InboundTarget rows names the
// node's Id (phase 2.1); Inbound.NodeId is only the denormalized first
// target. NodeId 0 is this server, exactly as before nodes existed.
type Node struct {
	Id   int    `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	Name string `json:"name" form:"name"` // operator-facing, e.g. "🇹🇷 Turkey"
	// Host is the node's public host/IP. It is BOTH where the panel reaches the
	// agent API and the address subscription links for this node's inbounds
	// carry (see sub.SubService.resolveInboundAddress).
	Host string `json:"host" form:"host"`
	// AgentPort is the port the node's agent HTTPS API listens on.
	AgentPort int `json:"agentPort" form:"agentPort"`
	// Token is the per-node bearer token the panel presents to the agent. It is
	// stored ENCRYPTED at rest (AES-256-GCM keyed from the panel secret, see
	// web/service/node.go): the panel must be able to SEND the token, so it
	// cannot be hashed the way the agent stores it. json:"-" so the stored
	// ciphertext is never serialized to the UI; the form tag stays because the
	// Add/Edit form posts the PLAIN token in.
	Token string `json:"-" form:"token"`
	// CertFP is the SHA-256 fingerprint of the agent's self-signed certificate,
	// pinned at enrolment. The agent client skips CA verification and checks
	// this fingerprint instead, so a rotated panel secret or an expired
	// self-signed cert does not break the link — only a different cert does.
	CertFP string `json:"certFingerprint" form:"certFingerprint"`
	Enable bool   `json:"enable" form:"enable" gorm:"default:1"`
	// Multiplier is the node's traffic coefficient, 1-100: every byte the
	// agent reports is counted Multiplier times when the traffic job folds
	// it (NodeService.ReconcileNodes scales the fetched counters). 1 counts
	// raw. It composes with the per-inbound traffic multiplier, which the
	// fold applies afterwards from each record's source inbound as usual.
	Multiplier int `json:"multiplier" form:"multiplier" gorm:"default:1"`
	// DataLimit is the node's own traffic quota in bytes: the total volume
	// this node may serve before it stops (0 = unlimited). UsedTraffic is
	// the running total of RAW bytes the node has served, accumulated by
	// the reconciler from the agent's inbound counters — raw, never
	// multiplied: the quota measures what the server really carried, while
	// Multiplier only weights what users are billed. UsedTraffic has NO
	// form tag on purpose (the status-cache lesson): a form bind must never
	// reset it; only the reconciler and the usage-reset endpoint write it.
	DataLimit   int64 `json:"dataLimit" form:"dataLimit" gorm:"default:0"`
	UsedTraffic int64 `json:"usedTraffic" gorm:"default:0"`
	// Note and Tags are the operator's own bookkeeping on the node (the
	// Rebecca node form's note and tags): free text, shown in the node
	// list, never sent to the agent. Tags is one comma-separated string —
	// this panel has no label subsystem for a join table to hang off, and
	// a string keeps add/edit a single field like the rest of the form.
	Note string `json:"note" form:"note"`
	Tags string `json:"tags" form:"tags"`
	// The node's egress proxy: when ProxyEnabled, the rendered config
	// routes every one of the node's inbounds out through this upstream
	// proxy (NodeService.applyNodeProxy). ProxyPass is a credential the
	// panel must be able to SEND (inside the rendered config), so it is
	// stored encrypted exactly like the token and never serialized.
	ProxyEnabled bool   `json:"proxyEnabled" form:"proxyEnabled" gorm:"default:0"`
	ProxyType    string `json:"proxyType" form:"proxyType"`
	ProxyHost    string `json:"proxyHost" form:"proxyHost"`
	ProxyPort    int    `json:"proxyPort" form:"proxyPort" gorm:"default:0"`
	ProxyUser    string `json:"proxyUser" form:"proxyUser"`
	ProxyPass    string `json:"-" form:"proxyPass"`

	// Status cache: written ONLY by the traffic job's node poller
	// (NodeService.ReconcileNodes), never by a form. Deliberately NO form tags
	// (the SortOrder lesson on Inbound): a form bind must never be able to
	// reset live status to zero values on every node edit.
	LastSeen int64  `json:"lastSeen"` // unix seconds of the last successful status poll
	Version  string `json:"version"`  // agent version string from /node/v1/status
	CoreUp   bool   `json:"coreUp"`   // whether the node's Xray core was running at LastSeen
	// Engines is the comma-joined set of auxiliary engines the agent
	// reported at LastSeen ("singbox,mieru,trusttunnel" — fix section 3):
	// the engines whose binaries the node actually carries, which is
	// what gates auxiliary inbound targets at save time. Written ONLY
	// by the poller, like the rest of this block.
	Engines string `json:"engines"`
}

// ApiKey is one personal API key belonging to one panel user (an admin or a
// reseller). A request presenting the key is authenticated AS its owner, so
// every permission, ownership and reseller-scoping check downstream applies
// to the key exactly as it would to the owner's session — the key can never
// exceed its owner.
//
// The plaintext key is shown to the owner EXACTLY ONCE, at creation, and is
// never stored: only its SHA-256 hash is kept, so a database leak hands out
// no usable keys. Prefix is the key's first characters, kept so the owner can
// tell their keys apart in the list without the secret ever coming back.
//
// LastUsedAt carries NO form tag on purpose (the Node.UsedTraffic lesson): it
// is internal bookkeeping written only by ApiKeyService.Authenticate, and a
// form bind must never be able to reset it. Revoked is a one-way switch in
// practice — there is no un-revoke — but it is a plain column rather than a
// delete so the list can show that the key existed and was killed.
type ApiKey struct {
	Id     int    `json:"id" gorm:"primaryKey;autoIncrement"`
	UserId int    `json:"userId" gorm:"index"`
	Name   string `json:"name" form:"name"`
	// KeyHash is the SHA-256 hex of the full plaintext key. json:"-" so the
	// hash never reaches the UI: it is not the key, but there is no reason to
	// hand a verifier for offline guessing to anyone.
	KeyHash string `json:"-" gorm:"uniqueIndex"`
	Prefix  string `json:"prefix"`
	// CreatedAt is unix SECONDS, the admin-facing unit (client expiry is
	// milliseconds and the two must not be mixed).
	CreatedAt int64 `json:"createdAt"`
	// LastUsedAt is unix seconds of the last successful Authenticate, 0 when
	// the key has never been used. NO form tag: see the type comment.
	LastUsedAt int64 `json:"lastUsedAt"`
	Revoked    bool  `json:"revoked" gorm:"default:0"`
}

// OutboundTraffics tracks traffic statistics for Xray outbound connections.
type OutboundTraffics struct {
	Id    int    `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	Tag   string `json:"tag" form:"tag" gorm:"unique"`
	Up    int64  `json:"up" form:"up" gorm:"default:0"`
	Down  int64  `json:"down" form:"down" gorm:"default:0"`
	Total int64  `json:"total" form:"total" gorm:"default:0"`
}

// InboundClientIps stores IP addresses associated with inbound clients for access control.
type InboundClientIps struct {
	Id          int    `json:"id" gorm:"primaryKey;autoIncrement"`
	ClientEmail string `json:"clientEmail" form:"clientEmail" gorm:"unique"`
	Ips         string `json:"ips" form:"ips"`
}

// HistoryOfSeeders tracks which database seeders have been executed to prevent re-running.
type HistoryOfSeeders struct {
	Id         int    `json:"id" gorm:"primaryKey;autoIncrement"`
	SeederName string `json:"seederName"`
}

// GenXrayInboundConfig generates an Xray inbound configuration from the Inbound model.
func (i *Inbound) GenXrayInboundConfig() *xray.InboundConfig {
	listen := i.Listen
	// Default to 0.0.0.0 (all interfaces) when listen is empty
	// This ensures proper dual-stack IPv4/IPv6 binding in systems where bindv6only=0
	if listen == "" {
		listen = "0.0.0.0"
	}
	listen = fmt.Sprintf("\"%v\"", listen)
	return &xray.InboundConfig{
		Listen:         json_util.RawMessage(listen),
		Port:           i.Port,
		Protocol:       string(i.Protocol),
		Settings:       json_util.RawMessage(i.Settings),
		StreamSettings: json_util.RawMessage(i.StreamSettings),
		Tag:            i.Tag,
		Sniffing:       json_util.RawMessage(i.Sniffing),
	}
}

// Setting stores key-value configuration settings for the vpn-ui panel.
type Setting struct {
	Id int `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	// uniqueIndex: settings are a key-value store; without it, two
	// concurrent first-time saves of the same key created duplicate rows
	// and later unordered reads picked a stale one. InitDB dedupes
	// existing duplicates before AutoMigrate creates this index.
	Key   string `json:"key" form:"key" gorm:"uniqueIndex"`
	Value string `json:"value" form:"value"`
}

type CustomGeoResource struct {
	Id            int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Type          string `json:"type" gorm:"not null;uniqueIndex:idx_custom_geo_type_alias;column:geo_type"`
	Alias         string `json:"alias" gorm:"not null;uniqueIndex:idx_custom_geo_type_alias"`
	Url           string `json:"url" gorm:"not null"`
	LocalPath     string `json:"localPath" gorm:"column:local_path"`
	LastUpdatedAt int64  `json:"lastUpdatedAt" gorm:"default:0;column:last_updated_at"`
	LastModified  string `json:"lastModified" gorm:"column:last_modified"`
	CreatedAt     int64  `json:"createdAt" gorm:"autoCreateTime;column:created_at"`
	UpdatedAt     int64  `json:"updatedAt" gorm:"autoUpdateTime;column:updated_at"`
}

// Client represents a client configuration for Xray inbounds with traffic limits and settings.
type Client struct {
	ID         string `json:"id,omitempty"`                 // Unique client identifier
	Security   string `json:"security"`                     // Security method (e.g., "auto", "aes-128-gcm")
	Password   string `json:"password,omitempty"`           // Client password
	Flow       string `json:"flow,omitempty"`               // Flow control (XTLS)
	Auth       string `json:"auth,omitempty"`               // Auth password (Hysteria)
	Email      string `json:"email"`                        // Client email identifier
	LimitIP    int    `json:"limitIp"`                      // IP limit for this client
	TotalGB    int64  `json:"totalGB" form:"totalGB"`       // Total traffic limit in GB
	ExpiryTime int64  `json:"expiryTime" form:"expiryTime"` // Expiration timestamp
	Enable     bool   `json:"enable" form:"enable"`         // Whether the client is enabled
	TgID       int64  `json:"tgId" form:"tgId"`             // Telegram user ID for notifications
	SubID      string `json:"subId" form:"subId"`           // Subscription identifier
	Comment    string `json:"comment" form:"comment"`       // Client comment
	Reset      int    `json:"reset" form:"reset"`           // Reset period in days

	// HostSalt is the client's STABLE per-user salt for host templates
	// (inbound phase 1.2): a host Address/Remark containing "*" has every
	// "*" replaced by this value at delivery time. It is generated once
	// (crypto/rand, short alphanumeric) by the subscription layer the
	// first time a template needs it, persisted here (and mirrored on
	// Account.HostSalt, the cross-inbound anchor), and never regenerated.
	// omitempty so clients that never meet a "*" template grow no bytes.
	HostSalt string `json:"hostSalt,omitempty"`

	// Per-client OVERRIDES of the inbound's speed limit and User Limit. nil means
	// "inherit the inbound", which is what every client written before these existed
	// reads back as; see the matching block on Account, which is where they live.
	//
	// Modelled here for the reason the five blocks below state, and it is not
	// optional: AddInbound re-marshals every posted client through THIS struct, so a
	// field it does not know is silently dropped on the whole-inbound-create path.
	// An operator creating an inbound through the API with a throttled account would
	// get the account, listed and working, at the inbound's rate instead of its own.
	//
	// The IP-limit override needs nothing here: LimitIP above is that field and
	// predates all of this.
	//
	// omitempty so no client that carries no override grows a byte, and so the
	// projection's delete-when-nil (renderClientEntry) round-trips: an absent key and
	// a nil pointer have to render identically or every existing entry would gain
	// three nulls on its next projection.
	SpeedLimitDown    *int `json:"speedLimitDown,omitempty"`
	SpeedLimitUp      *int `json:"speedLimitUp,omitempty"`
	UserLimitOverride *int `json:"userLimitOverride,omitempty"`

	// VpnUsername is the account's VPN login name CARRIED on an entry addressed to
	// some other protocol. It is not what any inbound authenticates on: the login
	// name lives in "id" on the seven protocols that use one, and this key exists so
	// the Clients form can post every credential column of an account to whichever
	// inbound the write happens to be addressed to (see liftCarriedCredentials).
	//
	// Modelled here for the reason the block below states, and for a second one.
	// Being absent from this struct did not only mean AddInbound dropped it: it also
	// meant validateClientIdentities could not SEE it, and that check keys on the
	// addressed inbound's protocol. So a login name posted on a vless-addressed
	// write was validated as a vless uuid (i.e. not at all), lifted onto the account
	// by the accounts sync, and projected onto the account's openvpn membership as
	// its "id" - which openvpn.go turns into a CCD filename, written as root. A
	// value of "../../../../etc/cron.d/x" wrote there. The rules were never weak;
	// the field simply walked past them.
	VpnUsername string `json:"vpnUsername,omitempty"`

	// Shadowsocks per-client cipher. Multi-user shadowsocks lets each account carry
	// its own method, and the inbound-level one is only the default.
	//
	// Here for the same reason as Username, Slot, Secret, Peers and the MTProto block
	// below: AddInbound re-marshals every posted client through THIS struct, so a
	// field missing here is silently dropped no matter what was sent. The symptom was
	// narrow enough to hide: creating a multi-user shadowsocks inbound through the API
	// collapsed every client onto the inbound's cipher, while /addClient and
	// /updateClient (which splice the raw map) kept it, so the same account worked or
	// did not depending on which call created it. omitempty so no other protocol's
	// client JSON grows a byte.
	Method string `json:"method,omitempty"`

	// naive's HTTP Basic username. Empty means "use Email", which is what every naive
	// account created before this field existed relies on: nothing backfills them, so
	// the fallback is the compatibility guarantee, not a convenience.
	//
	// It is deliberately NOT the accounting identity. Email still keys client_traffics,
	// quota, expiry, the speed limit and the IP limit, and the core still hands Email to
	// the dispatcher; only the credential moved. Same trap as the MTProto block below:
	// every client posted to the panel is normalized through THIS struct, so without the
	// field here the UI's username would be silently dropped on the add path and the
	// account would quietly keep authenticating as its email. omitempty so no other
	// protocol's client JSON grows a byte.
	Username string `json:"username,omitempty"`

	// Slot is the account's index into its inbound's address pool: which tunnel
	// address(es) the data plane gives it. It is stored rather than derived from the
	// account's position in clients[], because a position moves. Deleting an account
	// compacted the list and renumbered every account after it, which silently moved
	// live sessions onto other accounts' addresses and, on WireGuard, broke the
	// already-installed client config outright (its Address is written into the file,
	// and the server routes the peer to whatever the panel computes now).
	//
	// A pointer so an absent value is distinguishable from slot 0: rows written before
	// slots existed have none, and every read falls back to the list index for them
	// (see slotOr) until MigrationAccountSlots stamps them. omitempty keeps the client
	// JSON of the protocols that have no address pool byte-identical.
	Slot *int `json:"slot,omitempty" form:"slot"`

	// MTProto Proxy per-account settings. Every client posted to the panel is
	// normalized through THIS struct, so a field missing here is silently dropped no
	// matter what the UI sent: which for mtproto means an account with no secret,
	// filtered out of the generated config, leaving the daemon refusing to start with
	// "No users configured". All are omitempty so no other protocol's client JSON
	// grows a single byte.
	//
	// The mode/domain/cap four moved onto the inbound (mtprotoSettings in
	// web/service/mtproto.go) and nothing in this binary reads them for behaviour any
	// more. They are NOT free to delete, for two separate reasons:
	//
	//   - They are a DOWNGRADE MIRROR, kept current on every pass by
	//     MtprotoService.MirrorInboundSettingsToClients. The previous binary reads the
	//     modes, the domain and the cap only from here, and drops any account whose mode
	//     set is empty, so an operator who rolls back would find every account created
	//     since the upgrade unable to connect with nothing in the log saying why.
	//   - Removing a field from this struct does not just stop it being written, it makes
	//     an OLD export or an old API body fail to round-trip through the add path,
	//     silently dropping keys the operator can still see in their backup file.
	//
	// omitempty stays: these are mtproto-only, and without it every other protocol's
	// client JSON would grow four keys. It does mean an add re-marshalled through this
	// struct drops a mirrored false, which the next mirror pass puts back.
	//
	// The ad tag was NOT part of that move and is live: telemt keys ad tags per user,
	// so each account carries its own.
	Secret        string                `json:"secret,omitempty"`        // 32-hex credential (identity is Email)
	ModeClassic   bool                  `json:"modeClassic,omitempty"`   // downgrade mirror of mtprotoSettings.ModeClassic
	ModeSecure    bool                  `json:"modeSecure,omitempty"`    // downgrade mirror of mtprotoSettings.ModeSecure
	ModeTls       bool                  `json:"modeTls,omitempty"`       // downgrade mirror of mtprotoSettings.ModeTls
	TlsDomain     string                `json:"tlsDomain,omitempty"`     // downgrade mirror of mtprotoSettings.TlsDomain
	AdtagEnable   bool                  `json:"adtagEnable,omitempty"`   // credit sponsored channels to Adtag
	Adtag         string                `json:"adtag,omitempty"`         // 32 hex from @MTProxybot; one tagged account retags the whole inbound
	UserLimit     *int                  `json:"userLimit,omitempty"`     // downgrade mirror of mtprotoSettings.UserLimit
	ExternalProxy []ClientExternalProxy `json:"externalProxy,omitempty"` // alternate link endpoints (links only)

	// GRE per-account peer slots, one entry per peer the account may connect from, sized to
	// the inbound's User Limit. Here for the same reason as the MTProto block above: creating
	// an inbound round-trips every client through THIS struct, so a pinned peer address sent
	// by the UI was silently dropped and the account came up as a dynamic peer instead --
	// wrong device, wrong reverse path, and no error anywhere. Editing an existing inbound
	// never hit it, because that path mutates the settings map in place and keeps keys it does
	// not know. omitempty so no other protocol's client JSON grows a byte.
	//
	// An EMPTY element is meaningful and must survive: it is a deliberately unpinned peer
	// slot, and the array's LENGTH is the slot count.
	Peers []ClientGrePeer `json:"peers,omitempty"`

	// WireGuard (C) / AmneziaWG key material. Same trap as the MTProto and GRE blocks
	// above, and the one that actually bit: creating an inbound round-trips every client
	// through THIS struct, so per-device keypairs posted to /panel/api/inbounds/add were
	// silently dropped. ReconcileKeys then saw an account with no devices, rebuilt device
	// 0 from the legacy PrivKey mirror and MINTED FRESH KEYS for devices 2..K, so every
	// config already handed out for those devices stopped authenticating with no error
	// anywhere. Editing an existing inbound never hit it, because that path mutates the
	// settings map in place and keeps keys it does not know about.
	//
	// The legacy single-keypair trio is here for the same reason: it is what deviceList()
	// reads for accounts written before per-device keys existed, and ReconcileKeys keeps
	// it mirroring device 0. All omitempty so no other protocol's client JSON grows a byte.
	PrivKey string         `json:"privKey,omitempty"`
	PubKey  string         `json:"pubKey,omitempty"`
	Psk     string         `json:"psk,omitempty"`
	Devices []ClientDevice `json:"devices,omitempty"`

	// Addresses is the tunnel address of each device slot, "10.10.0.4/32" and so on,
	// used by the Xray-native `wireguard` inbound: one entry per entry in Devices,
	// same index.
	//
	// Stored rather than derived from the client's position, and that is the whole
	// point of it. An Xray wireguard peer is authorised by its allowedIPs, and the
	// address is also written into the .conf the customer installs, so deriving it
	// from a list index would silently re-address every account after any deletion
	// and every one of their installed configs would stop passing traffic. Present
	// here for the same reason the four blocks above are: creating an inbound
	// round-trips every client through THIS struct, so a field it does not model is
	// dropped without a word. omitempty, so no other protocol's client JSON grows.
	Addresses []string `json:"addresses,omitempty"`

	// ShadowTLS per-client password: the credential the client's
	// shadowtls OUTBOUND presents and the sidecar's shadowtls inbound
	// matches per user. Distinct from Password, which on a shadowtls
	// entry is the SHADOWSOCKS password the detour inbound checks —
	// the two are independent secrets and a client needs both. Snell
	// per-client userkey: the multi-user key the sidecar's snell
	// inbound matches (on top of the inbound's shared PSK, which is
	// what plain-PSK clients present). Both are modelled here for the
	// same reason as every block above: AddInbound re-marshals posted
	// clients through this struct, so a field missing here is silently
	// dropped on the create path. omitempty so no other protocol's
	// client JSON grows a byte.
	ShadowTlsPassword string `json:"shadowTlsPassword,omitempty"`
	SnellUserkey      string `json:"snellUserkey,omitempty"`

	CreatedAt int64 `json:"created_at,omitempty"` // Creation timestamp
	UpdatedAt int64 `json:"updated_at,omitempty"` // Last update timestamp
}

// ClientDevice is one wg-c/awg device slot: its own keypair (and optional preshared
// key) and, from its index, its own /32 out of the account's block. The JSON tags MUST
// match the service-side wgcDevice/awgDevice, or normalizing a client through Client
// silently rewrites the key material the data plane loads into the interface.
//
// No omitempty inside the entry: the array's own LENGTH is the device-slot count, and a
// slot whose keys have not been minted yet is a real, meaningful element.
type ClientDevice struct {
	PrivKey string `json:"privKey"`
	PubKey  string `json:"pubKey"`
	Psk     string `json:"psk"`
}

// ClientGrePeer is one GRE peer slot. The JSON tags MUST match the service-side grePeer, or
// normalizing a client through Client silently rewrites what the data plane reads.
type ClientGrePeer struct {
	PeerIp string `json:"peerIp,omitempty"`
	Remark string `json:"remark,omitempty"`
}

// Account is one sellable identity, usable across SEVERAL inbounds of different
// protocols with ONE quota, ONE expiry and ONE subscription. Membership of an
// inbound is a separate row (AccountInbound).
//
// This table sits ABOVE the existing settings JSON rather than replacing it.
// Inbound.Settings keeps its clients[] array and is maintained as a PROJECTION of
// the account onto each member inbound (see web/service/accountproject.go). That is
// what leaves RADIUS, the slot allocator, every daemon config writer and
// GetXrayConfig working unchanged: all of them parse settings.clients, and none of
// them need to learn a new source of truth.
//
// Email stays the global account identity, exactly as before: it is the unique key
// of client_traffics, the name RADIUS authenticates, and the selector the
// per-account routing rules are built from. One email, one traffic row, one quota,
// now spread over N inbounds instead of forcing N separate accounts.
type Account struct {
	Id int `json:"id" gorm:"primaryKey;autoIncrement"`

	// Email is the identity, and is matched case-insensitively after trimming (see
	// AccountKey). uniqueIndex here mirrors xray.ClientTraffic.Email's own unique
	// constraint; relaxing either was rejected twice before (see
	// multi-inbound-client-plan.md section 8b).
	Email string `json:"email" gorm:"uniqueIndex;not null"`

	// SubID is the subscription key, and is now INDEXED. It was previously free
	// text with no index, so a typo silently merged an account into someone else's
	// subscription. ValidateClientSubID rejects that at the write path.
	SubID string `json:"subId" gorm:"index;column:sub_id"`

	// Credentials are per FIELD, not per inbound: one uuid serves every vmess/vless
	// membership, one password every trojan membership. The projection picks the
	// field its member inbound's protocol keys on (see ClientIdentityKey).
	//
	// This split is REQUIRED here and is not cosmetic: Client.ID is overloaded in
	// the legacy shape, holding a UUID for vmess/vless, a login name for the
	// credential VPNs and ssh, and the email itself for wg-c/awg/mtproto. Storing
	// one "id" column would make it impossible to say which of those an account
	// holds without knowing the protocol it is being rendered for.
	UUID        string `json:"uuid" gorm:"column:uuid"`                // vmess / vless / tuic
	VpnUsername string `json:"vpnUsername" gorm:"column:vpn_username"` // l2tp/pptp/openvpn/openconnect/sstp/ikev2/ssh login
	Password    string `json:"password" gorm:"column:password"`        // trojan/shadowsocks/anytls + every credential VPN
	Auth        string `json:"auth" gorm:"column:auth"`                // hysteria
	Security    string `json:"security" gorm:"column:security"`        // vmess
	Secret      string `json:"secret" gorm:"column:secret"`            // mtproto
	NaiveUser   string `json:"naiveUser" gorm:"column:naive_username"` // naive HTTP Basic username; empty means "use Email"

	// Quota and lifecycle: the entire point of the table. One set of these per
	// account, however many inbounds it is on.
	TotalGB    int64 `json:"totalGB" gorm:"column:total_gb"`
	ExpiryTime int64 `json:"expiryTime" gorm:"column:expiry_time"`
	// NO gorm default, deliberately. `default:1` makes GORM treat Go's false as
	// "unset" and write 1 instead, so a DISABLED client migrated to an ENABLED
	// account. The projection then rendered enable:true over the stored false, the
	// round-trip verification caught the difference, and the ENTIRE migration
	// rolled back. That would have hit most real panels: exceeding a quota
	// disables an account automatically, so a disabled client is the norm and not
	// an edge case.
	//
	// The default buys nothing here. This table is new, so there are no legacy
	// rows to backfill, and every writer sets the field explicitly.
	Enable  bool   `json:"enable"`
	Reset   int    `json:"reset" gorm:"default:0"`
	LimitIP int    `json:"limitIp" gorm:"column:limit_ip"`
	TgID    int64  `json:"tgId" gorm:"column:tg_id"`
	Comment string `json:"comment"`

	// HostSalt mirrors Client.HostSalt (inbound phase 1.2): the account is
	// the ONE identity across inbounds, so its column is the anchor the
	// subscription layer reads first and writes when it mints a salt; the
	// per-inbound client entry carries a copy so the value also survives
	// on unmigrated panels. Empty until a "*" host template needs it.
	HostSalt string `json:"hostSalt" gorm:"column:host_salt"`

	// Per-account OVERRIDES of the three limits an inbound sets for everyone on it.
	// nil means "inherit whatever the inbound says", which is what every row written
	// before these columns existed reads back as, and what clearing the box in the
	// client form writes.
	//
	// Pointers rather than ints, and the distinction is the whole feature. LimitIP
	// above is a plain int and so cannot tell "never set" from "explicitly 0", which
	// is why resolveIPLimit has to read a client-level 0 as "inherit" and can never
	// offer a per-account "force unlimited". These three are not stuck with that: 0
	// is a real value here (unlimited for the rates), and absent is a different one.
	//
	// NO gorm default on any of them, deliberately, for the same reason Enable above
	// carries none: GORM treats Go's zero value as "unset" and writes the default
	// over it, so `default:0` on a nullable column would turn an explicit "unlimited"
	// back into "inherit" on every save. A nullable column needs no default anyway -
	// AutoMigrate adds it and every pre-existing row reads NULL, which is exactly the
	// value that means inherit.
	//
	// The rates are KB/s, the same unit the inbound columns and the UI use;
	// speedlimit.go converts once (kbpsToBps). 0 in a direction is unlimited THERE,
	// which for an account on an otherwise limited inbound is a genuine per-account
	// exemption and not a way of saying "inherit".
	SpeedLimitDown *int `json:"speedLimitDown" gorm:"column:speed_limit_down"`
	SpeedLimitUp   *int `json:"speedLimitUp" gorm:"column:speed_limit_up"`

	// UserLimitOverride is the account's own device cap, and it may only LOWER the
	// inbound's User Limit K. Never raise it: an account's tunnel addresses are laid
	// out on a UNIFORM STRIDE of K (vpnAccountBlock), so a bigger block for one
	// account runs straight into the next account's addresses and two customers
	// silently share a tunnel IP, with no error anywhere. resolveUserLimitOverride
	// enforces the clamp on READ, so a value that arrives by API cannot raise it
	// either.
	//
	// Named apart from the "userLimit" the client JSON already carries: that key is
	// MTProto's downgrade mirror of the INBOUND's cap, rewritten by
	// MirrorInboundSettingsToClients on every sweep and read back as the inbound's
	// own policy, so reusing it would both be reverted within seconds and corrupt
	// the inbound's cap on the way.
	UserLimitOverride *int `json:"userLimitOverride" gorm:"column:user_limit_override"`

	CreatedAt int64 `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt int64 `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

// TableName pins the table name so it does not collide with anything GORM would
// infer, and so a future rename of the Go type cannot silently orphan live data.
func (Account) TableName() string { return "accounts" }

// AccountInbound is ONE membership: this account is served on this inbound.
// Composite primary key, so the same pair cannot be inserted twice.
type AccountInbound struct {
	AccountId int `json:"accountId" gorm:"primaryKey;column:account_id;index"`
	InboundId int `json:"inboundId" gorm:"primaryKey;column:inbound_id;index"`

	// Slot is per MEMBERSHIP and never per account. It is defined as "the account's
	// index into THIS inbound's address pool", and one email on N pool inbounds
	// legitimately consumes N slots at N different addresses. A pointer for the same
	// reason as Client.Slot: absent must stay distinguishable from slot 0, because
	// rows predating slots fall back to their list index.
	Slot *int `json:"slot" gorm:"column:slot"`

	// Flow is a per-membership override (vless only). v3 calls it FlowOverride.
	// Empty means "whatever the account/protocol default is".
	Flow string `json:"flow" gorm:"column:flow"`

	// Enable is "is this account served on THIS inbound", which is a different
	// question from Account.Enable ("is this account live at all"). The projection
	// renders the AND of the two, so an account switched off here stops being served
	// on this inbound and keeps working on every other one.
	//
	// This column is what makes the Clients page's per-inbound switch honest. It used
	// to write Account.Enable, which is panel-wide: RADIUS reads it through
	// client_traffics (radius.go:769) and so does the rbridge sweep (radius.go:701),
	// so a switch documented as "takes the account off ONE inbound and leaves the rest
	// serving it" took the customer off ALL of them, while the other memberships'
	// stored entries were left reading enable:true so the page showed them as fine.
	//
	// A POINTER for the same reason Slot is one: every row that predates this column
	// is NULL, and NULL has to mean "served", not "switched off". A plain bool with
	// `default:true` is the trap that already cost this table one whole migration:
	// GORM treats Go's false as unset and writes the default over it, so a membership
	// the operator disabled would come back enabled on the next save.
	Enable *bool `json:"enable" gorm:"column:enable"`

	// Extra is the VERBATIM client entry this membership was migrated from, minus
	// nothing: the whole original JSON object. The projection starts from it and
	// overlays only the keys the account layer owns, so any field neither Account
	// nor this struct models survives untouched.
	//
	// This is load-bearing, not an optimization. wg-c and awg mint a keypair PER
	// DEVICE and store them as clients[].devices[]; GRE stores pinned peer slots as
	// clients[].peers[]. model.Client does not model devices at all. A projection
	// that rebuilt the entry from modelled fields alone would therefore silently
	// destroy every WireGuard keypair on the first write, invalidating every
	// already-installed client config on the box. Keeping the original object and
	// overlaying onto it makes that class of loss impossible, including for
	// protocol fields added after this code was written.
	Extra string `json:"-" gorm:"column:extra"`

	// Up/Down/AllTime are this membership's SHARE of the account's usage: the bytes
	// that entered through THIS inbound. They are a breakdown, never the truth.
	//
	// client_traffics stays the authoritative counter and is written exactly as it
	// was: it is the row RADIUS, the rbridge sink, the depletion sweep and every
	// daemon read, and quota enforcement must not move onto a column added here.
	// These are written alongside it from the same deltas, so they SUM TO IT, minus
	// whatever could not be attributed. Never sum them to answer "how much has this
	// account used".
	//
	// The gap is real and is not a bug: a collected record with no source inbound
	// (every Xray-native protocol, whose counter is named "user>>><email>>>>traffic"
	// with no inbound component) reaches the account total and is deliberately left
	// out of the breakdown rather than attributed to a guess. See attachClientStats
	// for how the remainder is shown.
	//
	// Up/Down are BILLED bytes (multiplier applied) and AllTime is RAW, matching
	// client_traffics column for column, so the two can be compared directly.
	Up      int64 `json:"up" gorm:"column:up;default:0"`
	Down    int64 `json:"down" gorm:"column:down;default:0"`
	AllTime int64 `json:"allTime" gorm:"column:all_time;default:0"`

	CreatedAt int64 `json:"createdAt" gorm:"autoCreateTime:milli"`
}

// TableName pins the table name. See Account.TableName.
func (AccountInbound) TableName() string { return "account_inbounds" }
