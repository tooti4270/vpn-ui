# Reseller Sales-Bot API

The official contract for driving a **reseller account** from an external
sales bot (a Telegram bot, a shop backend, a script). A bot authenticates with
a reseller's personal API key and can read the reseller's wallet, create and
top up customer accounts, read one account's status (with its subscription
link), and read the reseller's usage report.

Base path: **`/panel/api/bot/v1`** (appended to the panel's base path, e.g.
`https://panel.example.com/panel/api/bot/v1`).

The bot API is a *transport over the panel's own services*, not a parallel
implementation. Creating a client through the bot runs the exact code path
the panel's Add Client form runs: the same wallet charge (Quote/reserve), the
same per-reseller caps, account templates, per-inbound balance silos,
speed/IP ceilings and expiry rules apply, and a refusal charges nothing. If
the panel would refuse it, the bot API refuses it too — with a machine code
(see the error table).

## Authentication

Every request carries a **personal API key** belonging to the reseller.

Creating a key (one time, in the panel):

1. Log in to the panel as the reseller.
2. Open the **API Keys** section and create a key, giving it a name (e.g.
   `sales-bot`).
3. Copy the plaintext key — it is shown **exactly once**. Keys look like
   `vk_…`. Only a hash of the key is stored.

Send the key on every request, in either header form:

```
Authorization: Bearer vk_xxxxxxxxxxxx
```

or

```
X-Api-Key: vk_xxxxxxxxxxxx
```

Rules that follow from how keys work:

- **A key is its owner.** The key inherits the owner's role, permission
  profile and inbound assignments exactly. A reseller's key can never exceed
  the reseller: it cannot touch inbounds that were never assigned to the
  reseller, accounts the reseller did not create, or any admin function.
- **Revocation is instant.** Revoking the key in the panel (or disabling the
  owner's account) makes the very next request fail with `401 UNAUTHORIZED`.
- Session cookies also work (the endpoints sit behind the panel's normal API
  auth), but bots should use keys.
- All endpoints are **reseller-only**. A key whose owner has no reseller
  wallet (for example an admin's key) gets `404 WALLET_NOT_FOUND`.

## Envelope

Every response — success or failure — is one JSON envelope:

```json
{ "success": true,  "data": { "...": "..." } }
```

```json
{ "success": false, "error": { "code": "MACHINE_CODE", "message": "human text" } }
```

Branch on `error.code`, never on `message` (the message is for humans and may
be reworded). HTTP status codes are consistent:

| Status | Meaning |
|---|---|
| 200 | OK (reads, topup) |
| 201 | Created (POST /clients) |
| 400 | `VALIDATION` — the request itself is malformed |
| 401 | `UNAUTHORIZED` — no key, an unknown/revoked key, or a disabled owner |
| 403 | `FORBIDDEN`, `RESELLER_EXPIRED` — authenticated, but not allowed |
| 404 | `NOT_FOUND`, `WALLET_NOT_FOUND` — does not exist *for this caller* |
| 409 | `EMAIL_TAKEN` — the email already belongs to another account |
| 422 | Business refusal (balance, caps, templates — see the table) |
| 500 | `INTERNAL` — panel-side failure; details are logged, never leaked |

Anti-enumeration: an account or inbound that belongs to someone else answers
`404 NOT_FOUND`, byte-identical to one that does not exist.

## Endpoints

### GET /balance

The caller's wallet: allowance / spent / available in bytes and GB, the
unlimited flag, and the per-inbound silo breakdown when the reseller has
silos (an empty array otherwise). Money fields appear when the reseller's
pricing layer is on.

```bash
curl https://panel.example.com/panel/api/bot/v1/balance \
  -H "Authorization: Bearer vk_xxxxxxxxxxxx"
```

```json
{
  "success": true,
  "data": {
    "unlimited": false,
    "allowanceBytes": 107374182400,
    "spentBytes": 10737418240,
    "availableBytes": 96636764160,
    "allowanceGB": 100,
    "spentGB": 10,
    "availableGB": 90,
    "silos": [],
    "pricingEnabled": false,
    "pricePerGb": 0,
    "currencyLabel": ""
  }
}
```

### POST /clients

Create a customer account for the caller on one of the caller's assigned
inbounds. The wallet is charged the account's full quota, exactly as a panel
create charges it.

Request body (JSON):

| Field | Type | Notes |
|---|---|---|
| `inboundId` | int | **Required.** One of the reseller's assigned inbounds; anything else is `NOT_FOUND`. |
| `email` | string | **Required.** The account's panel-wide unique email/username. |
| `totalGB` | number | Quota in **gigabytes** (fractions allowed, e.g. `2.5`). Required unless `totalBytes` or `templateId` is given. |
| `totalBytes` | int | Quota in raw bytes; wins over `totalGB` when both are sent. |
| `expireDays` | int | Lifetime in days from now. |
| `expiryTime` | int | Absolute expiry, **unix milliseconds** (the panel's convention); wins over `expireDays`. Omit both for no expiry — but note a reseller with a days-per-GB rule gets the derived expiry regardless, exactly as in the panel. |
| `templateId` | int | Optional account template. The template's volume/duration replace `totalGB`/`expireDays`, as in the panel. Template-only resellers must send one. |
| `comment` | string | Optional note stored on the account. |
| `limitIp` | int | Optional IP limit (the panel's `limitIp` field); subject to the reseller's IP cap. |
| `speedLimitDown` / `speedLimitUp` | int | Optional per-account speed overrides in KB/s; subject to the reseller's speed cap. |
| `flow` | string | Optional VLESS flow. |

The protocol credential (uuid / password / auth / …) is minted server-side
per the inbound's protocol, and a fresh `subId` is generated — the response's
subscription link works immediately.

```bash
curl -X POST https://panel.example.com/panel/api/bot/v1/clients \
  -H "Authorization: Bearer vk_xxxxxxxxxxxx" \
  -H "Content-Type: application/json" \
  -d '{"inboundId": 3, "email": "customer-42", "totalGB": 10, "expireDays": 30}'
```

```json
{
  "success": true,
  "data": {
    "email": "customer-42",
    "inboundId": 3,
    "enabled": true,
    "unlimited": false,
    "totalBytes": 10737418240,
    "usedBytes": 0,
    "remainingBytes": 10737418240,
    "allTimeBytes": 0,
    "expiryTime": 1799999999000,
    "subId": "a1b2c3d4e5f6g7h8",
    "subscriptionLink": "https://sub.example.com/sub/a1b2c3d4e5f6g7h8",
    "online": false,
    "lastOnline": 0,
    "comment": "",
    "limitIp": 0
  }
}
```

(`expiryTime` above is illustrative.) The `subscriptionLink` is built the
same way the panel builds it — including the owning reseller's subscription
domain (SubDomain branding) when one is set, so a branded reseller's
customers receive links on the reseller's own domain automatically.

### POST /clients/:email/topup

Add traffic and/or time to one of the caller's own accounts, through the
panel's real update path: the added traffic is priced against the wallet
(min-add, max-create and silo rules apply), and the charge lands only if the
update lands.

Request body (JSON) — at least one field must be present and positive:

| Field | Type | Notes |
|---|---|---|
| `addGB` | number | Traffic to add, in gigabytes (fractions allowed). |
| `addBytes` | int | Traffic to add, in raw bytes; wins over `addGB`. |
| `extendDays` | int | Days to extend. An expired account restarts from now; a no-expiry account gains a deadline `extendDays` from now; a delayed-start account's delay grows. Extending days alone is not charged (days are not the wallet's currency — unless the reseller has a days-per-GB rule, in which case the panel's forced-expiry rule decides the deadline). |

Negative amounts are `VALIDATION`: a topup cannot deduct. (A deduct is a
refund-priced panel edit and is deliberately not part of this contract.)

```bash
curl -X POST https://panel.example.com/panel/api/bot/v1/clients/customer-42/topup \
  -H "Authorization: Bearer vk_xxxxxxxxxxxx" \
  -H "Content-Type: application/json" \
  -d '{"addGB": 5, "extendDays": 30}'
```

Response: `200` with the account's new status object (same shape as
`GET /clients/:email` below).

### GET /clients/:email

One account's status. Owner-scoped: an account the caller did not create is
`404 NOT_FOUND`, indistinguishable from a nonexistent one.

```bash
curl https://panel.example.com/panel/api/bot/v1/clients/customer-42 \
  -H "Authorization: Bearer vk_xxxxxxxxxxxx"
```

```json
{
  "success": true,
  "data": {
    "email": "customer-42",
    "inboundId": 3,
    "enabled": true,
    "unlimited": false,
    "totalBytes": 16106127360,
    "usedBytes": 1073741824,
    "remainingBytes": 15032385536,
    "allTimeBytes": 1073741824,
    "expiryTime": 1799999999000,
    "subId": "a1b2c3d4e5f6g7h8",
    "subscriptionLink": "https://sub.example.com/sub/a1b2c3d4e5f6g7h8",
    "online": false,
    "lastOnline": 1799900000000,
    "comment": "",
    "limitIp": 0
  }
}
```

`usedBytes` is up+down since the last traffic reset; `allTimeBytes` is the
lifetime figure the wallet's refund arithmetic uses. `online` reflects the
core's current online list; `lastOnline` is unix milliseconds (0 = never).

### GET /usage

The caller's usage report — the same data as the panel's reseller usage
report (phase 1.6): lifetime totals, a per-inbound breakdown, and the recent
daily series.

```bash
curl https://panel.example.com/panel/api/bot/v1/usage \
  -H "Authorization: Bearer vk_xxxxxxxxxxxx"
```

```json
{
  "success": true,
  "data": {
    "resellerUserId": 7,
    "username": "sara",
    "totalUp": 536870912,
    "totalDown": 536870912,
    "totalAllTime": 1073741824,
    "clientCount": 12,
    "perInbound": [
      { "inboundId": 3, "remark": "NL-1", "protocol": "vless", "port": 443,
        "clients": 12, "up": 536870912, "down": 536870912,
        "allTime": 1073741824, "shared": false }
    ],
    "daily": [
      { "day": 1799800000, "allTimeBytes": 1000000000, "usedBytes": 73741824 }
    ],
    "hasDaily": true
  }
}
```

`daily[].usedBytes` is that day's usage (the day-over-day difference of the
cumulative snapshots); it is `-1` on the first day ever recorded, where no
previous figure exists. `hasDaily` is false until the first snapshot has
been written.

## Error codes

| Code | HTTP | Meaning |
|---|---|---|
| `UNAUTHORIZED` | 401 | No key presented, or the key is unknown, revoked, or its owner is disabled. |
| `VALIDATION` | 400 | Malformed JSON, a missing required field, or a negative amount. |
| `FORBIDDEN` | 403 | The owner's permission profile does not allow this operation, or the named resource (e.g. a template) is not assigned to the caller. |
| `RESELLER_EXPIRED` | 403 | The reseller account itself has expired; an admin must extend it before anything can be sold. |
| `NOT_FOUND` | 404 | The client/inbound does not exist **for this caller** (another reseller's accounts and unassigned inbounds answer exactly this). |
| `WALLET_NOT_FOUND` | 404 | The key's owner has no reseller wallet (e.g. an admin key). |
| `EMAIL_TAKEN` | 409 | The email already belongs to another account; emails are unique panel-wide. |
| `INSUFFICIENT_BALANCE` | 422 | The wallet (or the account's silo) cannot pay for this; the message names the shortfall. |
| `MAX_CLIENTS` | 422 | The reseller already holds the maximum number of active accounts. |
| `MAX_CREATE_GB` | 422 | The requested quota exceeds the reseller's per-account creation cap. |
| `BELOW_MIN_CREATE` | 422 | The requested quota is under the reseller's minimum creation size. |
| `BELOW_MIN_ADD` | 422 | The topup is under the reseller's minimum add size. |
| `UNLIMITED_ACCOUNT` | 422 | A limited wallet cannot create an unlimited-traffic account. |
| `INVALID_QUOTA` | 422 | The quota is not a value an account can hold. |
| `SPEED_OVER_CAP` | 422 | The requested speed override exceeds the reseller's speed cap (an explicit unlimited speed counts as exceeding it). |
| `IP_OVER_CAP` | 422 | The requested IP limit exceeds the reseller's IP cap. |
| `TEMPLATE_REQUIRED` | 422 | This reseller must create accounts from an assigned template. |
| `TEMPLATE_INBOUND` | 422 | The template cannot be sold on the requested inbound. |
| `INTERNAL` | 500 | Panel-side failure. The response leaks no internals; retry later or contact the admin. |

## Notes for bot authors

- **Nothing here bypasses a panel rule.** Caps (max clients, min/max create,
  min add), templates, per-inbound silos and their coefficients, speed/IP
  ceilings, the reseller expiry cutoff and the low-level duplicate-email rule
  all apply identically, because the bot endpoints call the panel's own
  create/update services. A refused operation never moves the balance.
- **Charges are reservation-based**, like the panel's: the wallet is charged
  when the account is created/topped up, and the charge is rolled back if
  the write itself fails. What you see in `GET /balance` after a call is the
  settled figure.
- **Traffic is counted in bytes** everywhere except the two request fields
  whose names say GB (`totalGB`, `addGB`), which are gigabytes and may be
  fractional; the byte-exact alternatives (`totalBytes`, `addBytes`) win
  when both are sent.
- **Expiry is unix milliseconds** (`expiryTime`), matching the panel's
  client model; `0` means no expiry.
- Keys should be treated as the reseller's password: store them server-side,
  never ship them in a client app, and rotate by creating a new key and
  revoking the old one (revocation takes effect on the next request).
