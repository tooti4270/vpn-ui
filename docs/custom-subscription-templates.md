# Custom Subscription Page Templates

The panel can render your users' subscription pages from your own custom HTML
templates instead of the built-in page.

## How to use a custom template

1. Create a folder anywhere on the server and put an `index.html` (or
   `sub.html`) inside it — see below. If both exist, `sub.html` is used.
2. Go to the panel settings.
3. Under **Settings → Subscription (Formats) → Custom Subscription Page
   Template**, enter the **absolute path** to that folder
   (e.g. `/etc/vpn-ui/sub_templates/my-theme/`).
4. Save the settings.

> **Note:** The panel does not ship any templates by default. Leave the field
> empty to use the default built-in page.

Theme edits are picked up automatically — the panel re-reads the file when it
changes, so you do not need to restart anything after editing your template.

**Fallback guarantee:** if the folder is missing, contains no usable template,
or the template fails to parse or render, the panel logs the problem and
serves the built-in page instead. A broken theme can never break a
subscription.

## Creating a template

A custom template is a single HTML file named `index.html` or `sub.html`,
rendered with Go's standard `html/template`. Per-reseller subscription
branding (a reseller's own title and support link) is applied to the data
before rendering, so a theme that prints `{{ .subTitle }}` /
`{{ .supportUrl }}` shows each reseller's brand automatically.

### Available variables

The following variables are injected into the template context
(`{{ .variable }}`):

- `{{ .sId }}`: Subscription ID.
- `{{ .enabled }}`: Whether the subscription's client is enabled on any of
  its serving inbounds (boolean).
- `{{ .isOnline }}`: Whether the subscription's client has a live connection
  right now (boolean), from the panel's online-client tracking at render time.
- `{{ .download }}`: Formatted download traffic (e.g. "2.5 GB").
- `{{ .upload }}`: Formatted upload traffic.
- `{{ .total }}`: Formatted total traffic limit.
- `{{ .used }}`: Formatted used traffic (download + upload).
- `{{ .remained }}`: Formatted remaining traffic.
- `{{ .expire }}`: Expiration time as an int64 Unix timestamp in **seconds**
  (`0` means never). Multiply by 1000 for a JavaScript `Date`.
- `{{ .lastOnline }}`: Last online time as an int64 Unix timestamp in
  **milliseconds** (`0` means never seen).
- `{{ .downloadByte }}`: Download traffic in exact bytes (int64).
- `{{ .uploadByte }}`: Upload traffic in exact bytes (int64).
- `{{ .totalByte }}`: Total traffic limit in exact bytes (int64).
- `{{ .subUrl }}`: The URL of the subscription page.
- `{{ .subJsonUrl }}`: The URL for the JSON configuration of the subscription
  (empty when the JSON endpoint is disabled).
- `{{ .subClashUrl }}`: The URL for the Clash/Mihomo configuration (empty
  when the Clash endpoint is disabled).
- `{{ .subTitle }}`: The subscription title — the owning reseller's title for
  reseller accounts. Empty for house accounts (the panel's global Subscription
  Title is a client-app profile title and does not appear on this page; the
  built-in page falls back to a generic heading, and a theme can do the
  same).
- `{{ .supportUrl }}`: The support link shown to this subscriber — the owning
  reseller's support URL when set, otherwise the panel's Support URL.
- `{{ .subSupportUrl }}`: Alias of `{{ .supportUrl }}` (the name themes
  written for 3x-ui use).
- `{{ .links }}`: A list (slice) of string configurations (VMess, VLESS, etc.
  URLs). Loop through them with `{{ range .links }} ... {{ end }}`.
- `{{ .result }}`: The same list as `{{ .links }}` (this panel's native name).
- `{{ .emails }}`: A list of client emails, parallel to `links` — the email
  at index _i_ owns the link at index _i_. Every link of one subscription
  belongs to the same account, so the account email repeats per link.
- `{{ .linkRemarks }}`: A list of display remarks, parallel to `links` —
  each link's `#fragment`, URL-decoded.
- `{{ .announce }}`: The announcement text configured in the panel
  (Subscription → Announce). May be empty.
- `{{ .subUpdates }}`: The profile-update interval in hours (number).
- `{{ .subFormat }}`: The format of this page — always `"raw"` for the links
  page.
- `{{ .datepicker }}`: Current calendar format used by the panel
  (e.g. "gregorian" or "jalali").

### Minimal example

```html
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>{{ .subTitle }}</title></head>
<body>
  <h1>{{ .subTitle }}</h1>
  <p>Used {{ .used }} of {{ .total }} — {{ .remained }} remaining.</p>
  {{ if .supportUrl }}<p><a href="{{ .supportUrl }}">Contact support</a></p>{{ end }}
  <ul>
    {{ range .links }}<li><code>{{ . }}</code></li>{{ end }}
  </ul>
</body>
</html>
```

## Live status JSON (`?format=info`)

Every subscription URL also answers `GET <sub URL>?format=info` with the same
view model as JSON — minus `links`/`result`, and with `emails` deduplicated —
so a template can poll it and update usage or online status live without
reloading the page:

```json
{
  "sId": "…",
  "enabled": true,
  "isOnline": true,
  "used": "1.2 GB",
  "remained": "8.8 GB",
  "expire": 0,
  "lastOnline": 1735680000000,
  "…": "…"
}
```

Example polling snippet for a template:

```html
<span id="status"></span>
<script>
  async function refreshStatus() {
    const res = await fetch(window.location.pathname + '?format=info');
    if (!res.ok) return;
    const info = await res.json();
    document.getElementById('status').textContent = info.isOnline ? 'Online' : 'Offline';
  }
  refreshStatus();
  setInterval(refreshStatus, 10000);
</script>
```
