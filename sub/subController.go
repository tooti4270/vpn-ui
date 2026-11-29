package sub

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// SUBController handles HTTP requests for subscription links and JSON configurations.
type SUBController struct {
	subTitle         string
	subSupportUrl    string
	subProfileUrl    string
	subAnnounce      string
	subEnableRouting bool
	subRoutingRules  string
	subPath          string
	subJsonPath      string
	subClashPath     string
	subSingboxPath   string
	jsonEnabled      bool
	clashEnabled     bool
	singboxEnabled   bool
	subEncrypt       bool
	updateInterval   string
	subThemeDir      string

	themeLoader     subThemeLoader
	subService        *SubService
	subJsonService    *SubJsonService
	subClashService   *SubClashService
	subSingboxService *SubSingboxService
}

// NewSUBController creates a new subscription controller with the given configuration.
func NewSUBController(
	g *gin.RouterGroup,
	subPath string,
	jsonPath string,
	clashPath string,
	singboxPath string,
	jsonEnabled bool,
	clashEnabled bool,
	singboxEnabled bool,
	encrypt bool,
	showInfo bool,
	rModel string,
	update string,
	jsonFragment string,
	jsonNoise string,
	jsonMux string,
	jsonRules string,
	subTitle string,
	subSupportUrl string,
	subProfileUrl string,
	subAnnounce string,
	subEnableRouting bool,
	subRoutingRules string,
	subThemeDir string,
) *SUBController {
	sub := NewSubService(showInfo, rModel)
	a := &SUBController{
		subTitle:         subTitle,
		subSupportUrl:    subSupportUrl,
		subProfileUrl:    subProfileUrl,
		subAnnounce:      subAnnounce,
		subEnableRouting: subEnableRouting,
		subRoutingRules:  subRoutingRules,
		subPath:          subPath,
		subJsonPath:      jsonPath,
		subClashPath:     clashPath,
		subSingboxPath:   singboxPath,
		jsonEnabled:      jsonEnabled,
		clashEnabled:     clashEnabled,
		singboxEnabled:   singboxEnabled,
		subEncrypt:       encrypt,
		updateInterval:   update,
		subThemeDir:      subThemeDir,

		subService:        sub,
		subJsonService:    NewSubJsonService(jsonFragment, jsonNoise, jsonMux, jsonRules, sub),
		subClashService:   NewSubClashService(sub),
		subSingboxService: NewSubSingboxService(sub),
	}
	a.initRouter(g)
	return a
}

// initRouter registers HTTP routes for subscription links and JSON endpoints
// on the provided router group.
func (a *SUBController) initRouter(g *gin.RouterGroup) {
	gLink := g.Group(a.subPath)
	gLink.GET(":subid", a.subs)
	// Client config downloads offered by the subscriber page (OpenVPN .ovpn, wg-c/awg
	// .conf). Under the raw sub path so it inherits the same host, port and base path,
	// and so the subId stays the only credential involved.
	gLink.GET(":subid/configs/:key", a.subConfig)
	if a.jsonEnabled {
		gJson := g.Group(a.subJsonPath)
		gJson.GET(":subid", a.subJsons)
	}
	if a.clashEnabled {
		gClash := g.Group(a.subClashPath)
		gClash.GET(":subid", a.subClashs)
	}
	if a.singboxEnabled {
		gSingbox := g.Group(a.subSingboxPath)
		gSingbox.GET(":subid", a.subSingboxs)
	}
}

// subs handles HTTP requests for subscription links, returning either HTML page or base64-encoded subscription data.
func (a *SUBController) subs(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, hostHeader := a.subService.ResolveRequest(c)
	subs, lastOnline, traffic, err := a.subService.GetSubs(subId, host)
	// An empty link list is NOT an error: an account whose only inbounds are wg-c/awg
	// has real usage and a real expiry to report, but no single-line raw form (its
	// config comes from the Clash sub). Erroring here would hide the traffic/days page
	// from exactly those accounts. GetSubs already errors when the subId matches nothing.
	if err != nil {
		c.String(400, "Error!")
	} else {
		result := ""
		for _, sub := range subs {
			result += sub + "\n"
		}

		// If the request expects HTML (e.g., browser) or explicitly asked (?html=1 or ?view=html), render the info page here.
		// ?format=info answers the same page's view model as JSON (minus the
		// links) so custom page templates can poll live status; it shares this
		// branch because it needs the same page data.
		accept := c.GetHeader("Accept")
		formatInfo := strings.EqualFold(c.Query("format"), "info")
		if formatInfo || strings.Contains(strings.ToLower(accept), "text/html") || c.Query("html") == "1" || strings.EqualFold(c.Query("view"), "html") {
			// Build page data in service
			subURL, subJsonURL, subClashURL := a.subService.BuildURLs(scheme, hostWithPort, a.subPath, a.subJsonPath, a.subClashPath, subId)
			if !a.jsonEnabled {
				subJsonURL = ""
			}
			if !a.clashEnabled {
				subClashURL = ""
			}
			// Get base_path from context (set by middleware)
			basePath, exists := c.Get("base_path")
			if !exists {
				basePath = "/"
			}
			// Add subId to base_path for asset URLs
			basePathStr := basePath.(string)
			if basePathStr == "/" {
				basePathStr = "/" + subId + "/"
			} else {
				// Remove trailing slash if exists, add subId, then add trailing slash
				basePathStr = strings.TrimRight(basePathStr, "/") + "/" + subId + "/"
			}
			page := a.subService.BuildPageData(subId, hostHeader, traffic, lastOnline, subs, subURL, subJsonURL, subClashURL, basePathStr)
			// OpenVPN and WireGuard cannot be set up from a link: the page offers their
			// config files as downloads. Rendered only for the browser view, since a
			// subscription client has no use for them.
			page.Configs = a.subService.ConfigLinks(subId, host, scheme, hostWithPort, a.subPath)
			// Per-reseller page branding: resolve the owner from the
			// subscription's client (subId → email → ResellerClient row →
			// profile) here, never in the template. A reseller title replaces
			// the page's title header; a reseller support URL wins over the
			// global one, which stays as the fallback so house accounts (and
			// resellers who set only a title) still show a support link.
			email := a.subService.ClientEmailBySubId(subId)
			if email != "" {
				var resellerService service.ResellerService
				branding := resellerService.BrandingForClientEmail(email)
				page.SubTitle = branding.Title
				if branding.SupportUrl != "" {
					page.SupportUrl = branding.SupportUrl
				}
			}
			if page.SupportUrl == "" {
				page.SupportUrl = a.subSupportUrl
			}
			ctx := a.subPageContext(page, email,
				a.subService.ClientEnabledBySubId(subId),
				a.subService.IsClientOnline(email))
			if formatInfo {
				c.JSON(200, subInfoContext(ctx))
				return
			}
			// Custom subscription page template (Sub Theme Directory): render
			// the admin's own index.html/sub.html with the very same context.
			// The branding override above is data-level and happens before
			// this branch, so the built-in page and a custom theme share it.
			// Any theme failure falls back to the built-in page — a broken
			// theme must never break subscriptions.
			if a.subThemeDir != "" {
				if body, ok := a.renderCustomTheme(ctx); ok {
					c.Data(200, "text/html; charset=utf-8", body)
					return
				}
			}
			c.HTML(200, "subpage.html", ctx)
			return
		}

		// Add headers
		header := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", traffic.Up, traffic.Down, traffic.Total, traffic.ExpiryTime/1000)
		profileUrl := a.subProfileUrl
		if profileUrl == "" {
			profileUrl = fmt.Sprintf("%s://%s%s", scheme, hostWithPort, c.Request.RequestURI)
		}
		a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)

		if a.subEncrypt {
			c.String(200, base64.StdEncoding.EncodeToString([]byte(result)))
		} else {
			c.String(200, result)
		}
	}
}

// subPageContext builds the template context for the subscription info page:
// the keys the built-in subpage.html has always used, plus the compatibility
// aliases custom themes written for upstream 3x-ui expect, so such a theme
// works here unchanged. The same context backs the built-in page, a custom
// theme, and the ?format=info JSON view.
func (a *SUBController) subPageContext(page PageData, email string, enabled, isOnline bool) gin.H {
	ctx := gin.H{
		"title":        "subscription.title",
		"cur_ver":      config.GetVersion(),
		"asset_ver":    config.GetAssetVersion(),
		"host":         page.Host,
		"base_path":    page.BasePath,
		"sId":          page.SId,
		"download":     page.Download,
		"upload":       page.Upload,
		"total":        page.Total,
		"used":         page.Used,
		"remained":     page.Remained,
		"expire":       page.Expire,
		"lastOnline":   page.LastOnline,
		"datepicker":   page.Datepicker,
		"downloadByte": page.DownloadByte,
		"uploadByte":   page.UploadByte,
		"totalByte":    page.TotalByte,
		"subUrl":       page.SubUrl,
		"subJsonUrl":   page.SubJsonUrl,
		"subClashUrl":  page.SubClashUrl,
		"result":       page.Result,
		"configs":      page.Configs,
		"subTitle":     page.SubTitle,
		"supportUrl":   page.SupportUrl,
	}

	// Compatibility aliases (upstream 3x-ui names).
	ctx["links"] = page.Result       // upstream name for this fork's result list
	ctx["subSupportUrl"] = page.SupportUrl // upstream name for supportUrl
	// announce: the panel-wide subscription announcement. Upstream carries it
	// on its page model; here it is a controller setting — same value.
	ctx["announce"] = a.subAnnounce
	// enabled / isOnline are resolved by the caller from the account's own
	// records: enabled is the client's flag on its serving inbounds (the
	// aggregated traffic cannot carry it — the quota fold keeps only usage
	// figures), isOnline is the account's email in the core's online-clients
	// list, the same derivation upstream uses.
	ctx["enabled"] = enabled
	ctx["isOnline"] = isOnline
	// emails: parallel to links. In this fork every link of a subscription
	// belongs to the one account behind the subId, so the account email
	// repeats per link (upstream builds the same shape from per-link
	// clients).
	emails := make([]string, len(page.Result))
	for i := range emails {
		emails[i] = email
	}
	ctx["emails"] = emails
	ctx["linkRemarks"] = linkRemarks(page.Result)
	// subFormat: this branch serves the raw-links page (upstream's "raw").
	ctx["subFormat"] = "raw"
	// subUpdates: the profile-update interval, as a number of hours.
	subUpdates, _ := strconv.Atoi(a.updateInterval)
	ctx["subUpdates"] = subUpdates
	return ctx
}

// subInfoContext derives the ?format=info JSON view from a page context: the
// same view model minus the link list (both its names), with emails
// deduplicated — the shape upstream answers, so a custom theme can poll live
// status without re-downloading the links.
func subInfoContext(ctx gin.H) gin.H {
	info := make(gin.H, len(ctx))
	for key, value := range ctx {
		if key == "links" || key == "result" {
			continue
		}
		info[key] = value
	}
	if emails, ok := info["emails"].([]string); ok {
		seen := make(map[string]bool, len(emails))
		unique := make([]string, 0, len(emails))
		for _, email := range emails {
			if !seen[email] {
				seen[email] = true
				unique = append(unique, email)
			}
		}
		info["emails"] = unique
	}
	return info
}

// linkRemarks extracts each link's display remark — the URL fragment after
// '#' — parallel to the links list. The remark lives in the link itself, so
// this is exact by construction; a link without a fragment gets "".
func linkRemarks(links []string) []string {
	remarks := make([]string, len(links))
	for i, link := range links {
		idx := strings.Index(link, "#")
		if idx < 0 {
			continue
		}
		remark := link[idx+1:]
		if unescaped, err := url.QueryUnescape(remark); err == nil {
			remark = unescaped
		}
		remarks[i] = remark
	}
	return remarks
}

// renderCustomTheme executes the admin's custom subscription page template
// (subThemeDir) into a buffer with the page context. ok=false means the
// caller must fall back to the built-in page: no usable template file, a
// parse failure, or an execution failure — each logged here. Rendering into
// a buffer first means a theme that fails mid-execution can never leave a
// partially written response.
func (a *SUBController) renderCustomTheme(ctx gin.H) (body []byte, ok bool) {
	tmpl, err := a.themeLoader.load(a.subThemeDir)
	if err != nil {
		logger.Error("sub: custom subscription template parse failed, using default page:", err)
		return nil, false
	}
	if tmpl == nil {
		logger.Warning("sub: subThemeDir set but no usable template found, using default page:", a.subThemeDir)
		return nil, false
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, ctx); err != nil {
		logger.Error("sub: custom subscription template execution failed, using default page:", err)
		return nil, false
	}
	return buf.Bytes(), true
}

// subConfig serves one client config file (an OpenVPN .ovpn or a WireGuard/AmneziaWG
// .conf) for the account behind the subId. The key names an inbound and variant; anything
// that does not resolve to a config this subscription owns is a flat 404, so the route
// says nothing about inbounds the caller has no subId for.
func (a *SUBController) subConfig(c *gin.Context) {
	subId := c.Param("subid")
	_, host, _, _ := a.subService.ResolveRequest(c)
	cfg, ok := a.subService.ConfigFile(subId, host, c.Param("key"))
	if !ok {
		c.String(404, "Not found")
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", cfg.Filename))
	c.Data(200, cfg.ContentType+"; charset=utf-8", []byte(cfg.Content))
}

// templateURLs builds the per-format subscription URLs the client
// template context exposes (2.7). Built from the request, so a reseller
// sub-domain request yields URLs on that domain, exactly like the page.
func (a *SUBController) templateURLs(c *gin.Context, subId, scheme, hostWithPort string) SubURLs {
	subURL, subJsonURL, subClashURL := a.subService.BuildURLs(scheme, hostWithPort, a.subPath, a.subJsonPath, a.subClashPath, subId)
	urls := SubURLs{Sub: subURL, Json: subJsonURL, Clash: subClashURL, Singbox: a.subService.BuildSingboxURL(scheme, hostWithPort, a.subSingboxPath, subId)}
	if !a.jsonEnabled {
		urls.Json = ""
	}
	if !a.clashEnabled {
		urls.Clash = ""
	}
	if !a.singboxEnabled {
		urls.Singbox = ""
	}
	return urls
}

// subJsons handles HTTP requests for JSON subscription configurations.
func (a *SUBController) subJsons(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	jsonSub, header, err := a.subJsonService.GetJsonFor(subId, host, a.templateURLs(c, subId, scheme, hostWithPort))
	if err != nil || len(jsonSub) == 0 {
		c.String(400, "Error!")
	} else {
		profileUrl := a.subProfileUrl
		if profileUrl == "" {
			profileUrl = fmt.Sprintf("%s://%s%s", scheme, hostWithPort, c.Request.RequestURI)
		}
		a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)

		c.String(200, jsonSub)
	}
}

func (a *SUBController) subClashs(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	clashSub, header, err := a.subClashService.GetClashFor(subId, host, a.templateURLs(c, subId, scheme, hostWithPort))
	if err != nil || len(clashSub) == 0 {
		c.String(400, "Error!")
	} else {
		profileUrl := a.subProfileUrl
		if profileUrl == "" {
			profileUrl = fmt.Sprintf("%s://%s%s", scheme, hostWithPort, c.Request.RequestURI)
		}
		a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)
		c.Data(200, "application/yaml; charset=utf-8", []byte(clashSub))
	}
}

func (a *SUBController) subSingboxs(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	singboxSub, header, err := a.subSingboxService.GetSingboxFor(subId, host, a.templateURLs(c, subId, scheme, hostWithPort))
	if err != nil || len(singboxSub) == 0 {
		c.String(400, "Error!")
	} else {
		profileUrl := a.subProfileUrl
		if profileUrl == "" {
			profileUrl = fmt.Sprintf("%s://%s%s", scheme, hostWithPort, c.Request.RequestURI)
		}
		a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)
		c.Header("Content-Disposition", `attachment; filename="singbox.json"`)
		c.Data(200, "application/json; charset=utf-8", []byte(singboxSub))
	}
}

// ApplyCommonHeaders sets common HTTP headers for subscription responses including user info, update interval, and profile title.
func (a *SUBController) ApplyCommonHeaders(
	c *gin.Context,
	header,
	updateInterval,
	profileTitle string,
	profileSupportUrl string,
	profileUrl string,
	profileAnnounce string,
	profileEnableRouting bool,
	profileRoutingRules string,
) {
	c.Writer.Header().Set("Subscription-Userinfo", header)
	c.Writer.Header().Set("Profile-Update-Interval", updateInterval)

	//Basics
	if profileTitle != "" {
		c.Writer.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(profileTitle)))
	}
	if profileSupportUrl != "" {
		c.Writer.Header().Set("Support-Url", profileSupportUrl)
	}
	if profileUrl != "" {
		c.Writer.Header().Set("Profile-Web-Page-Url", profileUrl)
	}
	if profileAnnounce != "" {
		c.Writer.Header().Set("Announce", "base64:"+base64.StdEncoding.EncodeToString([]byte(profileAnnounce)))
	}

	//Advanced (Happ)
	c.Writer.Header().Set("Routing-Enable", strconv.FormatBool(profileEnableRouting))
	if profileRoutingRules != "" {
		c.Writer.Header().Set("Routing", profileRoutingRules)
	}
}
