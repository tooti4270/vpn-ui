package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

// Client templates (2.7): save-time validation renders against a sample
// context and rejects anything that fails or produces output its format
// cannot parse; rendering exposes the documented variables and fragments.

func TestValidateClientTemplateRejectsBadSyntax(t *testing.T) {
	for _, format := range []ClientTemplateFormat{ClientTemplateClash, ClientTemplateSingbox, ClientTemplateJSON} {
		if err := ValidateClientTemplate(format, "proxies: {{ .Proxies"); err == nil {
			t.Fatalf("%s: unclosed action accepted", format)
		}
		if err := ValidateClientTemplate(format, "{{ .NoSuchField }}"); err == nil {
			t.Fatalf("%s: unknown field accepted", format)
		}
	}
}

func TestValidateClientTemplateRejectsInvalidOutput(t *testing.T) {
	// Valid template syntax, invalid JSON document for sing-box / JSON.
	if err := ValidateClientTemplate(ClientTemplateSingbox, `{"outbounds": {{ .Email }}}`); err == nil {
		t.Fatal("sing-box: unquoted string interpolation into JSON accepted")
	}
	if err := ValidateClientTemplate(ClientTemplateJSON, `not json at all {{ .Email }}`); err == nil {
		t.Fatal("json: non-JSON output accepted")
	}
	// Valid syntax, YAML scalar instead of a mapping for Clash.
	if err := ValidateClientTemplate(ClientTemplateClash, `just a string {{ .Email }}`); err == nil {
		t.Fatal("clash: non-mapping YAML accepted")
	}
}

func TestValidateClientTemplateAcceptsValidAndEmpty(t *testing.T) {
	for _, format := range []ClientTemplateFormat{ClientTemplateClash, ClientTemplateSingbox, ClientTemplateJSON} {
		if err := ValidateClientTemplate(format, ""); err != nil {
			t.Fatalf("%s: empty template rejected: %v", format, err)
		}
		if err := ValidateClientTemplate(format, "  \n "); err != nil {
			t.Fatalf("%s: blank template rejected: %v", format, err)
		}
	}
	if err := ValidateClientTemplate(ClientTemplateClash, "proxies:\n{{ indent 2 .Proxies }}\nproxy-groups:\n{{ indent 2 .ProxyGroups }}\nrules:\n{{ indent 2 .Rules }}\n"); err != nil {
		t.Fatalf("clash sample rejected: %v", err)
	}
	if err := ValidateClientTemplate(ClientTemplateSingbox, `{"outbounds":{{ .Outbounds }},"route":{"final":"proxy"}}`); err != nil {
		t.Fatalf("sing-box sample rejected: %v", err)
	}
	if err := ValidateClientTemplate(ClientTemplateJSON, `{"configs":{{ .Configs }},"email":"{{ .Email }}"}`); err != nil {
		t.Fatalf("json sample rejected: %v", err)
	}
}

func TestRenderClientTemplateExposesContext(t *testing.T) {
	ctx := SampleClientTemplateContext(ClientTemplateClash)
	ctx.Email = "real@example.com"
	out, err := RenderClientTemplate(ClientTemplateClash, "# {{ .Email }} {{ .Used }}/{{ .Total }} left={{ .Remaining }} exp={{ .Expire }}\nproxies:\n{{ indent 2 .Proxies }}\n", ctx)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{"# real@example.com 3072/10737418240 left=10737415168 exp=1893456000", "- name: SAMPLE", "  - name: SAMPLE"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered output missing %q:\n%s", want, out)
		}
	}
}

func TestUpdateAllSettingRejectsInvalidClientTemplate(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	svc := &SettingService{}
	all := &entity.AllSetting{
		WebPort: 2083, SubPort: 2097, WebBasePath: "/", SubPath: "/sub/",
		SubJsonPath: "/json/", SubClashPath: "/clash/", SubSingboxPath: "/singbox/",
		TimeLocation:     "Local",
		SubClashTemplate: "{{ .Bogus }}",
	}
	if err := svc.UpdateAllSetting(all); err == nil {
		t.Fatal("UpdateAllSetting accepted an invalid clash template")
	}
	// Nothing was stored: the whole save is rejected before the write.
	var count int64
	database.GetDB().Model(model.Setting{}).Where("key = ?", "subClashTemplate").Count(&count)
	if count != 0 {
		t.Fatal("invalid template was stored despite the rejected save")
	}
	// A valid template saves and reads back.
	all.SubClashTemplate = "proxies:\n{{ indent 2 .Proxies }}\n"
	if err := svc.UpdateAllSetting(all); err != nil {
		t.Fatalf("UpdateAllSetting with valid template: %v", err)
	}
	got, err := svc.GetSubClashTemplate()
	if err != nil || got != all.SubClashTemplate {
		t.Fatalf("GetSubClashTemplate = %q, %v", got, err)
	}
}

func TestValidateHostClientTemplates(t *testing.T) {
	if err := validateHostClientTemplates(&model.InboundHost{}); err != nil {
		t.Fatalf("empty pins rejected: %v", err)
	}
	if err := validateHostClientTemplates(&model.InboundHost{SingboxTemplate: `{"x": }`}); err == nil {
		t.Fatal("invalid sing-box pin accepted")
	}
	if err := validateHostClientTemplates(&model.InboundHost{ClashTemplate: "proxies:\n{{ indent 2 .Proxies }}\n"}); err != nil {
		t.Fatalf("valid clash pin rejected: %v", err)
	}
}
