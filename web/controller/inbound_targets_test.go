package controller

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"

	"github.com/gin-gonic/gin"
)

// The targetNodeIds payload spellings (phase 2.1): comma-joined (what
// the panel form posts), repeated fields, and a JSON array all parse to
// the same set; an absent field is distinguishable from a present empty
// one, because absent means "leave the targets unchanged" on update
// while present-empty is the service's error to raise.
func targetFormContext(t *testing.T, body string) *gin.Context {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	req := httptest.NewRequest(http.MethodPost, "/panel/api/inbounds/add", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.Request = req
	return c
}

func TestParsePostedTargetNodeIds(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		want    []int
		present bool
	}{
		{"comma joined", "targetNodeIds=0,3,5", []int{0, 3, 5}, true},
		{"repeated", "targetNodeIds=0&targetNodeIds=3", []int{0, 3}, true},
		{"json array", "targetNodeIds=%5B0%2C3%5D", []int{0, 3}, true},
		{"absent", "remark=x", nil, false},
		{"present empty", "targetNodeIds=", []int{}, true},
	}
	for _, tc := range cases {
		ids, present, err := parsePostedTargetNodeIds(targetFormContext(t, tc.body))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if present != tc.present {
			t.Fatalf("%s: present = %v, want %v", tc.name, present, tc.present)
		}
		if tc.present {
			if len(ids) != len(tc.want) {
				t.Fatalf("%s: ids = %v, want %v", tc.name, ids, tc.want)
			}
			for i := range ids {
				if ids[i] != tc.want[i] {
					t.Fatalf("%s: ids = %v, want %v", tc.name, ids, tc.want)
				}
			}
		}
	}
	if _, _, err := parsePostedTargetNodeIds(targetFormContext(t, "targetNodeIds=abc")); err == nil {
		t.Fatal("a non-numeric entry parsed without error")
	}
}

// The inbound bind itself must survive the field's presence: Gin's form
// binder sees targetNodeIds too (and cannot parse the comma spelling
// into []int), so this pins that ShouldBind neither errors nor loses
// the ordinary fields — applyPostedTargets then overwrites whatever
// the binder made of the field with the properly parsed set.
func TestBindInboundWithTargetNodeIdsField(t *testing.T) {
	c := targetFormContext(t, "remark=x&port=8443&targetNodeIds=0,3&nodeId=0")
	inbound := &model.Inbound{}
	if err := c.ShouldBind(inbound); err != nil {
		t.Fatalf("ShouldBind with targetNodeIds present: %v", err)
	}
	if inbound.Remark != "x" || inbound.Port != 8443 {
		t.Fatalf("bind lost fields: %+v", inbound)
	}
	if err := applyPostedTargets(c, inbound); err != nil {
		t.Fatalf("applyPostedTargets: %v", err)
	}
	if len(inbound.TargetNodeIds) != 2 || inbound.TargetNodeIds[0] != 0 || inbound.TargetNodeIds[1] != 3 {
		t.Fatalf("TargetNodeIds = %v, want [0 3]", inbound.TargetNodeIds)
	}
}
