package controller

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"

	"github.com/gin-gonic/gin"
)

// Multi-node target payload parsing (inbound phase 2.1).
//
// The inbound form/API carries the target set as `targetNodeIds`: an
// array of server ids, 0 = this server, >0 = a node id. On the wire it
// arrives as repeated form fields, one comma-joined field, or one JSON
// array — the panel form posts the comma-joined spelling, an API client
// may post either of the others, and all three mean the same thing.
//
// The presence distinction is load-bearing on update: an ABSENT field
// leaves the stored targets unchanged (the outboundBinding
// partial-update rule), while a PRESENT-but-empty one is an error the
// service raises ("an inbound must run on at least one server"). So
// this helper reports presence separately from the parsed set, and only
// a present field touches inbound.TargetNodeIds (nil = absent).

// parsePostedTargetNodeIds reads the posted target set off the request.
// present=false means the request never mentioned the field.
func parsePostedTargetNodeIds(c *gin.Context) (ids []int, present bool, err error) {
	values := c.PostFormArray("targetNodeIds")
	if len(values) == 0 {
		values = c.PostFormArray("targetNodeIds[]")
	}
	if len(values) == 0 {
		if _, ok := c.GetPostForm("targetNodeIds"); !ok {
			if _, ok := c.GetPostForm("targetNodeIds[]"); !ok {
				return nil, false, nil
			}
		}
	}
	present = true
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if strings.HasPrefix(v, "[") {
			var arr []int
			if jerr := json.Unmarshal([]byte(v), &arr); jerr != nil {
				return nil, true, common.NewError("invalid targetNodeIds: ", jerr.Error())
			}
			ids = append(ids, arr...)
			continue
		}
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			n, perr := strconv.Atoi(part)
			if perr != nil {
				return nil, true, common.NewError("invalid targetNodeIds entry: ", part)
			}
			ids = append(ids, n)
		}
	}
	if ids == nil {
		ids = []int{}
	}
	return ids, true, nil
}

// applyPostedTargets parses the request's target set onto the inbound
// being added/updated. On ADD an absent field is fine: TargetNodeIds
// stays nil and the service falls back to the single posted nodeId. On
// UPDATE an absent field likewise leaves the service to keep the stored
// set. A present field REPLACES the set, and NodeId is moved to its
// first element here so every downstream reader of the primary (tag
// building, GRE normalization) sees the same primary the service will
// store.
func applyPostedTargets(c *gin.Context, inbound *model.Inbound) error {
	ids, present, err := parsePostedTargetNodeIds(c)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	inbound.TargetNodeIds = ids
	if len(ids) > 0 {
		inbound.NodeId = ids[0]
	}
	return nil
}
