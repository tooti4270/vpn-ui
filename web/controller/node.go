package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// NodeController serves the /panel/api/nodes group (node-plan.md Part 3): the
// panel-side management of remote data-plane nodes.
//
// The group is guarded by PermAccessInbounds (wired in api.go): nodes are
// inbound infrastructure — a node exists only to run inbounds, is picked in
// the inbound form, and its status matters exactly to the admins who manage
// inbounds. There is no separate "nodes" permission bit, and inventing one
// would leave every existing admin unable to use the feature until re-granted.
type NodeController struct {
	BaseController
	nodeService service.NodeService
}

// NewNodeController creates the controller and registers its routes on the
// group the caller provides.
func NewNodeController(g *gin.RouterGroup) *NodeController {
	a := &NodeController{}
	a.initRouter(g)
	return a
}

func (a *NodeController) initRouter(g *gin.RouterGroup) {
	g.GET("/list", a.list)
	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.del)
	g.POST("/test/:id", a.test)
	g.POST("/resetUsage/:id", a.resetUsage)
}

// nodeListEntry is one row of the list response: the node itself (its Token
// field is json:"-" and the service blanks it besides, so no credential —
// plain or encrypted — ever reaches the UI) plus the computed inbound count
// the table renders.
type nodeListEntry struct {
	*model.Node
	InboundCount int64 `json:"inboundCount"`
}

func (a *NodeController) list(c *gin.Context) {
	nodes, err := a.nodeService.GetAllNodes()
	if err != nil {
		jsonObj(c, nil, err)
		return
	}
	entries := make([]nodeListEntry, 0, len(nodes))
	for _, node := range nodes {
		count, err := a.nodeService.InboundCount(node.Id)
		if err != nil {
			jsonObj(c, nil, err)
			return
		}
		entries = append(entries, nodeListEntry{Node: node, InboundCount: count})
	}
	jsonObj(c, entries, nil)
}

// add binds the Add Node form. The token arrives PLAIN (it is the one the
// node's install block printed); NodeService.AddNode encrypts it before it
// touches the database.
func (a *NodeController) add(c *gin.Context) {
	node := &model.Node{}
	if err := c.ShouldBind(node); err != nil {
		jsonMsg(c, "add node", err)
		return
	}
	err := a.nodeService.AddNode(node)
	jsonMsg(c, "add node", err)
}

// update binds the Edit Node form onto the stored row's identity. An empty
// token keeps the stored one — the form never receives the token back, so
// empty is its normal state (see NodeService.UpdateNode).
func (a *NodeController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "update node", err)
		return
	}
	node := &model.Node{}
	if err := c.ShouldBind(node); err != nil {
		jsonMsg(c, "update node", err)
		return
	}
	node.Id = id
	err = a.nodeService.UpdateNode(node)
	jsonMsg(c, "update node", err)
}

// resetUsage zeroes the node's accumulated served volume, reopening a node
// that hit its DataLimit (it renders its inbounds again on the next tick).
func (a *NodeController) resetUsage(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "reset node usage", err)
		return
	}
	err = a.nodeService.ResetNodeUsage(id)
	jsonMsg(c, "reset node usage", err)
}

// del removes a node. NodeService refuses while inbounds are still assigned;
// the refusal surfaces as success:false with the message, not a 500.
func (a *NodeController) del(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "delete node", err)
		return
	}
	err = a.nodeService.DelNode(id)
	jsonMsg(c, "delete node", err)
}

// test probes the node's agent status endpoint. Any failure (unreachable,
// fingerprint mismatch, bad token) is success:false with the error — the
// node's reachability is exactly what is being tested, so it is never a 500.
func (a *NodeController) test(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "test node", err)
		return
	}
	node, err := a.nodeService.GetNodeRaw(id)
	if err != nil {
		jsonMsg(c, "test node", err)
		return
	}
	status, err := a.nodeService.AgentStatus(node)
	if err != nil {
		jsonMsg(c, "test node", err)
		return
	}
	jsonObj(c, status, nil)
}
