// Command vpn-ui-node is the standalone node agent for vpn-ui
// (node-plan.md, Decision 1 / Part 2).
//
// A node server never gets the panel: no web UI, no accounts DB, no panel
// binary. This one small binary is the whole install — it supervises the
// Xray core next to it, exposes a small token-authenticated HTTPS API the
// panel pushes config and account deltas to, and reports traffic and status
// back. It links the repo's xray package and nothing else from the panel.
//
// Subcommands:
//
//	vpn-ui-node install [--port N] [--host H] [--home DIR]
//	vpn-ui-node serve [--home DIR]            (what systemd runs)
//	vpn-ui-node status [--home DIR]
//	vpn-ui-node token reset [--home DIR]
//	vpn-ui-node uninstall [--purge] [--home DIR]
package main

import (
	"fmt"
	"os"

	"github.com/op/go-logging"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage: vpn-ui-node <command> [flags]

  install [--port N] [--host H]   create the home layout, token and cert; print the panel summary block
  serve                           run the agent API (systemd runs this)
  status                          file-based report: install, cert fingerprint, API port, applied config
  token reset                     mint a new token (the old one dies on restart); print the summary block
  uninstall [--purge]             remove the systemd unit; --purge also deletes the home dir

  --home DIR (all commands)       agent home (default: $VPNUI_NODE_HOME or /opt/vpn-ui-node)`)
}

func main() {
	// xray/process.go logs through the repo logger; without InitLogger it has
	// no backend configured. NOTICE keeps serve's journal output to real
	// events (core start failures, config problems), matching how the panel
	// runs in production.
	logger.InitLogger(logging.NOTICE)

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "install":
		err = cmdInstall(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "token":
		if len(os.Args) >= 3 && os.Args[2] == "reset" {
			err = cmdTokenReset(os.Args[3:])
		} else {
			usage()
			os.Exit(2)
		}
	case "uninstall":
		err = cmdUninstall(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpn-ui-node:", err)
		os.Exit(1)
	}
}
