package main

// cli.go — the operator-facing subcommands: install, serve, status,
// token reset, uninstall. Plain commands with flags, no menu system and no
// panel code (node-plan.md, Part 2): everything an operator needs to do on
// the node itself is one of these.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

// cmdInstall creates the home layout, mints the token, generates the
// self-signed cert, persists node.json (hash only) and prints the summary
// block the operator pastes into the panel.
func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	homeFlag := fs.String("home", "", "agent home dir (default: $VPNUI_NODE_HOME or "+defaultHome+")")
	port := fs.Int("port", defaultPort, "agent API port")
	host := fs.String("host", "", "public host/IP of this node (default: first non-loopback IPv4)")
	_ = fs.Parse(args)

	home := resolveHome(*homeFlag)
	h := *host
	if h == "" {
		h = detectHost()
	}

	if err := os.MkdirAll(binDir(home), 0o755); err != nil {
		return err
	}

	token, err := generateToken()
	if err != nil {
		return fmt.Errorf("generate token: %w", err)
	}
	certPEM, keyPEM, fingerprint, err := generateCert(h)
	if err != nil {
		return fmt.Errorf("generate certificate: %w", err)
	}
	certFile := filepath.Join(home, "cert.pem")
	keyFile := filepath.Join(home, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return err
	}
	// The key is the node's TLS identity: owner-only, always.
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return err
	}

	cfg := &nodeConfig{
		Port:      *port,
		TokenHash: hashToken(token), // hash only — the plain token is never written to disk
		CertFile:  certFile,
		KeyFile:   keyFile,
		Host:      h,
	}
	if err := saveNodeConfig(home, cfg); err != nil {
		return err
	}

	printSummary(h, *port, token, fingerprint)
	return nil
}

// cmdServe is what systemd runs: load node.json, re-apply the persisted
// config if one exists, and serve the HTTPS API until killed.
func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	homeFlag := fs.String("home", "", "agent home dir (default: $VPNUI_NODE_HOME or "+defaultHome+")")
	_ = fs.Parse(args)

	home := resolveHome(*homeFlag)
	// VPNUI_BIN_FOLDER must point at <home>/bin BEFORE any xray path helper
	// runs (see prepareHome) — this is the first thing serve does.
	prepareHome(home)

	cfg, err := loadNodeConfig(home)
	if err != nil {
		return fmt.Errorf("load node config: %w", err)
	}

	mgr := newCoreManager(&processRunner{}, xray.GetConfigPath(), "")

	// Re-apply the last pushed config, if any: a node reboot must restore
	// service without waiting for the panel to notice and push again
	// (node-plan.md, Part 2 — config.json is the agent's persisted state).
	// A config the core refuses is logged, not fatal: the API still comes
	// up, the panel sees coreUp=false, and its next push heals the node.
	if raw, err := os.ReadFile(xray.GetConfigPath()); err == nil && len(raw) > 0 {
		var xc xray.Config
		if err := json.Unmarshal(raw, &xc); err != nil {
			fmt.Fprintf(os.Stderr, "vpn-ui-node: persisted config does not parse, core not started: %v\n", err)
		} else {
			sum := sha256.Sum256(raw)
			mgr.hash = hex.EncodeToString(sum[:])
			if err := mgr.runner.Start(&xc); err != nil {
				fmt.Fprintf(os.Stderr, "vpn-ui-node: persisted config failed to start the core: %v\n", err)
			}
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "vpn-ui-node: read persisted config: %v\n", err)
	}

	// The auxiliary engines (fix section 3): re-apply the persisted
	// engine state and limits, then run the IP-limit worker for the
	// agent's lifetime. Recovery failures are logged inside Recover —
	// the API still comes up and the panel's next push heals the node,
	// the same contract as the persisted Xray config above.
	eng := newEngineManager(binDir(home))
	eng.Recover()
	lim := newAuxLimiter(binDir(home))
	lim.Recover()
	go lim.RunIPLimitWorker()

	// The ingress decoy (decoy.go): answers the default fallback route
	// of any ingress entry the panel renders for this node.
	startDecoy()

	a := &agent{cfg: cfg, mgr: mgr, eng: eng, lim: lim, started: time.Now()}
	srv := &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.Port),
		Handler: a.handler(),
		// Slow-loris hygiene only; the panel is the only legitimate client
		// and it never dribbles headers.
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Printf("vpn-ui-node %s serving on :%d (home %s)\n", AgentVersion, cfg.Port, home)
	return srv.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile)
}

// cmdStatus is a purely file-based report: it never needs the plain token
// (which the agent does not have) and never talks to the API — it checks the
// port the way an operator would, with a TCP dial.
func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	homeFlag := fs.String("home", "", "agent home dir (default: $VPNUI_NODE_HOME or "+defaultHome+")")
	_ = fs.Parse(args)

	home := resolveHome(*homeFlag)

	if _, err := os.Stat(home); err != nil {
		fmt.Printf("Home: %s (not installed)\n", home)
		return nil
	}
	fmt.Printf("Home: %s\n", home)

	cfg, err := loadNodeConfig(home)
	if err != nil {
		fmt.Printf("node.json: unreadable (%v)\n", err)
		return nil
	}
	fmt.Printf("Port: %d\n", cfg.Port)
	if fp, err := certFingerprint(cfg.CertFile); err == nil {
		fmt.Printf("Cert-Fingerprint: %s\n", fp)
	} else {
		fmt.Printf("Cert-Fingerprint: unreadable (%v)\n", err)
	}

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Port), 2*time.Second)
	if err != nil {
		fmt.Println("API: not accepting connections")
	} else {
		_ = conn.Close()
		fmt.Println("API: accepting connections")
	}

	configPath := filepath.Join(binDir(home), "config.json")
	if raw, err := os.ReadFile(configPath); err == nil && len(raw) > 0 {
		sum := sha256.Sum256(raw)
		fmt.Printf("Config: applied (hash %s)\n", hex.EncodeToString(sum[:]))
	} else {
		fmt.Println("Config: none applied yet")
	}
	return nil
}

// cmdTokenReset mints a new token and replaces the hash in node.json. The
// old token dies the moment the agent restarts with the new hash; the panel
// must be updated with the new token or it can no longer talk to this node.
func cmdTokenReset(args []string) error {
	fs := flag.NewFlagSet("token reset", flag.ExitOnError)
	homeFlag := fs.String("home", "", "agent home dir (default: $VPNUI_NODE_HOME or "+defaultHome+")")
	_ = fs.Parse(args)

	home := resolveHome(*homeFlag)
	cfg, err := loadNodeConfig(home)
	if err != nil {
		return fmt.Errorf("load node config: %w", err)
	}
	token, err := generateToken()
	if err != nil {
		return fmt.Errorf("generate token: %w", err)
	}
	cfg.TokenHash = hashToken(token)
	if err := saveNodeConfig(home, cfg); err != nil {
		return err
	}
	fp, err := certFingerprint(cfg.CertFile)
	if err != nil {
		return fmt.Errorf("read certificate: %w", err)
	}
	host := cfg.Host
	if host == "" {
		host = detectHost()
	}
	printSummary(host, cfg.Port, token, fp)
	fmt.Println("Note: restart the agent (systemctl restart vpn-ui-node) and update the token in the panel — the old token stops working.")
	return nil
}

// cmdUninstall removes the systemd unit and, with --purge, the home dir.
// Without --purge the files stay: an accidental uninstall should not destroy
// the node's identity (cert, token hash, applied config), because re-adding
// the node to the panel means re-pasting all of it.
func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	homeFlag := fs.String("home", "", "agent home dir (default: $VPNUI_NODE_HOME or "+defaultHome+")")
	purge := fs.Bool("purge", false, "also delete the home dir (identity, cert, config)")
	_ = fs.Parse(args)

	home := resolveHome(*homeFlag)

	// Best effort: a box without systemd (a container, a manual install)
	// must still uninstall cleanly, so both steps ignore errors.
	_ = exec.Command("systemctl", "disable", "--now", "vpn-ui-node").Run()
	_ = os.Remove("/etc/systemd/system/vpn-ui-node.service")
	_ = exec.Command("systemctl", "daemon-reload").Run()

	if *purge {
		if err := os.RemoveAll(home); err != nil {
			return fmt.Errorf("remove home dir: %w", err)
		}
		fmt.Printf("Removed the systemd unit and deleted %s.\n", home)
		return nil
	}
	fmt.Printf("Removed the systemd unit. Files kept in %s (re-run with --purge to delete them).\n", home)
	return nil
}
