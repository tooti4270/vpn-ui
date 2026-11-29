package main

import (
	"fmt"
	"net"
	"net/http"
)

// Ingress decoy (inbound phase 2.2/2.3): when the panel renders an
// ingress entry FOR THIS NODE, the entry's generated fallbacks point
// their targets at 127.0.0.1:<target port> on this box, and the LAST,
// matcher-less fallback — the default route for traffic that matches no
// route — at 127.0.0.1:decoyPort. Something on this box must answer
// there or the default route is a refused connection, so the agent
// serves the same tiny static page the panel serves for its own local
// entries (web/service/ingress.go, service.DecoyPort — the port and the
// page are the contract between the two binaries and are frozen
// together; the agent deliberately does not import the panel's service
// package, see main.go).
//
// Loopback only, started non-fatally from cmdServe: a port clash costs
// the default route its page, never the agent its API.
const decoyPort = 18099

const decoyPage = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Welcome</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;background:#f7f7f5;color:#333}
main{max-width:640px;margin:18vh auto 0;padding:0 24px;text-align:center}
h1{font-size:28px;font-weight:600}
p{line-height:1.6;color:#666}
</style>
</head>
<body>
<main>
<h1>Welcome</h1>
<p>This site is temporarily unavailable while we carry out scheduled maintenance. Please check back soon.</p>
</main>
</body>
</html>
`

func startDecoy() {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", decoyPort))
	if err != nil {
		fmt.Printf("vpn-ui-node: ingress decoy unavailable on 127.0.0.1:%d: %v\n", decoyPort, err)
		return
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(decoyPage))
	})
	go func() {
		_ = http.Serve(ln, handler)
	}()
}
