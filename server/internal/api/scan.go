package api

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"remotedesk/internal/scan"
)

// handleScanSuggest proposes ranges to scan: the caller's own /24 when it is
// a private address, the /24s of the user's existing connections, and small
// ranges from the allowlist.
func (s *Server) handleScanSuggest(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	settings := s.Policy.Get()
	seen := map[string]bool{}
	out := []string{}
	add := func(cidr string) {
		if !seen[cidr] && len(out) < 6 {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	slash24 := func(ip net.IP) string { return ip.Mask(net.CIDRMask(24, 32)).String() + "/24" }
	if ip := net.ParseIP(s.clientIP(r)).To4(); ip != nil && ip.IsPrivate() {
		add(slash24(ip))
	}
	if conns, err := s.Store.ListConnections(u.ID); err == nil {
		for _, c := range conns {
			if ip := net.ParseIP(c.Hostname).To4(); ip != nil && !ip.IsLoopback() {
				add(slash24(ip))
			}
		}
	}
	for _, d := range settings.AllowedDestinations {
		if _, n, err := net.ParseCIDR(d); err == nil && n.IP.To4() != nil {
			if ones, _ := n.Mask.Size(); ones >= 22 {
				add(n.String())
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": settings.ScanEnabled, "suggestions": out, "max_hosts": scan.MaxHosts, "ports": scan.ProtocolPorts})
}

func (s *Server) handleScanStart(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if !s.Policy.Get().ScanEnabled {
		fail(w, http.StatusForbidden, "scan_disabled", "Network scanning has been turned off by an administrator.")
		return
	}
	if ok, _ := s.scanLimiter.allow(fmt.Sprintf("scan:%d", u.ID)); !ok {
		fail(w, http.StatusTooManyRequests, "rate_limited", "You have started many scans recently. Wait a few minutes and try again.")
		return
	}
	var in struct {
		Range     string   `json:"range"`
		Protocols []string `json:"protocols"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ip := s.clientIP(r)
	snap, err := s.Scanner.Start(u.ID, ip, in.Range, in.Protocols)
	if errors.Is(err, scan.ErrBusy) {
		fail(w, http.StatusTooManyRequests, "busy", err.Error())
		return
	}
	if err != nil {
		failFields(w, map[string]string{"range": err.Error()})
		return
	}
	s.Store.Audit(u.ID, "network.scan", 0, ip, fmt.Sprintf("%s for %s (%d probes)", snap.Range, strings.Join(snap.Protocols, ", "), snap.Total))
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleScanGet(w http.ResponseWriter, r *http.Request) {
	snap := s.Scanner.Get(currentUser(r).ID, r.PathValue("id"))
	if snap == nil {
		fail(w, http.StatusNotFound, "not_found", "That scan no longer exists.")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleScanCancel(w http.ResponseWriter, r *http.Request) {
	if !s.Scanner.Cancel(currentUser(r).ID, r.PathValue("id")) {
		fail(w, http.StatusNotFound, "not_found", "That scan no longer exists.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
