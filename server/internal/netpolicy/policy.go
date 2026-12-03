// Package netpolicy holds the administrator-controlled runtime settings and
// enforces the destination allowlist. It is what stops the gateway from
// being usable as an open proxy: every outbound connection is resolved,
// checked and pinned to the approved IP address here.
package netpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"remotedesk/internal/store"
)

// Failure categories. The frontend maps each to a user-facing explanation
// and suggested action; Detail carries the concise technical message.
const (
	CatConfig      = "config_invalid"
	CatDNS         = "dns_failure"
	CatForbidden   = "destination_forbidden"
	CatUnreachable = "host_unreachable"
	CatRefused     = "connection_refused"
	CatTimeout     = "timeout"
	CatAuth        = "auth_failed"
	CatGateway     = "gateway_unavailable"
	CatHostKey     = "host_key"
	CatLimit       = "session_limit"
	CatDropped     = "session_dropped"
	CatRemoteClose = "remote_closed"
	CatProtocol    = "protocol_error"
	CatTerminated  = "terminated"
	CatIdle        = "idle_timeout"
	CatCancelled   = "cancelled"
	CatInternal    = "internal_error"
)

// Failure is a classified connection error that is safe to show to users.
type Failure struct {
	Category string `json:"category"`
	Detail   string `json:"detail"`
}

func (f *Failure) Error() string { return f.Category + ": " + f.Detail }

func Fail(category, format string, a ...any) *Failure {
	return &Failure{Category: category, Detail: fmt.Sprintf(format, a...)}
}

// Settings are the admin-editable runtime limits.
type Settings struct {
	RegistrationEnabled bool     `json:"registration_enabled"`
	AllowedDestinations []string `json:"allowed_destinations"`
	AllowedPorts        []string `json:"allowed_ports"`
	ConnectTimeoutSec   int      `json:"connect_timeout_sec"`
	IdleTimeoutMin      int      `json:"idle_timeout_min"`
	MaxSessionsPerUser  int      `json:"max_sessions_per_user"`
	MaxSessionsGlobal   int      `json:"max_sessions_global"`
	SessionHoldSec      int      `json:"session_hold_sec"`
	ScanEnabled         bool     `json:"scan_enabled"`
}

func Defaults() Settings {
	return Settings{
		RegistrationEnabled: false,
		AllowedDestinations: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowedPorts:        []string{"22", "80", "443", "3389", "5900-5999", "8443"},
		ConnectTimeoutSec:   15,
		IdleTimeoutMin:      60,
		MaxSessionsPerUser:  5,
		MaxSessionsGlobal:   50,
		SessionHoldSec:      90,
		ScanEnabled:         true,
	}
}

// Validate normalizes and bounds-checks settings before they are saved.
func (s *Settings) Validate() error {
	clean := s.AllowedDestinations[:0:0]
	for _, d := range s.AllowedDestinations {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if strings.Contains(d, "/") {
			if _, _, err := net.ParseCIDR(d); err != nil {
				return fmt.Errorf("invalid network range %q", d)
			}
		} else if net.ParseIP(d) == nil && !validHostPattern(d) {
			return fmt.Errorf("invalid destination %q (use an IP, CIDR range, hostname or *.domain)", d)
		}
		clean = append(clean, d)
	}
	s.AllowedDestinations = clean
	ports := s.AllowedPorts[:0:0]
	for _, p := range s.AllowedPorts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, _, err := parsePortRange(p); err != nil {
			return fmt.Errorf("invalid port or range %q", p)
		}
		ports = append(ports, p)
	}
	s.AllowedPorts = ports
	bound := func(v *int, lo, hi int, name string) error {
		if *v < lo || *v > hi {
			return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
		}
		return nil
	}
	return errors.Join(
		bound(&s.ConnectTimeoutSec, 3, 120, "connection timeout"),
		bound(&s.IdleTimeoutMin, 0, 1440, "idle timeout"),
		bound(&s.MaxSessionsPerUser, 1, 100, "per-user session limit"),
		bound(&s.MaxSessionsGlobal, 1, 1000, "global session limit"),
		bound(&s.SessionHoldSec, 0, 600, "session hold time"),
	)
}

func validHostPattern(h string) bool {
	h = strings.TrimPrefix(h, "*.")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func parsePortRange(p string) (lo, hi int, err error) {
	a, b, isRange := strings.Cut(p, "-")
	lo, err = strconv.Atoi(strings.TrimSpace(a))
	hi = lo
	if err == nil && isRange {
		hi, err = strconv.Atoi(strings.TrimSpace(b))
	}
	if err != nil || lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, errors.New("bad port range")
	}
	return lo, hi, nil
}

// Policy is the live, concurrency-safe view of Settings.
type Policy struct {
	mu sync.RWMutex
	s  Settings
	st *store.Store
}

const settingsKey = "runtime"

func Load(st *store.Store) (*Policy, error) {
	p := &Policy{s: Defaults(), st: st}
	all, err := st.AllSettings()
	if err != nil {
		return nil, err
	}
	if raw, ok := all[settingsKey]; ok {
		s := Defaults()
		if err := json.Unmarshal([]byte(raw), &s); err == nil && s.Validate() == nil {
			p.s = s
		}
	}
	return p, nil
}

func (p *Policy) Get() Settings {
	p.mu.RLock()
	defer p.mu.RUnlock()
	s := p.s
	s.AllowedDestinations = append([]string(nil), p.s.AllowedDestinations...)
	s.AllowedPorts = append([]string(nil), p.s.AllowedPorts...)
	return s
}

func (p *Policy) Set(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	raw, _ := json.Marshal(s)
	if err := p.st.SetSetting(settingsKey, string(raw)); err != nil {
		return err
	}
	p.mu.Lock()
	p.s = s
	p.mu.Unlock()
	return nil
}

// AllowsAddr reports whether a literal IP and port are inside the allowlist.
// Used by the network scanner, which never probes anything a session could
// not connect to.
func (p *Policy) AllowsAddr(ip net.IP, port int) bool {
	s := p.Get()
	return portAllowed(s.AllowedPorts, port) && ipAllowed(s.AllowedDestinations, ip)
}

// ValidHostname reports whether s is a syntactically acceptable hostname or IP.
func ValidHostname(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	if s == "" || len(s) > 253 || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return true
}

// Authorize resolves host and returns the single IP address the gateway may
// connect to, or a classified Failure. Returning the IP (rather than the
// name) pins the decision: the gateway never re-resolves, so a DNS answer
// cannot change between the check and the connection.
func (p *Policy) Authorize(ctx context.Context, host string, port int) (net.IP, *Failure) {
	s := p.Get()
	if !ValidHostname(host) {
		return nil, Fail(CatConfig, "invalid hostname")
	}
	if !portAllowed(s.AllowedPorts, port) {
		return nil, Fail(CatForbidden, "port %d is not in the administrator's list of permitted ports", port)
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(rctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, Fail(CatDNS, "could not resolve %q", host)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	nameOK := hostPatternAllowed(s.AllowedDestinations, strings.ToLower(host))
	for _, ip := range ips {
		if ipAllowed(s.AllowedDestinations, ip) {
			return ip, nil
		}
		// A hostname rule approves ordinary addresses only. Loopback,
		// link-local and similar ranges always need an explicit IP rule, so
		// an approved name cannot be pointed at the gateway's own services.
		if nameOK && !sensitive(ip) {
			return ip, nil
		}
	}
	return nil, Fail(CatForbidden, "%s is not in the administrator's list of allowed destinations", host)
}

func sensitive(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func portAllowed(rules []string, port int) bool {
	for _, r := range rules {
		if lo, hi, err := parsePortRange(r); err == nil && port >= lo && port <= hi {
			return true
		}
	}
	return false
}

func ipAllowed(rules []string, ip net.IP) bool {
	for _, r := range rules {
		if strings.Contains(r, "/") {
			if _, n, err := net.ParseCIDR(r); err == nil && n.Contains(ip) {
				return true
			}
		} else if rip := net.ParseIP(r); rip != nil && rip.Equal(ip) {
			return true
		}
	}
	return false
}

func hostPatternAllowed(rules []string, host string) bool {
	if net.ParseIP(host) != nil {
		return false
	}
	for _, r := range rules {
		if strings.Contains(r, "/") || net.ParseIP(r) != nil {
			continue
		}
		if strings.HasPrefix(r, "*.") {
			if strings.HasSuffix(host, r[1:]) {
				return true
			}
		} else if r == host {
			return true
		}
	}
	return false
}

// Dial opens a TCP connection to an already-authorized address and
// classifies any failure.
func Dial(ctx context.Context, ip net.IP, port int, timeout time.Duration) (net.Conn, *Failure) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, ClassifyDial(err)
	}
	return conn, nil
}

// ClassifyDial turns a dial error into a failure category.
func ClassifyDial(err error) *Failure {
	var nerr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return Fail(CatCancelled, "connection attempt cancelled")
	case errors.Is(err, syscall.ECONNREFUSED):
		return Fail(CatRefused, "TCP connection refused")
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTDOWN):
		return Fail(CatUnreachable, "no route to host")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &nerr) && nerr.Timeout():
		return Fail(CatTimeout, "no response before the connection timeout")
	}
	return Fail(CatUnreachable, "%s", strings.TrimPrefix(err.Error(), "dial tcp "))
}
