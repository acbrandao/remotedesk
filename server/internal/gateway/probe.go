package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	np "remotedesk/internal/netpolicy"
)

// ProbeResult is the outcome of a lightweight reachability check.
type ProbeResult struct {
	Failure   *np.Failure
	Banner    string // what the service announced, when it speaks first
	LatencyMS int64
}

// Probe checks that the expected service answers on ip:port without opening
// a session: it reads the SSH or VNC greeting, or performs the first step
// of the RDP connection sequence.
func Probe(ctx context.Context, ip net.IP, port int, protocol string, timeout time.Duration) ProbeResult {
	return ProbeSplit(ctx, ip, port, protocol, timeout, timeout)
}

// ProbeSplit is Probe with separate limits for the TCP connect and for the
// protocol greeting (the scanner uses a short connect timeout).
func ProbeSplit(ctx context.Context, ip net.IP, port int, protocol string, dialTimeout, timeout time.Duration) ProbeResult {
	start := time.Now()
	conn, f := np.Dial(ctx, ip, port, dialTimeout)
	if f != nil {
		return ProbeResult{Failure: f}
	}
	defer conn.Close()
	res := ProbeResult{LatencyMS: time.Since(start).Milliseconds()}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	switch protocol {
	case "ssh", "vnc":
		n, err := conn.Read(buf)
		line := strings.TrimSpace(strings.SplitN(string(buf[:n]), "\n", 2)[0])
		want := map[string]string{"ssh": "SSH-", "vnc": "RFB "}[protocol]
		switch {
		case err != nil && n == 0:
			res.Failure = np.Fail(np.CatProtocol, "port %d accepted the connection but sent no %s greeting", port, strings.ToUpper(protocol))
		case !strings.HasPrefix(line, want):
			res.Failure = np.Fail(np.CatProtocol, "port %d is open but is not speaking %s", port, strings.ToUpper(protocol))
		default:
			res.Banner = sanitizeBanner(line)
		}
	case "rdp":
		res.Banner, res.Failure = probeRDP(conn, port)
	}
	return res
}

func sanitizeBanner(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, s)
}

// RDP negotiation protocol flags (MS-RDPBCGR 2.2.1.1.1).
const (
	rdpProtoRDP      = 0x0
	rdpProtoSSL      = 0x1
	rdpProtoHybrid   = 0x2
	rdpProtoRDSTLS   = 0x4
	rdpProtoHybridEx = 0x8
)

var rdpNegFailures = map[uint32]string{
	1: "the server requires TLS security",
	2: "the server does not allow TLS security",
	3: "the server has no certificate for TLS",
	4: "inconsistent negotiation flags",
	5: "the server requires NLA (CredSSP); set Security to NLA or Any and save a username and password",
	6: "the server requires TLS with a client certificate",
}

// probeRDP sends an X.224 Connection Request offering TLS, NLA and NLA-EX,
// reports which security protocol the server picked and, for TLS-based
// protocols, which TLS version it accepts.
func probeRDP(conn net.Conn, port int) (string, *np.Failure) {
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, byte(rdpProtoSSL | rdpProtoHybrid | rdpProtoHybridEx), 0x00, 0x00, 0x00}
	if _, err := conn.Write(req); err != nil {
		return "", np.Fail(np.CatProtocol, "port %d closed the connection during the RDP handshake", port)
	}
	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if n < 4 || !bytes.HasPrefix(buf[:n], []byte{0x03, 0x00}) {
		return "", np.Fail(np.CatProtocol, "port %d is open but did not answer as an RDP server", port)
	}
	if n < 19 {
		// Legacy server without negotiation support: standard RDP security.
		return "RDP server (standard RDP security only)", nil
	}
	typ, value := buf[11], binary.LittleEndian.Uint32(buf[15:19])
	if typ == 0x03 { // RDP_NEG_FAILURE
		reason := rdpNegFailures[value]
		if reason == "" {
			reason = fmt.Sprintf("negotiation failure code %d", value)
		}
		return "", np.Fail(np.CatProtocol, "RDP server rejected the security negotiation: %s", reason)
	}
	var name string
	switch value {
	case rdpProtoRDP:
		return "RDP server (standard RDP security)", nil
	case rdpProtoSSL:
		name = "TLS"
	case rdpProtoHybrid:
		name = "NLA"
	case rdpProtoHybridEx:
		name = "NLA (extended)"
	case rdpProtoRDSTLS:
		name = "RDSTLS"
	default:
		name = fmt.Sprintf("protocol %#x", value)
	}
	banner := "RDP server, security " + name
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // probe only reads the negotiated version
	if err := tc.Handshake(); err != nil {
		return banner + ", TLS handshake failed", nil
	}
	ver := tls.VersionName(tc.ConnectionState().Version)
	banner += ", " + ver
	return banner, nil
}
