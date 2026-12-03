package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/store"
)

// WebTarget returns the scheme, the Host header value (hostname plus port
// when not the scheme's default) and the start path of a web connection.
func WebTarget(c *store.Connection) (scheme, host, path string) {
	o := ParseOptions(c.Options)
	scheme = "https"
	if o.Str("scheme", "https") == "http" {
		scheme = "http"
	}
	host = c.Hostname
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	if (scheme == "https" && c.Port != 443) || (scheme == "http" && c.Port != 80) {
		host += ":" + strconv.Itoa(c.Port)
	}
	path = o.Str("path", "/")
	return
}

// WebTransport dials only the pre-authorized IP address of a web connection,
// whatever the request says, and presents the configured hostname for TLS.
// LAN appliances often use self-signed certificates and old TLS versions,
// so "ignore_cert" (the default) also widens the accepted protocol versions.
func WebTransport(ip net.IP, c *store.Connection, dialTimeout time.Duration) *http.Transport {
	o := ParseOptions(c.Options)
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(c.Port))
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	cfg := &tls.Config{}
	if net.ParseIP(c.Hostname) == nil {
		cfg.ServerName = c.Hostname
	}
	if o.Bool("ignore_cert", true) {
		cfg.InsecureSkipVerify = true
		cfg.MinVersion = tls.VersionTLS10
		for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			cfg.CipherSuites = append(cfg.CipherSuites, cs.ID)
		}
	}
	return &http.Transport{
		DialContext:           func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "tcp", addr) },
		TLSClientConfig:       cfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}
}

// ClassifyWeb turns an upstream HTTP error into a failure category.
func ClassifyWeb(err error) *np.Failure {
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var nerr *net.OpError
	switch {
	case errors.As(err, &cert), errors.As(err, &unknown), errors.As(err, &host):
		return np.Fail(np.CatHostKey, "the web server's certificate is not trusted (%s). Turn on \"Accept self-signed certificates\" if this is expected.", sanitizeBanner(err.Error()))
	case errors.As(err, &nerr) && nerr.Op == "dial":
		return np.ClassifyDial(nerr)
	case strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "first record does not look like a TLS handshake"):
		return np.Fail(np.CatProtocol, "TLS handshake failed (%s). If the device only speaks plain HTTP, change the address to http://", sanitizeBanner(err.Error()))
	case strings.Contains(err.Error(), "malformed HTTP response"):
		return np.Fail(np.CatProtocol, "the device answered, but not with HTTP. If it uses HTTPS, change the address to https://")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return np.Fail(np.CatTimeout, "the web server did not respond in time")
	}
	return np.Fail(np.CatProtocol, "%s", sanitizeBanner(err.Error()))
}

func (m *Manager) testWeb(ctx context.Context, c *store.Connection, ip net.IP, timeout time.Duration, res TestResult) TestResult {
	scheme, host, path := WebTarget(c)
	tr := WebTransport(ip, c, timeout)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+path, nil)
	req.Header.Set("User-Agent", "RemoteDesk connection test")
	resp, err := client.Do(req)
	if err != nil {
		f := ClassifyWeb(err)
		res.Steps = append(res.Steps, TestStep{"Web server", "fail", f.Detail})
		res.Failure = f
		return res
	}
	resp.Body.Close()
	detail := resp.Status
	if s := resp.Header.Get("Server"); s != "" {
		detail += " · " + sanitizeBanner(s)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		detail += " · redirects to " + sanitizeBanner(loc)
	}
	res.Steps = append(res.Steps, TestStep{"Web server", "ok", detail})
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		inter := x509.NewCertPool()
		for _, ic := range resp.TLS.PeerCertificates[1:] {
			inter.AddCert(ic)
		}
		name := c.Hostname
		_, verr := leaf.Verify(x509.VerifyOptions{DNSName: name, Intermediates: inter})
		subject := leaf.Subject.CommonName
		if subject == "" && len(leaf.DNSNames) > 0 {
			subject = leaf.DNSNames[0]
		}
		info := fmt.Sprintf("%s, expires %s", sanitizeBanner(subject), leaf.NotAfter.Format("2006-01-02"))
		if verr == nil {
			res.Steps = append(res.Steps, TestStep{"Certificate", "ok", "trusted · " + info})
		} else {
			res.Steps = append(res.Steps, TestStep{"Certificate", "skip", "not publicly trusted (self-signed or private CA), accepted by your settings · " + info})
		}
	}
	res.OK = true
	return res
}
