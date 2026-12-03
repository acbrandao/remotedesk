package gateway

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/store"
)

const replayBytes = 256 * 1024

// hostKeyAlgos makes the server present the key type we already trust, so a
// host offering several key types is not reported as "changed".
func hostKeyAlgos(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

// sshAuth builds the authentication methods for a connection. ask is used
// when the user chose to be prompted (or stored no password); it returns
// false if the user cancelled.
func sshAuth(o Options, sec Secrets, ask func(label string) (string, bool)) ([]ssh.AuthMethod, *np.Failure) {
	method := o.Str("auth_method", "password")
	if method == "key" {
		if strings.TrimSpace(sec.PrivateKey) == "" {
			return nil, np.Fail(np.CatConfig, "no private key is stored for this connection")
		}
		var signer ssh.Signer
		var err error
		if sec.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(sec.PrivateKey), []byte(sec.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(sec.PrivateKey))
		}
		if err != nil {
			var missing *ssh.PassphraseMissingError
			if errors.As(err, &missing) {
				return nil, np.Fail(np.CatConfig, "the private key is encrypted but no passphrase is stored")
			}
			return nil, np.Fail(np.CatConfig, "the private key could not be read (wrong passphrase or unsupported format)")
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	// The password is sent at most once per connection attempt, whichever of
	// "password" or "keyboard-interactive" the server offers first, so a
	// wrong password is never retried automatically.
	used := false
	password := func() (string, error) {
		if used {
			return "", errPasswordUsed
		}
		used = true
		if method != "prompt" && sec.Password != "" {
			return sec.Password, nil
		}
		if ask == nil {
			return "", errors.New("no password available")
		}
		pw, ok := ask("Password")
		if !ok {
			return "", errors.New("cancelled")
		}
		return pw, nil
	}
	return []ssh.AuthMethod{
		ssh.PasswordCallback(password),
		ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				pw, err := password()
				if err != nil {
					return nil, err
				}
				answers[i] = pw
			}
			return answers, nil
		}),
	}, nil
}

var errPasswordUsed = errors.New("ssh: password already rejected")

// classifySSH turns a handshake error into a failure category.
func classifySSH(err error) *np.Failure {
	msg := err.Error()
	var nerr net.Error
	switch {
	case strings.Contains(msg, "unable to authenticate"), strings.Contains(msg, "no supported methods remain"),
		strings.Contains(msg, errPasswordUsed.Error()), strings.Contains(msg, "unexpected message type 51"):
		return np.Fail(np.CatAuth, "the SSH server rejected the credentials")
	case strings.Contains(msg, "no common algorithm"):
		return np.Fail(np.CatProtocol, "no common SSH algorithms with the server (%s)", strings.TrimPrefix(msg, "ssh: handshake failed: "))
	case errors.As(err, &nerr) && nerr.Timeout():
		return np.Fail(np.CatTimeout, "the SSH handshake did not complete in time")
	}
	return np.Fail(np.CatProtocol, "SSH handshake failed: %s", sanitizeBanner(strings.TrimPrefix(msg, "ssh: handshake failed: ")))
}

func (s *Session) runSSH() *np.Failure {
	c := s.Conn
	s.setStage("validating")
	if c.Username == "" {
		return np.Fail(np.CatConfig, "an SSH username is required")
	}
	secrets, err := OpenSecrets(s.mgr.Sealer, c)
	if err != nil {
		return np.Fail(np.CatConfig, "stored credentials could not be decrypted; re-enter them in the connection settings")
	}
	opts := ParseOptions(c.Options)
	timeout := s.timeout()

	var tcp net.Conn
	suspend := func() { _ = tcp.SetDeadline(time.Time{}) } // while the user is deciding
	resume := func() { _ = tcp.SetDeadline(time.Now().Add(timeout)) }

	ask := func(label string) (string, bool) {
		suspend()
		defer resume()
		s.emit(controlFrame(map[string]any{"t": "prompt", "fields": []map[string]any{{"name": "password", "label": label, "secret": true}},
			"title": c.Username + "@" + c.Hostname}))
		msg, ok := s.await("answer", 3*time.Minute)
		if !ok || msg["cancel"] == true {
			return "", false
		}
		values, _ := msg["values"].(map[string]any)
		pw, _ := values["password"].(string)
		return pw, true
	}
	auth, f := sshAuth(opts, secrets, ask)
	if f != nil {
		return f
	}

	s.setStage("authenticating")
	ip, f := s.mgr.Policy.Authorize(s.ctx, c.Hostname, c.Port)
	if f != nil {
		return f
	}

	s.setStage("gateway")
	s.setStage("host")
	tcp, f = np.Dial(s.ctx, ip, c.Port, timeout)
	if f != nil {
		return f
	}
	s.onClose(func() { tcp.Close() })

	var hostKeyFailure *np.Failure
	cfg := &ssh.ClientConfig{
		User: c.Username,
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			hostKeyFailure = s.verifyHostKey(key, suspend, resume)
			if hostKeyFailure != nil {
				return errors.New("host key rejected")
			}
			return nil
		},
	}
	known, kerr := s.mgr.Store.KnownHost(s.User.ID, c.Hostname, c.Port)
	if kerr == nil {
		cfg.HostKeyAlgorithms = hostKeyAlgos(known.KeyType)
	}
	resume()
	sc, chans, reqs, err := ssh.NewClientConn(tcp, net.JoinHostPort(ip.String(), strconv.Itoa(c.Port)), cfg)
	if err != nil {
		switch {
		case s.ctx.Err() != nil:
			return np.Fail(np.CatCancelled, "cancelled")
		case hostKeyFailure != nil:
			return hostKeyFailure
		case kerr == nil && strings.Contains(err.Error(), "no common algorithm for host key"):
			return np.Fail(np.CatHostKey, "the server no longer offers the trusted %s host key. Remove the trusted key under Account Settings to verify the new one.", known.KeyType)
		}
		return classifySSH(err)
	}
	suspend()
	client := ssh.NewClient(sc, chans, reqs)
	s.onClose(func() { client.Close() })

	s.setStage("initializing")
	sess, err := client.NewSession()
	if err != nil {
		return np.Fail(np.CatProtocol, "the server refused to open a session channel")
	}
	cols, rows := clamp(s.req.Cols, 10, 500, 80), clamp(s.req.Rows, 5, 300, 24)
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 115200, ssh.TTY_OP_OSPEED: 115200}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		return np.Fail(np.CatProtocol, "the server refused to allocate a terminal")
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		return np.Fail(np.CatProtocol, "the server refused to start a shell")
	}

	s.mu.Lock()
	s.holdable = true
	// Recent output is kept so a browser that reconnects can redraw the
	// terminal. Attach calls replay with s.mu already held.
	s.replay = func() []byte { return append([]byte(nil), s.ring...) }
	s.input = func(f Frame) {
		if len(f.Data) == 0 {
			return
		}
		s.touch()
		if _, err := stdin.Write(f.Data); err != nil {
			s.Close(np.CatDropped, "the SSH connection was lost")
		}
	}
	s.control = func(msg map[string]any) {
		if msg["t"] == "resize" {
			cv, _ := msg["cols"].(float64)
			rv, _ := msg["rows"].(float64)
			_ = sess.WindowChange(clamp(int(rv), 5, 300, 24), clamp(int(cv), 10, 500, 80))
		}
	}
	s.mu.Unlock()
	s.markActive(base64.RawStdEncoding.EncodeToString(sc.SessionID())[:16])

	go s.sshKeepalive(client, time.Duration(clamp(opts.Int("keepalive_sec", 30), 5, 600, 30))*time.Second)
	go func() {
		err := sess.Wait()
		detail := "the shell exited"
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			detail = fmt.Sprintf("the shell exited with status %d", exit.ExitStatus())
		} else if err != nil {
			s.Close(np.CatDropped, "the SSH connection was lost")
			return
		}
		// Give the reader a moment to flush the final output.
		time.Sleep(150 * time.Millisecond)
		s.Close(np.CatRemoteClose, detail)
	}()

	buf := make([]byte, 32*1024)
	for {
		n, err := stdout.Read(buf)
		if n > 0 {
			s.emitHeld(Frame{Binary: true, Data: append([]byte(nil), buf[:n]...)})
		}
		if err != nil {
			return nil // sess.Wait reports the reason
		}
	}
}

// emitHeld delivers output to the attached transport, never blocking: when
// no browser is attached the data lives on in the replay buffer, and a
// transport that cannot keep up is dropped so it re-attaches and redraws.
func (s *Session) emitHeld(f Frame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ring = append(s.ring, f.Data...)
	if len(s.ring) > replayBytes {
		s.ring = append(s.ring[:0], s.ring[len(s.ring)-replayBytes:]...)
	}
	if s.att == nil {
		return
	}
	select {
	case s.out <- f:
	default:
		s.att.stop()
	}
}

func (s *Session) sshKeepalive(client *ssh.Client, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			done := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil {
					s.Close(np.CatDropped, "the SSH server stopped responding")
					return
				}
			case <-time.After(20 * time.Second):
				s.Close(np.CatDropped, "the SSH server stopped responding")
				return
			case <-s.ctx.Done():
				return
			}
		}
	}
}

// verifyHostKey enforces trust-on-first-use with explicit approval: an
// unknown or changed key is shown to the user and nothing proceeds until
// they accept it. Keys are never trusted silently.
func (s *Session) verifyHostKey(key ssh.PublicKey, suspend, resume func()) *np.Failure {
	c := s.Conn
	encoded := base64.StdEncoding.EncodeToString(key.Marshal())
	fp := ssh.FingerprintSHA256(key)
	known, err := s.mgr.Store.KnownHost(s.User.ID, c.Hostname, c.Port)
	status := "unknown"
	previous := ""
	if err == nil {
		if known.PublicKey == encoded {
			return nil
		}
		status, previous = "changed", known.Fingerprint
		s.mgr.Store.Audit(s.User.ID, "hostkey.mismatch", c.ID, s.SourceIP, c.Hostname+" presented "+fp+", expected "+previous)
	}
	suspend()
	defer resume()
	s.emit(controlFrame(map[string]any{"t": "hostkey", "status": status, "host": c.Hostname, "port": c.Port,
		"key_type": key.Type(), "fingerprint": fp, "previous": previous}))
	msg, ok := s.await("hostkey", 3*time.Minute)
	if !ok || msg["accept"] != true {
		if status == "changed" {
			return np.Fail(np.CatHostKey, "the host key for %s has changed and was not accepted (%s)", c.Hostname, fp)
		}
		return np.Fail(np.CatHostKey, "the host key for %s was not accepted (%s)", c.Hostname, fp)
	}
	if err := s.mgr.Store.TrustHost(s.User.ID, c.Hostname, c.Port, key.Type(), fp, encoded); err != nil {
		return np.Fail(np.CatInternal, "could not save the trusted host key")
	}
	s.mgr.Store.Audit(s.User.ID, "hostkey.trust", c.ID, s.SourceIP, c.Hostname+" "+key.Type()+" "+fp)
	return nil
}

// ---------- connection test ----------

type TestStep struct {
	Label  string `json:"label"`
	Status string `json:"status"` // ok, fail, skip
	Detail string `json:"detail"`
}

type TestResult struct {
	OK      bool        `json:"ok"`
	Steps   []TestStep  `json:"steps"`
	Failure *np.Failure `json:"failure,omitempty"`
}

// Test checks a connection's settings without opening a desktop or shell:
// policy, DNS, TCP reachability, the service greeting and - for SSH hosts
// whose key is already trusted - authentication.
func (m *Manager) Test(ctx context.Context, userID int64, c *store.Connection, sec Secrets) TestResult {
	var res TestResult
	add := func(label, status, detail string) { res.Steps = append(res.Steps, TestStep{label, status, detail}) }
	fail := func(label string, f *np.Failure) TestResult {
		add(label, "fail", f.Detail)
		res.Failure = f
		return res
	}
	timeout := time.Duration(m.Policy.Get().ConnectTimeoutSec) * time.Second
	if timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	ip, f := m.Policy.Authorize(ctx, c.Hostname, c.Port)
	if f != nil {
		return fail("Destination allowed", f)
	}
	add("Destination allowed", "ok", ip.String()+":"+strconv.Itoa(c.Port))
	if c.Protocol == "web" {
		return m.testWeb(ctx, c, ip, timeout, res)
	}
	probe := Probe(ctx, ip, c.Port, c.Protocol, timeout)
	if probe.Failure != nil {
		return fail("Service reachable", probe.Failure)
	}
	add("Service reachable", "ok", fmt.Sprintf("%s (%d ms)", probe.Banner, probe.LatencyMS))
	if c.Protocol != "ssh" {
		add("Authentication", "skip", "verified when you connect; "+strings.ToUpper(c.Protocol)+" logins cannot be checked without opening a session")
		res.OK = true
		return res
	}

	// SSH: inspect the host key first; only authenticate to a trusted host.
	known, kerr := m.Store.KnownHost(userID, c.Hostname, c.Port)
	opts := ParseOptions(c.Options)
	auth, af := sshAuth(opts, sec, nil)
	var seen ssh.PublicKey
	trusted := false
	cfg := &ssh.ClientConfig{User: c.Username, Auth: auth, Timeout: timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = key
			if kerr == nil && known.PublicKey == base64.StdEncoding.EncodeToString(key.Marshal()) {
				trusted = true
				return nil
			}
			return errors.New("untrusted")
		}}
	if kerr == nil {
		cfg.HostKeyAlgorithms = hostKeyAlgos(known.KeyType)
	}
	tcp, f := np.Dial(ctx, ip, c.Port, timeout)
	if f != nil {
		return fail("Host key", f)
	}
	defer tcp.Close()
	_ = tcp.SetDeadline(time.Now().Add(timeout))
	sc, _, _, err := ssh.NewClientConn(tcp, net.JoinHostPort(ip.String(), strconv.Itoa(c.Port)), cfg)
	if sc != nil {
		defer sc.Close()
	}
	switch {
	case seen == nil && err != nil:
		return fail("Host key", classifySSH(err))
	case !trusted && kerr == nil:
		return fail("Host key", np.Fail(np.CatHostKey, "the host key has CHANGED: now %s, trusted %s", ssh.FingerprintSHA256(seen), known.Fingerprint))
	case !trusted:
		add("Host key", "skip", "not yet trusted: "+seen.Type()+" "+ssh.FingerprintSHA256(seen)+". You will be asked to review it on first connect.")
		add("Authentication", "skip", "credentials are only sent to hosts whose key you have trusted")
		res.OK = true
		return res
	}
	add("Host key", "ok", "matches trusted key "+known.Fingerprint)
	if af != nil {
		return fail("Authentication", af)
	}
	if opts.Str("auth_method", "password") == "prompt" || (opts.Str("auth_method", "password") == "password" && sec.Password == "") {
		add("Authentication", "skip", "no stored password; you will be prompted when connecting")
		res.OK = true
		return res
	}
	if err != nil {
		return fail("Authentication", classifySSH(err))
	}
	add("Authentication", "ok", "logged in as "+c.Username)
	res.OK = true
	return res
}
