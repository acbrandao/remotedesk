package gateway

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/store"
)

// runGuac establishes an RDP or VNC session through guacd and relays it.
func (s *Session) runGuac() *np.Failure {
	c := s.Conn
	s.setStage("validating")
	secrets, err := OpenSecrets(s.mgr.Sealer, c)
	if err != nil {
		return np.Fail(np.CatConfig, "stored credentials could not be decrypted; re-enter them in the connection settings")
	}

	s.setStage("authenticating")
	ip, f := s.mgr.Policy.Authorize(s.ctx, c.Hostname, c.Port)
	if f != nil {
		return f
	}

	s.setStage("gateway")
	timeout := s.timeout()
	d := net.Dialer{Timeout: 5 * time.Second}
	gconn, err := d.DialContext(s.ctx, "tcp", s.mgr.GuacdAddr)
	if err != nil {
		if s.ctx.Err() != nil {
			return np.Fail(np.CatCancelled, "cancelled")
		}
		return np.Fail(np.CatGateway, "guacd is not reachable: %s", np.ClassifyDial(err).Detail)
	}
	s.onClose(func() { gconn.Close() })

	s.setStage("host")
	// Preflight: confirm the service port answers before guacd starts its
	// own (slow, retrying) connection, so refusals and unreachable hosts are
	// reported precisely and quickly.
	if pc, f := np.Dial(s.ctx, ip, c.Port, timeout); f != nil {
		return f
	} else {
		pc.Close()
	}
	reader := &guacReader{conn: gconn}
	ci := clientInfo{Width: clamp(s.req.Width, 320, 8192, 1280), Height: clamp(s.req.Height, 240, 8192, 800),
		DPI: clamp(s.req.DPI, 48, 384, 96), Audio: limitList(s.req.Audio), Image: limitList(s.req.Image), Timezone: s.req.Timezone}
	opts := ParseOptions(c.Options)
	if w, h := opts.Int("width", 0), opts.Int("height", 0); w > 0 && h > 0 {
		ci.Width, ci.Height = clamp(w, 320, 8192, 1280), clamp(h, 240, 8192, 800)
	}
	if dpi := opts.Int("dpi", 0); dpi > 0 {
		ci.DPI = clamp(dpi, 48, 384, 96)
	}
	params := guacParams(c, opts, secrets, ip, int(timeout.Seconds()))
	gid, err := guacHandshake(gconn, reader, c.Protocol, params, ci, timeout+5*time.Second)
	if err != nil {
		if s.ctx.Err() != nil {
			return np.Fail(np.CatCancelled, "cancelled")
		}
		var ge *guacStatusError
		if errors.As(err, &ge) {
			return s.classifyGuacError(ge, ip)
		}
		return np.Fail(np.CatGateway, "guacd handshake failed: %v", err)
	}

	// guacd has accepted the connection and is now contacting the remote
	// host. The session only counts as connected once guacd sends its first
	// "sync", i.e. a frame of the remote desktop actually exists.
	s.setStage("initializing")
	var wmu sync.Mutex
	s.mu.Lock()
	s.input = func(f Frame) {
		if f.Binary || len(f.Data) == 0 {
			return
		}
		if bytes.HasPrefix(f.Data, []byte("3.key,")) || bytes.HasPrefix(f.Data, []byte("5.mouse,")) || bytes.HasPrefix(f.Data, []byte("5.touch,")) {
			s.touch()
		}
		wmu.Lock()
		_ = gconn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_, err := gconn.Write(f.Data)
		wmu.Unlock()
		if err != nil {
			s.Close(np.CatGateway, "lost connection to guacd")
		}
	}
	s.mu.Unlock()

	return s.pumpGuac(reader, gid, ip)
}

// pumpGuac relays guacd output to the browser in whole-instruction batches.
func (s *Session) pumpGuac(r *guacReader, gid string, ip net.IP) *np.Failure {
	for {
		// Find the run of complete instructions currently buffered.
		end := 0
		for end < len(r.buf) {
			n, os, oe, err := scanInstruction(r.buf[end:])
			if err != nil {
				return np.Fail(np.CatProtocol, "invalid data received from guacd")
			}
			if n == 0 {
				break
			}
			op := r.buf[end+os : end+oe]
			if string(op) == "error" {
				if end > 0 {
					s.emit(Frame{Data: append([]byte(nil), r.buf[:end]...)})
				}
				el := parseInstruction(r.buf[end : end+n])
				ge, _ := guacError(el).(*guacStatusError)
				if ge == nil {
					ge = &guacStatusError{Message: "unknown error"}
				}
				return s.classifyGuacError(ge, ip)
			}
			if string(op) == "sync" && !s.isActive() {
				s.markActive(gid)
			}
			end += n
		}
		if end > 0 {
			if !s.emit(Frame{Data: append([]byte(nil), r.buf[:end]...)}) {
				return nil
			}
			r.buf = append(r.buf[:0], r.buf[end:]...)
		}
		if err := r.fill(); err != nil {
			if s.ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, io.EOF) {
				if s.isActive() {
					return np.Fail(np.CatRemoteClose, "the remote session ended")
				}
				return s.refine(np.Fail(np.CatRemoteClose, "the remote host closed the connection during setup"), ip)
			}
			return np.Fail(np.CatGateway, "lost connection to guacd")
		}
	}
}

// classifyGuacError maps a guacd status code to a failure category.
// See the Guacamole protocol reference, "Status codes".
func (s *Session) classifyGuacError(ge *guacStatusError, ip net.IP) *np.Failure {
	msg := ge.Message + " (guacd status " + strconv.Itoa(ge.Code) + ")"
	active := s.isActive()
	switch ge.Code {
	case 0x0301, 0x0303: // CLIENT_UNAUTHORIZED, CLIENT_FORBIDDEN
		return np.Fail(np.CatAuth, "%s", msg)
	case 0x0202, 0x0308: // UPSTREAM_TIMEOUT, CLIENT_TIMEOUT
		if active {
			return np.Fail(np.CatDropped, "%s", msg)
		}
		return s.refine(np.Fail(np.CatTimeout, "%s", msg), ip)
	case 0x0205: // SESSION_CONFLICT
		return np.Fail(np.CatRemoteClose, "the session was taken over by another login. %s", msg)
	case 0x0206: // SESSION_TIMEOUT
		return np.Fail(np.CatRemoteClose, "the remote host ended the session after its own time limit. %s", msg)
	case 0x0207: // SESSION_CLOSED
		if !active {
			// guacd reports most RDP setup failures (security or TLS
			// mismatch, NLA rejection) as SESSION_CLOSED; probe for the cause.
			return s.refine(np.Fail(np.CatProtocol, "%s", msg), ip)
		}
		return np.Fail(np.CatRemoteClose, "the session was closed on the remote host. %s", msg)
	case 0x0203, 0x0204, 0x0201, 0x0200: // UPSTREAM_NOT_FOUND / UNAVAILABLE / ERROR, SERVER_ERROR
		if active {
			return np.Fail(np.CatDropped, "%s", msg)
		}
		return s.refine(np.Fail(np.CatUnreachable, "%s", msg), ip)
	}
	if active {
		return np.Fail(np.CatDropped, "%s", msg)
	}
	return np.Fail(np.CatProtocol, "%s", msg)
}

// refine runs a quick diagnostic probe after guacd reports a vague failure,
// so the user is told whether the host was unreachable, refused the
// connection, or answered but rejected the session.
func (s *Session) refine(f *np.Failure, ip net.IP) *np.Failure {
	if s.ctx.Err() != nil {
		return f
	}
	res := Probe(s.ctx, ip, s.Conn.Port, s.Conn.Protocol, 4*time.Second)
	if res.Failure != nil {
		return np.Fail(res.Failure.Category, "%s; %s", res.Failure.Detail, f.Detail)
	}
	if s.Conn.Protocol == "vnc" {
		return np.Fail(np.CatAuth, "the VNC server is reachable (%s) but rejected the session, which usually means a wrong password; %s", res.Banner, f.Detail)
	}
	if s.Conn.Protocol == "rdp" {
		return np.Fail(np.CatProtocol, "the RDP server is reachable (%s) but the session could not be negotiated; check the security mode, username and password, and that the remote desktop is not locked to another session; %s", res.Banner, f.Detail)
	}
	return np.Fail(np.CatProtocol, "the service is reachable but the session could not be negotiated (check the security mode and credentials); %s", f.Detail)
}

// guacParams translates a stored connection into guacd connection arguments.
// The hostname is always the pre-authorized IP address.
func guacParams(c *store.Connection, o Options, sec Secrets, ip net.IP, timeoutSec int) map[string]string {
	b := func(v bool) string {
		if v {
			return "true"
		}
		return ""
	}
	p := map[string]string{"hostname": ip.String(), "port": strconv.Itoa(c.Port)}
	prompt := o.Bool("prompt_credentials", false)
	if !prompt {
		p["username"], p["password"] = c.Username, sec.Password
	} else if c.Username != "" {
		p["username"] = c.Username
	}
	if depth := o.Int("color_depth", 0); depth == 8 || depth == 16 || depth == 24 || depth == 32 {
		p["color-depth"] = strconv.Itoa(depth)
	}
	switch o.Str("clipboard", "both") {
	case "none":
		p["disable-copy"], p["disable-paste"] = "true", "true"
	case "copy": // remote -> local only
		p["disable-paste"] = "true"
	case "paste": // local -> remote only
		p["disable-copy"] = "true"
	}
	switch c.Protocol {
	case "rdp":
		p["domain"] = o.Str("domain", "")
		p["security"] = o.Str("security", "any")
		p["ignore-cert"] = b(o.Bool("ignore_cert", true))
		p["timeout"] = strconv.Itoa(timeoutSec)
		if o.Bool("dynamic_resize", true) {
			p["resize-method"] = "display-update"
		}
		p["enable-wallpaper"] = b(o.Bool("enable_wallpaper", false))
		p["enable-font-smoothing"] = b(o.Bool("enable_font_smoothing", true))
		p["enable-theming"] = b(o.Bool("enable_theming", true))
		p["enable-full-window-drag"] = b(o.Bool("enable_full_window_drag", false))
		p["enable-desktop-composition"] = b(o.Bool("enable_desktop_composition", false))
		p["enable-menu-animations"] = b(o.Bool("enable_menu_animations", false))
		p["disable-audio"] = b(o.Bool("disable_audio", false))
		p["server-layout"] = o.Str("server_layout", "")
		p["console"] = b(o.Bool("console", false))
	case "vnc":
		p["cursor"] = o.Str("cursor", "")
		p["read-only"] = b(o.Bool("read_only", false))
		p["swap-red-blue"] = b(o.Bool("swap_red_blue", false))
	}
	return p
}

func clamp(v, lo, hi, def int) int {
	if v == 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// limitList bounds client-supplied mimetype lists.
func limitList(in []string) []string {
	out := []string{}
	for _, v := range in {
		if len(out) < 16 && len(v) > 0 && len(v) < 64 {
			out = append(out, v)
		}
	}
	return out
}
