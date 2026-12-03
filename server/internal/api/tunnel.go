package api

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"remotedesk/internal/gateway"
	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/security"
	"remotedesk/internal/store"
)

// The browser reaches a gateway session only through these endpoints. They
// sit behind the session cookie, verify the page origin, and require the
// CSRF token again inside the first message, so a session is authorized
// before any gateway connection is allocated. guacd itself is never
// reachable from the browser.

var upgrader = websocket.Upgrader{
	ReadBufferSize:  16 * 1024,
	WriteBufferSize: 32 * 1024,
	CheckOrigin: func(r *http.Request) bool {
		return r.Header.Get("Origin") != "" && sameOrigin(r)
	},
}

type openMessage struct {
	T    string `json:"t"`
	CSRF string `json:"csrf"`
	gateway.OpenRequest
}

func closedFrame(f *np.Failure, extra map[string]any) []byte {
	m := map[string]any{"t": "closed", "category": f.Category, "detail": f.Detail, "was_active": false}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	return append([]byte{'#'}, raw...)
}

// openSession creates or resumes the gateway session for an open request.
func (s *Server) openSession(u *store.User, req gateway.OpenRequest, ip string) (*gateway.Session, bool, []byte) {
	if req.Resume != "" {
		sess := s.Gateway.Resume(u, req.Resume)
		if sess == nil {
			return nil, false, closedFrame(np.Fail(np.CatDropped, "the previous remote session no longer exists on the gateway"),
				map[string]any{"resume_failed": true})
		}
		return sess, true, nil
	}
	sess, f := s.Gateway.Open(u, req, ip)
	if f != nil {
		return nil, false, closedFrame(f, nil)
	}
	return sess, false, nil
}

func (s *Server) handleTunnelWS(w http.ResponseWriter, r *http.Request) {
	u, auth := currentUser(r), currentAuth(r)
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade already wrote the error
	}
	defer ws.Close()
	ws.SetReadLimit(4 << 20)

	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, first, err := ws.ReadMessage()
	var open openMessage
	if err != nil || len(first) < 2 || first[0] != '#' || json.Unmarshal(first[1:], &open) != nil || open.T != "open" {
		return
	}
	if subtle.ConstantTimeCompare([]byte(open.CSRF), []byte(auth.CSRF)) != 1 {
		_ = ws.WriteMessage(websocket.TextMessage, closedFrame(np.Fail(np.CatInternal, "session token mismatch; reload the page"), nil))
		return
	}
	sess, resumed, refusal := s.openSession(u, open.OpenRequest, s.clientIP(r))
	if sess == nil {
		_ = ws.WriteMessage(websocket.TextMessage, refusal)
		_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		return
	}
	att := sess.Attach(resumed)
	if !resumed {
		sess.Start()
	}

	const pongWait = 45 * time.Second
	_ = ws.SetReadDeadline(time.Now().Add(pongWait))
	ws.SetPongHandler(func(string) error { return ws.SetReadDeadline(time.Now().Add(pongWait)) })

	// Writer: the only goroutine that writes to the socket.
	go func() {
		defer ws.Close()
		ping := time.NewTicker(15 * time.Second)
		defer ping.Stop()
		write := func(f gateway.Frame) error {
			kind := websocket.TextMessage
			if f.Binary {
				kind = websocket.BinaryMessage
			}
			_ = ws.SetWriteDeadline(time.Now().Add(20 * time.Second))
			return ws.WriteMessage(kind, f.Data)
		}
		for {
			select {
			case f := <-att.Frames:
				if write(f) != nil {
					return
				}
			case <-ping.C:
				// A protocol-level ping keeps idle terminals alive through
				// proxies; the application-level frame lets the page detect
				// a stalled transport.
				_ = ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second))
				if write(gateway.Frame{Data: []byte(`#{"t":"ka"}`)}) != nil {
					return
				}
			case <-att.Done:
				return
			case <-sess.Done():
				// Flush what is queued (including the "closed" notice).
				for {
					select {
					case f := <-att.Frames:
						if write(f) != nil {
							return
						}
						continue
					default:
					}
					break
				}
				_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
				return
			}
		}
	}()

	for {
		kind, data, err := ws.ReadMessage()
		if err != nil {
			break
		}
		_ = ws.SetReadDeadline(time.Now().Add(pongWait))
		sess.ClientFrame(gateway.Frame{Binary: kind == websocket.BinaryMessage, Data: data})
	}
	sess.Detach(att)
}

// ---------- HTTP fallback tunnel ----------
//
// For proxies that cannot carry WebSockets, the same frame stream is
// exposed as long-polling: one request reads queued frames, another posts
// input. Frames are JSON strings; binary frames are "b" + base64.

type httpTunnel struct {
	userID  int64
	sess    *gateway.Session
	att     *gateway.Attachment
	mu      sync.Mutex
	reading bool
	last    time.Time
}

func (s *Server) handleTunnelHTTPOpen(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var req gateway.OpenRequest
	if !readJSON(w, r, &req) {
		return
	}
	sess, resumed, refusal := s.openSession(u, req, s.clientIP(r))
	if sess == nil {
		writeJSON(w, http.StatusOK, map[string]any{"refused": string(refusal)})
		return
	}
	t := &httpTunnel{userID: u.ID, sess: sess, att: sess.Attach(resumed), last: time.Now()}
	tid := security.RandomToken(18)
	s.httpTunnels.Store(tid, t)
	if !resumed {
		sess.Start()
	}
	// Reap the tunnel when the browser stops polling.
	go func() {
		defer s.httpTunnels.Delete(tid)
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-t.att.Done:
				return
			case <-sess.Done():
				time.Sleep(30 * time.Second) // let the last poll collect the close notice
				return
			case <-tick.C:
				t.mu.Lock()
				stale := !t.reading && time.Since(t.last) > 30*time.Second
				t.mu.Unlock()
				if stale {
					sess.Detach(t.att)
					return
				}
			}
		}
	}()
	writeJSON(w, http.StatusOK, map[string]any{"tid": tid})
}

func (s *Server) httpTunnel(w http.ResponseWriter, r *http.Request) *httpTunnel {
	v, ok := s.httpTunnels.Load(r.PathValue("tid"))
	if !ok || v.(*httpTunnel).userID != currentUser(r).ID {
		fail(w, http.StatusNotFound, "not_found", "Tunnel not found.")
		return nil
	}
	return v.(*httpTunnel)
}

func encodeFrame(f gateway.Frame) string {
	if f.Binary {
		return "b" + base64.StdEncoding.EncodeToString(f.Data)
	}
	return string(f.Data)
}

func (s *Server) handleTunnelHTTPRead(w http.ResponseWriter, r *http.Request) {
	t := s.httpTunnel(w, r)
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.reading {
		t.mu.Unlock()
		fail(w, http.StatusConflict, "conflict", "Another read is already in progress.")
		return
	}
	t.reading = true
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.reading, t.last = false, time.Now()
		t.mu.Unlock()
	}()

	out := []string{}
	size := 0
	take := func(f gateway.Frame) {
		e := encodeFrame(f)
		out = append(out, e)
		size += len(e)
	}
	drain := func() {
		for size < 512*1024 {
			select {
			case f := <-t.att.Frames:
				take(f)
			default:
				return
			}
		}
	}
	wait := time.NewTimer(20 * time.Second)
	defer wait.Stop()
	select {
	case f := <-t.att.Frames:
		take(f)
		time.Sleep(15 * time.Millisecond) // batch frames that arrive together
		drain()
	case <-t.sess.Done():
		drain()
		out = append(out, "!")
	case <-t.att.Done:
		out = append(out, "!")
	case <-wait.C:
	case <-r.Context().Done():
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleTunnelHTTPWrite(w http.ResponseWriter, r *http.Request) {
	t := s.httpTunnel(w, r)
	if t == nil {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	var frames []string
	if err != nil || json.Unmarshal(body, &frames) != nil {
		fail(w, http.StatusBadRequest, "bad_request", "Malformed frames.")
		return
	}
	for _, f := range frames {
		if len(f) > 1 && f[0] == 'b' {
			if data, err := base64.StdEncoding.DecodeString(f[1:]); err == nil {
				t.sess.ClientFrame(gateway.Frame{Binary: true, Data: data})
			}
			continue
		}
		t.sess.ClientFrame(gateway.Frame{Data: []byte(f)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
