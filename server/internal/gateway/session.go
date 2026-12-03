package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"sync"
	"sync/atomic"
	"time"

	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/security"
	"remotedesk/internal/store"
)

// Frame is one message travelling between browser and session. Text frames
// starting with '#' are JSON control messages; other text frames are
// Guacamole instructions; binary frames are raw terminal bytes.
type Frame struct {
	Binary bool
	Data   []byte
}

// OpenRequest is the first control message a browser sends on a transport.
type OpenRequest struct {
	ConnectionID int64    `json:"connection_id"`
	Resume       string   `json:"resume"`
	Width        int      `json:"width"`
	Height       int      `json:"height"`
	DPI          int      `json:"dpi"`
	Cols         int      `json:"cols"`
	Rows         int      `json:"rows"`
	Audio        []string `json:"audio"`
	Image        []string `json:"image"`
	Timezone     string   `json:"timezone"`
}

// Metrics are process-lifetime counters surfaced on the admin health page.
type Metrics struct {
	Started          atomic.Int64
	Established      atomic.Int64
	Failed           atomic.Int64
	GatewayFailures  atomic.Int64
	TransportDrops   atomic.Int64
	ResumeAttempts   atomic.Int64
	ResumeSuccesses  atomic.Int64
	InitTotalMS      atomic.Int64
	failuresMu       sync.Mutex
	failuresByReason map[string]int64
}

func (m *Metrics) fail(category string) {
	m.Failed.Add(1)
	if category == np.CatGateway {
		m.GatewayFailures.Add(1)
	}
	m.failuresMu.Lock()
	m.failuresByReason[category]++
	m.failuresMu.Unlock()
}

func (m *Metrics) FailuresByCategory() map[string]int64 {
	m.failuresMu.Lock()
	defer m.failuresMu.Unlock()
	out := make(map[string]int64, len(m.failuresByReason))
	for k, v := range m.failuresByReason {
		out[k] = v
	}
	return out
}

// Manager owns every live remote session.
type Manager struct {
	Store     *store.Store
	Policy    *np.Policy
	Sealer    *security.Sealer
	GuacdAddr string
	Metrics   Metrics

	mu       sync.Mutex
	sessions map[string]*Session
}

func NewManager(st *store.Store, policy *np.Policy, sealer *security.Sealer, guacdAddr string) *Manager {
	m := &Manager{Store: st, Policy: policy, Sealer: sealer, GuacdAddr: guacdAddr, sessions: map[string]*Session{}}
	m.Metrics.failuresByReason = map[string]int64{}
	go m.janitor()
	return m
}

// Session is one remote session (establishing, active or held for resume).
type Session struct {
	ID        string
	User      *store.User
	Conn      *store.Connection
	SourceIP  string
	StartedAt time.Time

	mgr    *Manager
	req    OpenRequest
	ctx    context.Context
	cancel context.CancelFunc
	out    chan Frame
	// answers carries client control messages a driver is waiting for
	// (host-key decisions, credential prompts).
	answers chan map[string]any

	mu        sync.Mutex
	att       *Attachment
	holdTimer *time.Timer
	input     func(Frame)          // protocol driver: data from the browser
	control   func(map[string]any) // protocol driver: control messages (resize)
	closers   []func()             // resources to release on close
	replay    func() []byte        // SSH: recent output for a resumed transport
	ring      []byte               // SSH: tail of terminal output
	holdable  bool                 // may outlive its transport (SSH)
	stage     string
	active    bool
	activeAt  time.Time
	closed    bool
	endCat    string
	endDetail string

	lastActivity atomic.Int64
	savedActive  int64
}

// Attachment ties one browser transport to a session.
type Attachment struct {
	Done   chan struct{}
	Frames chan Frame
	once   sync.Once
}

func (a *Attachment) stop() { a.once.Do(func() { close(a.Done) }) }

// SessionInfo is the admin/user view of a live session.
type SessionInfo struct {
	ID             string `json:"id"`
	UserID         int64  `json:"user_id"`
	Username       string `json:"username"`
	ConnectionID   int64  `json:"connection_id"`
	ConnectionName string `json:"connection_name"`
	Protocol       string `json:"protocol"`
	Host           string `json:"host"`
	Stage          string `json:"stage"`
	Attached       bool   `json:"attached"`
	StartedAt      int64  `json:"started_at"`
	LastActivityAt int64  `json:"last_activity_at"`
	SourceIP       string `json:"source_ip"`
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Open authorizes and registers a new session, then starts establishing it
// in the background. Ownership of the connection is checked here, against
// the authenticated user, before any gateway resource is allocated.
func (m *Manager) Open(user *store.User, req OpenRequest, ip string) (*Session, *np.Failure) {
	conn, err := m.Store.Connection(user.ID, req.ConnectionID)
	if err != nil {
		return nil, np.Fail(np.CatConfig, "connection not found")
	}
	if conn.Protocol == "web" {
		return nil, np.Fail(np.CatConfig, "web connections open in their own browser tab")
	}
	settings := m.Policy.Get()
	limit := settings.MaxSessionsPerUser
	if user.MaxSessions != nil {
		limit = *user.MaxSessions
	}

	m.mu.Lock()
	mine := 0
	for _, s := range m.sessions {
		if s.User.ID == user.ID {
			mine++
		}
	}
	if mine >= limit {
		m.mu.Unlock()
		return nil, np.Fail(np.CatLimit, "you already have %d of %d allowed simultaneous sessions", mine, limit)
	}
	if len(m.sessions) >= settings.MaxSessionsGlobal {
		m.mu.Unlock()
		return nil, np.Fail(np.CatLimit, "the server-wide session limit (%d) has been reached", settings.MaxSessionsGlobal)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		ID: newID(), User: user, Conn: conn, SourceIP: ip, StartedAt: time.Now(),
		mgr: m, req: req, ctx: ctx, cancel: cancel,
		out: make(chan Frame, 512), answers: make(chan map[string]any, 4), stage: "validating",
	}
	s.lastActivity.Store(time.Now().Unix())
	m.sessions[s.ID] = s
	m.mu.Unlock()

	m.Metrics.Started.Add(1)
	cid := conn.ID
	_ = m.Store.InsertSession(&store.SessionRow{ID: s.ID, UserID: user.ID, ConnectionID: &cid, ConnectionName: conn.Name,
		Protocol: conn.Protocol, Status: "connecting", StartedAt: s.StartedAt.Unix(), SourceIP: ip})
	m.Store.Audit(user.ID, "session.start", conn.ID, ip, conn.Protocol+" "+conn.Name)
	return s, nil
}

// Start begins establishing the session. Call it once a transport is attached.
func (s *Session) Start() {
	go func() {
		var f *np.Failure
		if s.Conn.Protocol == "ssh" {
			f = s.runSSH()
		} else {
			f = s.runGuac()
		}
		if f != nil {
			s.Close(f.Category, f.Detail)
		}
	}()
}

// Resume returns a held session that belongs to user, if it still exists.
func (m *Manager) Resume(user *store.User, id string) *Session {
	m.Metrics.ResumeAttempts.Add(1)
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil || s.User.ID != user.ID {
		return nil
	}
	s.mu.Lock()
	ok := s.holdable && s.active && !s.closed
	s.mu.Unlock()
	if !ok {
		return nil
	}
	return s
}

// Attach binds a transport to the session, replacing any previous one.
func (s *Session) Attach(resumed bool) *Attachment {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.att != nil {
		s.att.stop()
	}
	if s.holdTimer != nil {
		s.holdTimer.Stop()
		s.holdTimer = nil
	}
	if resumed {
		// Each resumed transport gets a fresh queue: anything still in the
		// old one was meant for the previous transport and is already in
		// the replay buffer below.
		s.out = make(chan Frame, 512)
	}
	a := &Attachment{Done: make(chan struct{}), Frames: s.out}
	s.att = a
	if resumed {
		s.out <- controlFrame(map[string]any{"t": "ready", "sid": s.ID, "resumed": true})
		if s.replay != nil {
			if data := s.replay(); len(data) > 0 {
				s.out <- Frame{Binary: true, Data: data}
			}
		}
		s.mgr.Metrics.ResumeSuccesses.Add(1)
		s.mgr.Store.Audit(s.User.ID, "session.resume", s.Conn.ID, s.SourceIP, "browser transport re-attached")
	} else {
		s.out <- controlFrame(map[string]any{"t": "sid", "sid": s.ID, "holdable": s.Conn.Protocol == "ssh"})
	}
	return a
}

// Detach is called when a transport ends. An active SSH session is held for
// the configured grace period so the browser can re-attach; everything else
// (and anything still establishing) is torn down immediately so abandoned
// attempts never linger on the gateway.
func (s *Session) Detach(a *Attachment) {
	a.stop()
	s.mu.Lock()
	if s.att != a || s.closed {
		s.mu.Unlock()
		return
	}
	s.att = nil
	hold := time.Duration(s.mgr.Policy.Get().SessionHoldSec) * time.Second
	if s.holdable && s.active && hold > 0 {
		s.mgr.Metrics.TransportDrops.Add(1)
		s.holdTimer = time.AfterFunc(hold, func() { s.Close(np.CatDropped, "browser did not reconnect within the hold period") })
		s.mu.Unlock()
		return
	}
	wasActive := s.active
	s.mu.Unlock()
	if wasActive {
		s.mgr.Metrics.TransportDrops.Add(1)
		s.Close(np.CatDropped, "browser transport closed")
	} else {
		s.Close(np.CatCancelled, "browser transport closed before the session was established")
	}
}

func (s *Session) Done() <-chan struct{} { return s.ctx.Done() }

func (s *Session) queue() chan Frame {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out
}

func controlFrame(v map[string]any) Frame {
	raw, _ := json.Marshal(v)
	return Frame{Data: append([]byte{'#'}, raw...)}
}

// emit queues a frame, applying backpressure to the producer.
func (s *Session) emit(f Frame) bool {
	select {
	case s.queue() <- f:
		return true
	case <-s.ctx.Done():
		return false
	}
}

func (s *Session) setStage(stage string) {
	s.mu.Lock()
	s.stage = stage
	s.mu.Unlock()
	s.emit(controlFrame(map[string]any{"t": "stage", "stage": stage}))
}

// markActive records that the remote session is confirmed usable.
func (s *Session) markActive(gatewayID string) {
	s.mu.Lock()
	if s.active || s.closed {
		s.mu.Unlock()
		return
	}
	s.active = true
	s.activeAt = time.Now()
	s.stage = "connected"
	s.mu.Unlock()
	ms := time.Since(s.StartedAt).Milliseconds()
	s.mgr.Metrics.Established.Add(1)
	s.mgr.Metrics.InitTotalMS.Add(ms)
	s.mgr.Store.SessionActive(s.ID, gatewayID, ms)
	s.mgr.Store.TouchConnection(s.Conn.ID)
	s.emit(controlFrame(map[string]any{"t": "ready", "sid": s.ID, "resumed": false, "init_ms": ms}))
}

func (s *Session) isActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

func (s *Session) onClose(fn func()) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		fn()
		return
	}
	s.closers = append(s.closers, fn)
	s.mu.Unlock()
}

// ClientFrame handles one frame received from the browser.
func (s *Session) ClientFrame(f Frame) {
	if !f.Binary && len(f.Data) > 0 && f.Data[0] == '#' {
		var msg map[string]any
		if json.Unmarshal(f.Data[1:], &msg) != nil {
			return
		}
		switch msg["t"] {
		case "close":
			s.Close(np.CatCancelled, "closed by user")
		case "hostkey", "answer":
			select {
			case s.answers <- msg:
			default:
			}
		default:
			s.mu.Lock()
			fn := s.control
			s.mu.Unlock()
			if fn != nil {
				fn(msg)
			}
		}
		return
	}
	s.mu.Lock()
	fn := s.input
	s.mu.Unlock()
	if fn != nil {
		fn(f)
	}
}

// await waits for a client control message of the given type.
func (s *Session) await(kind string, timeout time.Duration) (map[string]any, bool) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	for {
		select {
		case msg := <-s.answers:
			if msg["t"] == kind {
				return msg, true
			}
		case <-t.C:
			return nil, false
		case <-s.ctx.Done():
			return nil, false
		}
	}
}

func (s *Session) touch() { s.lastActivity.Store(time.Now().Unix()) }

// Close ends the session exactly once, releasing every gateway resource.
func (s *Session) Close(category, detail string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.endCat, s.endDetail = category, detail
	wasActive := s.active
	closers := s.closers
	s.closers = nil
	if s.holdTimer != nil {
		s.holdTimer.Stop()
	}
	out := s.out
	s.mu.Unlock()

	// Tell the browser why, without blocking if nobody is listening.
	select {
	case out <- controlFrame(map[string]any{"t": "closed", "category": category, "detail": detail, "was_active": wasActive}):
	default:
	}
	s.cancel()
	for _, fn := range closers {
		fn()
	}
	s.mgr.mu.Lock()
	delete(s.mgr.sessions, s.ID)
	s.mgr.mu.Unlock()

	status := "ended"
	if !wasActive && category != np.CatCancelled {
		status = "failed"
		s.mgr.Metrics.fail(category)
	}
	s.mgr.Store.SessionEnded(s.ID, status, category+": "+detail)
	s.mgr.Store.Audit(s.User.ID, "session."+status, s.Conn.ID, s.SourceIP, s.Conn.Protocol+" "+s.Conn.Name+" - "+category+": "+detail)
}

// janitor enforces idle timeouts and persists activity timestamps.
func (m *Manager) janitor() {
	for range time.Tick(30 * time.Second) {
		idle := int64(m.Policy.Get().IdleTimeoutMin) * 60
		now := time.Now().Unix()
		m.mu.Lock()
		list := make([]*Session, 0, len(m.sessions))
		for _, s := range m.sessions {
			list = append(list, s)
		}
		m.mu.Unlock()
		for _, s := range list {
			last := s.lastActivity.Load()
			if idle > 0 && s.isActive() && now-last > idle {
				s.Close(np.CatIdle, "no input for the configured idle timeout")
				continue
			}
			if last != s.savedActive {
				s.savedActive = last
				m.Store.SessionActivity(s.ID, last)
			}
		}
	}
}

// Active lists live sessions; userID 0 lists everyone's.
func (m *Manager) Active(userID int64) []SessionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []SessionInfo{}
	for _, s := range m.sessions {
		if userID > 0 && s.User.ID != userID {
			continue
		}
		s.mu.Lock()
		out = append(out, SessionInfo{ID: s.ID, UserID: s.User.ID, Username: s.User.Username, ConnectionID: s.Conn.ID,
			ConnectionName: s.Conn.Name, Protocol: s.Conn.Protocol, Host: s.Conn.Hostname, Stage: s.stage, Attached: s.att != nil,
			StartedAt: s.StartedAt.Unix(), LastActivityAt: s.lastActivity.Load(), SourceIP: s.SourceIP})
		s.mu.Unlock()
	}
	return out
}

func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// Terminate force-closes a session (admin action, or the owner's own).
func (m *Manager) Terminate(id string, ownerID int64, detail string) bool {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil || (ownerID > 0 && s.User.ID != ownerID) {
		return false
	}
	s.Close(np.CatTerminated, detail)
	return true
}

// TerminateUser closes all sessions of a user (account disabled or deleted).
func (m *Manager) TerminateUser(userID int64, detail string) {
	m.mu.Lock()
	var list []*Session
	for _, s := range m.sessions {
		if s.User.ID == userID {
			list = append(list, s)
		}
	}
	m.mu.Unlock()
	for _, s := range list {
		s.Close(np.CatTerminated, detail)
	}
}

// GatewayHealth checks that guacd accepts connections.
func (m *Manager) GatewayHealth() (ok bool, latencyMS int64, detail string) {
	start := time.Now()
	c, err := net.DialTimeout("tcp", m.GuacdAddr, 3*time.Second)
	if err != nil {
		return false, 0, np.ClassifyDial(err).Detail
	}
	c.Close()
	return true, time.Since(start).Milliseconds(), "accepting connections"
}

func (s *Session) timeout() time.Duration {
	return time.Duration(s.mgr.Policy.Get().ConnectTimeoutSec) * time.Second
}
