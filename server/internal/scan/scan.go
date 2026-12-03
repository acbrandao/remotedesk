// Package scan discovers SSH, RDP and VNC services on a network range, as
// seen from the gateway. It only probes addresses and ports the
// administrator's destination policy already allows, bounds the range size
// and concurrency, and identifies each service by its protocol greeting.
package scan

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"remotedesk/internal/gateway"
	np "remotedesk/internal/netpolicy"
)

const (
	MaxHosts      = 1024 // a /22
	workers       = 256
	dialTimeout   = 700 * time.Millisecond  // LAN hosts answer in a few ms; silence means nothing there
	greetTimeout  = 2000 * time.Millisecond // time for an open port to send its greeting
	maxConcurrent = 4                       // scans server-wide
	keepFinished  = 10 * time.Minute
)

// Ports probed per protocol.
var ProtocolPorts = map[string][]int{"ssh": {22}, "rdp": {3389}, "vnc": {5900, 5901}}

var ErrBusy = errors.New("The server is already running several network scans. Try again in a moment.")

// Endpoint is one service that answered.
type Endpoint struct {
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	Hostname  string `json:"hostname"`
	Verified  bool   `json:"verified"` // greeting matched the protocol
	Banner    string `json:"banner"`
	LatencyMS int64  `json:"latency_ms"`
}

// Snapshot is the client-visible state of a scan.
type Snapshot struct {
	ID         string     `json:"id"`
	State      string     `json:"state"` // running, done, cancelled
	Range      string     `json:"range"`
	Protocols  []string   `json:"protocols"`
	Addresses  int        `json:"addresses"`
	Total      int        `json:"total"` // address/port probes
	Done       int        `json:"done"`
	Skipped    int        `json:"skipped"` // outside the allowlist
	Found      []Endpoint `json:"found"`
	StartedAt  int64      `json:"started_at"`
	FinishedAt int64      `json:"finished_at"`
}

type job struct {
	userID   int64
	cancel   context.CancelFunc
	mu       sync.Mutex
	snap     Snapshot
	finished time.Time
}

type Manager struct {
	Policy *np.Policy
	// OnFinish is called once per scan with its final state (for auditing).
	OnFinish func(userID int64, sourceIP string, s Snapshot)

	mu      sync.Mutex
	jobs    map[string]*job
	running int
}

func NewManager(p *np.Policy) *Manager {
	m := &Manager{Policy: p, jobs: map[string]*job{}}
	go m.janitor()
	return m
}

// ParseRange accepts a CIDR (192.168.1.0/24), a range (192.168.1.10-192.168.1.60
// or 192.168.1.10-60) or a single IPv4 address.
func ParseRange(s string) ([]net.IP, error) {
	s = strings.TrimSpace(s)
	toU := func(ip net.IP) uint32 { return binary.BigEndian.Uint32(ip.To4()) }
	toIP := func(u uint32) net.IP { b := make(net.IP, 4); binary.BigEndian.PutUint32(b, u); return b }
	tooBig := func(n uint64) error {
		return fmt.Errorf("That range has %d addresses; scan at most %d at a time (a /22 or smaller).", n, MaxHosts)
	}
	var first, last uint32
	switch {
	case s == "":
		return nil, errors.New("Enter a network range, for example 192.168.1.0/24.")
	case strings.Contains(s, "/"):
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, errors.New("Enter a range like 192.168.1.0/24.")
		}
		if ip.To4() == nil {
			return nil, errors.New("Only IPv4 ranges can be scanned.")
		}
		ones, bits := n.Mask.Size()
		size := uint64(1) << uint(bits-ones)
		if size > MaxHosts {
			return nil, tooBig(size)
		}
		first = toU(n.IP)
		last = first + uint32(size) - 1
		if size > 2 { // skip network and broadcast addresses
			first++
			last--
		}
	case strings.Contains(s, "-"):
		a, b, _ := strings.Cut(s, "-")
		ip1 := net.ParseIP(strings.TrimSpace(a)).To4()
		if ip1 == nil {
			return nil, errors.New("Enter a range like 192.168.1.10-192.168.1.60.")
		}
		b = strings.TrimSpace(b)
		var ip2 net.IP
		if n, err := strconv.Atoi(b); err == nil && !strings.Contains(b, ".") {
			if n < 0 || n > 255 {
				return nil, errors.New("The end of the range must be 0-255.")
			}
			ip2 = net.IPv4(ip1[0], ip1[1], ip1[2], byte(n)).To4()
		} else if ip2 = net.ParseIP(b).To4(); ip2 == nil {
			return nil, errors.New("Enter a range like 192.168.1.10-192.168.1.60.")
		}
		first, last = toU(ip1), toU(ip2)
		if last < first {
			return nil, errors.New("The range ends before it starts.")
		}
		if n := uint64(last-first) + 1; n > MaxHosts {
			return nil, tooBig(n)
		}
	default:
		ip := net.ParseIP(s).To4()
		if ip == nil {
			return nil, errors.New("Enter an IPv4 address, range or CIDR block.")
		}
		first, last = toU(ip), toU(ip)
	}
	out := make([]net.IP, 0, last-first+1)
	for u := first; ; u++ {
		out = append(out, toIP(u))
		if u == last {
			break
		}
	}
	return out, nil
}

type task struct {
	ip    net.IP
	port  int
	proto string
}

// Start begins a scan for userID, replacing any scan that user has running.
func (m *Manager) Start(userID int64, sourceIP, rng string, protocols []string) (*Snapshot, error) {
	ips, err := ParseRange(rng)
	if err != nil {
		return nil, err
	}
	var protos []string
	for _, p := range []string{"ssh", "rdp", "vnc"} {
		for _, q := range protocols {
			if p == q {
				protos = append(protos, p)
				break
			}
		}
	}
	if len(protos) == 0 {
		return nil, errors.New("Choose at least one protocol to look for.")
	}
	var tasks []task
	skipped := 0
	for _, ip := range ips {
		for _, proto := range protos {
			for _, port := range ProtocolPorts[proto] {
				if m.Policy.AllowsAddr(ip, port) {
					tasks = append(tasks, task{ip, port, proto})
				} else {
					skipped++
				}
			}
		}
	}
	if len(tasks) == 0 {
		return nil, errors.New("None of these addresses and ports are in the administrator's allowed destinations, so nothing can be scanned. An administrator can change this under Administration → Policy.")
	}

	m.mu.Lock()
	for _, j := range m.jobs {
		if j.userID == userID && j.finished.IsZero() {
			j.cancel()
		}
	}
	if m.running >= maxConcurrent {
		m.mu.Unlock()
		return nil, ErrBusy
	}
	m.running++
	idb := make([]byte, 12)
	_, _ = rand.Read(idb)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	j := &job{userID: userID, cancel: cancel, snap: Snapshot{
		ID: hex.EncodeToString(idb), State: "running", Range: strings.TrimSpace(rng), Protocols: protos,
		Addresses: len(ips), Total: len(tasks), Skipped: skipped, Found: []Endpoint{}, StartedAt: time.Now().Unix(),
	}}
	m.jobs[j.snap.ID] = j
	m.mu.Unlock()

	go m.run(ctx, j, tasks, sourceIP)
	snap := j.snapshot()
	return &snap, nil
}

func (m *Manager) run(ctx context.Context, j *job, tasks []task, sourceIP string) {
	defer func() {
		j.cancel()
		m.mu.Lock()
		m.running--
		m.mu.Unlock()
	}()
	names := &hostnames{m: map[string]*nameEntry{}}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, t := range tasks {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(t task) {
			defer wg.Done()
			defer func() { <-sem }()
			ep, ok := probe(ctx, t)
			if ok {
				ep.Hostname = names.lookup(ctx, ep.IP)
			}
			j.mu.Lock()
			j.snap.Done++
			if ok {
				j.snap.Found = append(j.snap.Found, ep)
			}
			j.mu.Unlock()
		}(t)
	}
	wg.Wait()

	j.mu.Lock()
	j.snap.State = "done"
	if ctx.Err() == context.Canceled {
		j.snap.State = "cancelled"
	}
	j.snap.FinishedAt = time.Now().Unix()
	j.finished = time.Now()
	sortEndpoints(j.snap.Found)
	final := j.snap
	j.mu.Unlock()
	if m.OnFinish != nil {
		m.OnFinish(j.userID, sourceIP, final)
	}
}

// probe checks one address/port. Closed, filtered and unreachable ports are
// "not found"; an open port whose greeting does not match is reported as
// unverified rather than dropped.
func probe(ctx context.Context, t task) (Endpoint, bool) {
	res := gateway.ProbeSplit(ctx, t.ip, t.port, t.proto, dialTimeout, greetTimeout)
	ep := Endpoint{IP: t.ip.String(), Port: t.port, Protocol: t.proto, LatencyMS: res.LatencyMS}
	if res.Failure != nil {
		if res.Failure.Category != np.CatProtocol {
			return ep, false
		}
		ep.Banner = "port open, but it did not answer as " + strings.ToUpper(t.proto)
		return ep, true
	}
	ep.Verified, ep.Banner = true, res.Banner
	return ep, true
}

type nameEntry struct {
	once sync.Once
	name string
}

type hostnames struct {
	mu sync.Mutex
	m  map[string]*nameEntry
}

// lookup does a reverse-DNS query once per address.
func (h *hostnames) lookup(ctx context.Context, ip string) string {
	h.mu.Lock()
	e := h.m[ip]
	if e == nil {
		e = &nameEntry{}
		h.m[ip] = e
	}
	h.mu.Unlock()
	e.once.Do(func() {
		lctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		if names, err := net.DefaultResolver.LookupAddr(lctx, ip); err == nil && len(names) > 0 {
			e.name = strings.TrimSuffix(names[0], ".")
		}
	})
	return e.name
}

func sortEndpoints(list []Endpoint) {
	key := func(e Endpoint) uint32 {
		if ip := net.ParseIP(e.IP).To4(); ip != nil {
			return binary.BigEndian.Uint32(ip)
		}
		return 0
	}
	sort.Slice(list, func(a, b int) bool {
		if ka, kb := key(list[a]), key(list[b]); ka != kb {
			return ka < kb
		}
		return list[a].Port < list[b].Port
	})
}

func (j *job) snapshot() Snapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.snap
	s.Found = append([]Endpoint{}, j.snap.Found...) // never null in JSON
	if s.State == "running" {
		sortEndpoints(s.Found)
	}
	return s
}

// Get returns a scan's state if it belongs to userID.
func (m *Manager) Get(userID int64, id string) *Snapshot {
	m.mu.Lock()
	j := m.jobs[id]
	m.mu.Unlock()
	if j == nil || j.userID != userID {
		return nil
	}
	s := j.snapshot()
	return &s
}

// Cancel stops a running scan owned by userID.
func (m *Manager) Cancel(userID int64, id string) bool {
	m.mu.Lock()
	j := m.jobs[id]
	m.mu.Unlock()
	if j == nil || j.userID != userID {
		return false
	}
	j.cancel()
	return true
}

func (m *Manager) janitor() {
	for range time.Tick(time.Minute) {
		m.mu.Lock()
		for id, j := range m.jobs {
			j.mu.Lock()
			old := !j.finished.IsZero() && time.Since(j.finished) > keepFinished
			j.mu.Unlock()
			if old {
				delete(m.jobs, id)
			}
		}
		m.mu.Unlock()
	}
}
