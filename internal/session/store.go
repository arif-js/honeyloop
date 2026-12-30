package session

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxSessions = 10000
	DefaultIdleTTL     = 2 * time.Hour
	maxRecentRequests  = 5
)

var canaryPattern = regexp.MustCompile(`hlk_[0-9a-f]{16}`)

// RequestSummary keeps a compact rolling history for session context and optional LLM prompts.
type RequestSummary struct {
	Timestamp time.Time
	Method    string
	Path      string
	Status    int
}

// Session tracks per-attacker state, planted breadcrumbs, canary tokens, fake auth, and resource counters.
type Session struct {
	ID             string
	Token          string
	CanaryToken    string
	Authenticated  bool
	FakeJWT        string
	Key            string
	IP             string
	UserAgent      string
	Persona        string
	Tier           int
	RequestCount   int
	TotalDelayMs   int64
	LLMCallsUsed   int
	FirstSeen      time.Time
	LastSeen       time.Time
	AttackTags     map[string]struct{}
	Breadcrumbs    map[string]struct{}
	RecentRequests []RequestSummary
}

// Snapshot is an immutable copy of a Session safe to read outside the store lock.
type Snapshot struct {
	ID             string
	Token          string
	CanaryToken    string
	Authenticated  bool
	FakeJWT        string
	IP             string
	UserAgent      string
	Persona        string
	Tier           int
	RequestCount   int
	TotalDelayMs   int64
	LLMCallsUsed   int
	FirstSeen      time.Time
	LastSeen       time.Time
	AttackTags     []string
	Breadcrumbs    []string
	RecentRequests []RequestSummary
}

// PeekResult summarizes existing per-IP and session state before handling a request.
type PeekResult struct {
	PriorHits     int
	HitBreadcrumb bool
	LLMCallsForIP int
	Token         string
	CanaryToken   string
	Authenticated bool
	FakeJWT       string
}

type ipRecord struct {
	ip          string
	hits        int
	llmCalls    int
	lastSeen    time.Time
	breadcrumbs map[string]struct{}
}

// Store is a bounded, thread-safe LRU store of active attacker sessions and per-IP counters.
// Per-IP counters are tracked strictly by clientIP so rotating User-Agent cannot bypass
// tier3_request_threshold or llm.max_calls_per_ip.
type Store struct {
	mu          sync.Mutex
	maxSessions int
	idleTTL     time.Duration
	now         func() time.Time
	items       map[string]*list.Element
	lru         *list.List
	ipItems     map[string]*list.Element
	ipLRU       *list.List
	canaryIndex map[string]string // canaryToken -> originIP
}

// NewStore creates a bounded LRU session store.
func NewStore(maxSessions int, idleTTL time.Duration) *Store {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	if idleTTL <= 0 {
		idleTTL = DefaultIdleTTL
	}
	return &Store{
		maxSessions: maxSessions,
		idleTTL:     idleTTL,
		now:         time.Now,
		items:       make(map[string]*list.Element),
		lru:         list.New(),
		ipItems:     make(map[string]*list.Element),
		ipLRU:       list.New(),
		canaryIndex: make(map[string]string),
	}
}

// Peek returns per-IP prior hit count, whether reqPath matches a planted breadcrumb for this IP,
// per-IP LLM call count, and existing session token.
func (s *Store) Peek(ip, userAgent, reqPath string) (priorHits int, hitBreadcrumb bool, llmCallsForIP int, token string) {
	st := s.PeekState(ip, userAgent, reqPath)
	return st.PriorHits, st.HitBreadcrumb, st.LLMCallsForIP, st.Token
}

// PeekState returns full pre-request session and per-IP state.
func (s *Store) PeekState(ip, userAgent, reqPath string) PeekResult {
	key := makeKey(ip, userAgent)
	cleanPath := normalizePath(reqPath)
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	var out PeekResult
	if ipEl, ok := s.ipItems[ip]; ok {
		rec := ipEl.Value.(*ipRecord)
		if now.Sub(rec.lastSeen) > s.idleTTL {
			s.removeIPElement(ipEl)
		} else {
			out.PriorHits = rec.hits
			out.LLMCallsForIP = rec.llmCalls
			_, out.HitBreadcrumb = rec.breadcrumbs[cleanPath]
		}
	}

	if el, ok := s.items[key]; ok {
		sess := el.Value.(*Session)
		if now.Sub(sess.LastSeen) > s.idleTTL {
			s.removeElement(el)
		} else {
			out.Token = sess.Token
			out.CanaryToken = sess.CanaryToken
			out.Authenticated = sess.Authenticated
			out.FakeJWT = sess.FakeJWT
			if !out.HitBreadcrumb {
				_, out.HitBreadcrumb = sess.Breadcrumbs[cleanPath]
			}
		}
	}

	return out
}

// DetectCanary scans untrusted text (headers, query, body) for any active per-session canary token.
func (s *Store) DetectCanary(text string) (canary string, originIP string, found bool) {
	if !strings.Contains(text, "hlk_") {
		return "", "", false
	}
	matches := canaryPattern.FindAllString(text, 8)
	if len(matches) == 0 {
		return "", "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range matches {
		if ip, ok := s.canaryIndex[m]; ok {
			return m, ip, true
		}
	}
	return "", "", false
}

// EnsureSession guarantees an active session exists for ip+userAgent so the very first
// response can plant a trackable session token and canary token without double-counting hits.
func (s *Store) EnsureSession(ip, userAgent, personaName string, tier int) (token, canaryToken string) {
	key := makeKey(ip, userAgent)
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	if el, ok := s.items[key]; ok {
		existing := el.Value.(*Session)
		if now.Sub(existing.LastSeen) > s.idleTTL {
			s.removeElement(el)
		} else {
			return existing.Token, existing.CanaryToken
		}
	}
	sess := s.newSessionLocked(key, ip, userAgent, personaName, tier, now)
	return sess.Token, sess.CanaryToken
}

// MarkAuthenticated marks the session for ip+userAgent as having completed a fake login,
// generating and returning a deterministic decoy JWT and session token.
func (s *Store) MarkAuthenticated(ip, userAgent, personaName string) (fakeJWT string, sessionToken string) {
	key := makeKey(ip, userAgent)
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	var sess *Session
	if el, ok := s.items[key]; ok {
		existing := el.Value.(*Session)
		if now.Sub(existing.LastSeen) > s.idleTTL {
			s.removeElement(el)
		} else {
			s.lru.MoveToFront(el)
			sess = existing
		}
	}
	if sess == nil {
		sess = s.newSessionLocked(key, ip, userAgent, personaName, 3, now)
	}
	sess.Authenticated = true
	if sess.FakeJWT == "" {
		sess.FakeJWT = BuildFakeJWT(sess.ID, ip, now)
	}
	return sess.FakeJWT, sess.Token
}

// Record updates or creates a session and per-IP counters, returning an immutable snapshot.
func (s *Store) Record(ip, userAgent, personaName string, tier int, tags []string, method, reqPath string, status int, delayMs int64, usedLLM bool, newBreadcrumbs []string) Snapshot {
	key := makeKey(ip, userAgent)
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	// Update per-IP counters strictly keyed by ip alone.
	var rec *ipRecord
	if ipEl, ok := s.ipItems[ip]; ok {
		existing := ipEl.Value.(*ipRecord)
		if now.Sub(existing.lastSeen) > s.idleTTL {
			s.removeIPElement(ipEl)
		} else {
			s.ipLRU.MoveToFront(ipEl)
			rec = existing
		}
	}
	if rec == nil {
		rec = &ipRecord{
			ip:          ip,
			lastSeen:    now,
			breadcrumbs: make(map[string]struct{}),
		}
		ipEl := s.ipLRU.PushFront(rec)
		s.ipItems[ip] = ipEl
		s.evictIPIfNeeded()
	}
	rec.hits++
	if usedLLM {
		rec.llmCalls++
	}
	rec.lastSeen = now
	for _, b := range newBreadcrumbs {
		if cp := normalizePath(b); cp != "" {
			rec.breadcrumbs[cp] = struct{}{}
		}
	}

	var sess *Session
	if el, ok := s.items[key]; ok {
		existing := el.Value.(*Session)
		if now.Sub(existing.LastSeen) > s.idleTTL {
			s.removeElement(el)
		} else {
			s.lru.MoveToFront(el)
			sess = existing
		}
	}

	if sess == nil {
		sess = s.newSessionLocked(key, ip, userAgent, personaName, tier, now)
	}

	if tier > sess.Tier {
		sess.Tier = tier
	}
	sess.RequestCount++
	sess.TotalDelayMs += delayMs
	if usedLLM {
		sess.LLMCallsUsed++
	}
	sess.LastSeen = now
	for _, t := range tags {
		if t != "" {
			sess.AttackTags[t] = struct{}{}
		}
	}
	for _, b := range newBreadcrumbs {
		if cp := normalizePath(b); cp != "" {
			sess.Breadcrumbs[cp] = struct{}{}
		}
	}

	sess.RecentRequests = append(sess.RecentRequests, RequestSummary{
		Timestamp: now,
		Method:    method,
		Path:      reqPath,
		Status:    status,
	})
	if len(sess.RecentRequests) > maxRecentRequests {
		sess.RecentRequests = sess.RecentRequests[len(sess.RecentRequests)-maxRecentRequests:]
	}

	return snapshotOf(sess)
}

func (s *Store) newSessionLocked(key, ip, userAgent, personaName string, tier int, now time.Time) *Session {
	canary := "hlk_" + randomHex(8)
	sess := &Session{
		ID:          randomHex(8),
		Token:       randomHex(4),
		CanaryToken: canary,
		Key:         key,
		IP:          ip,
		UserAgent:   userAgent,
		Persona:     personaName,
		Tier:        tier,
		FirstSeen:   now,
		LastSeen:    now,
		AttackTags:  make(map[string]struct{}),
		Breadcrumbs: make(map[string]struct{}),
	}
	el := s.lru.PushFront(sess)
	s.items[key] = el
	s.canaryIndex[canary] = ip
	s.evictIfNeeded()
	return sess
}

// Get returns a snapshot of the session for ip + userAgent if active.
func (s *Store) Get(ip, userAgent string) (Snapshot, bool) {
	key := makeKey(ip, userAgent)
	s.mu.Lock()
	defer s.mu.Unlock()

	el, ok := s.items[key]
	if !ok {
		return Snapshot{}, false
	}
	sess := el.Value.(*Session)
	if s.now().Sub(sess.LastSeen) > s.idleTTL {
		s.removeElement(el)
		return Snapshot{}, false
	}
	return snapshotOf(sess), true
}

// Len returns the number of currently tracked sessions.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

func (s *Store) evictIfNeeded() {
	for len(s.items) > s.maxSessions {
		back := s.lru.Back()
		if back == nil {
			break
		}
		s.removeElement(back)
	}
}

func (s *Store) evictIPIfNeeded() {
	for len(s.ipItems) > s.maxSessions {
		back := s.ipLRU.Back()
		if back == nil {
			break
		}
		s.removeIPElement(back)
	}
}

func (s *Store) removeElement(el *list.Element) {
	sess := el.Value.(*Session)
	delete(s.items, sess.Key)
	if sess.CanaryToken != "" {
		delete(s.canaryIndex, sess.CanaryToken)
	}
	s.lru.Remove(el)
}

func (s *Store) removeIPElement(el *list.Element) {
	rec := el.Value.(*ipRecord)
	delete(s.ipItems, rec.ip)
	s.ipLRU.Remove(el)
}

func snapshotOf(sess *Session) Snapshot {
	tags := make([]string, 0, len(sess.AttackTags))
	for k := range sess.AttackTags {
		tags = append(tags, k)
	}
	crumbs := make([]string, 0, len(sess.Breadcrumbs))
	for k := range sess.Breadcrumbs {
		crumbs = append(crumbs, k)
	}
	recent := make([]RequestSummary, len(sess.RecentRequests))
	copy(recent, sess.RecentRequests)

	return Snapshot{
		ID:             sess.ID,
		Token:          sess.Token,
		CanaryToken:    sess.CanaryToken,
		Authenticated:  sess.Authenticated,
		FakeJWT:        sess.FakeJWT,
		IP:             sess.IP,
		UserAgent:      sess.UserAgent,
		Persona:        sess.Persona,
		Tier:           sess.Tier,
		RequestCount:   sess.RequestCount,
		TotalDelayMs:   sess.TotalDelayMs,
		LLMCallsUsed:   sess.LLMCallsUsed,
		FirstSeen:      sess.FirstSeen,
		LastSeen:       sess.LastSeen,
		AttackTags:     tags,
		Breadcrumbs:    crumbs,
		RecentRequests: recent,
	}
}

// BuildFakeJWT generates a realistic-looking synthetic decoy JWT for fake login traps.
func BuildFakeJWT(sessionID, ip string, now time.Time) string {
	hdrJSON, _ := json.Marshal(map[string]string{
		"alg": "HS256",
		"typ": "JWT",
	})
	payJSON, _ := json.Marshal(map[string]any{
		"sub":  "ops-staging",
		"sid":  sessionID,
		"role": "staging_admin",
		"iat":  now.Unix(),
		"exp":  now.Add(24 * time.Hour).Unix(),
	})
	h := base64.RawURLEncoding.EncodeToString(hdrJSON)
	p := base64.RawURLEncoding.EncodeToString(payJSON)
	sum := sha256.Sum256([]byte(h + "." + p + "." + ip))
	sig := base64.RawURLEncoding.EncodeToString(sum[:24])
	return h + "." + p + "." + sig
}

func makeKey(ip, ua string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(ua)))
	return ip + ":" + hex.EncodeToString(sum[:4])
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(b)
}
