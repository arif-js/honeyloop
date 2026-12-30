package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	maxUserAgentRunes = 512
	maxPathRunes      = 1024
	maxQueryRunes     = 1024
	maxHeadersRunes   = 4096
	maxBodyRunes      = 4096
)

// SessionRecord mirrors a row in the sessions table.
type SessionRecord struct {
	ID           string    `json:"id"`
	IP           string    `json:"ip"`
	UserAgent    string    `json:"user_agent"`
	Persona      string    `json:"persona"`
	Tier         int       `json:"tier"`
	RequestCount int       `json:"request_count"`
	TotalDelayMs int64     `json:"total_delay_ms"`
	LLMCalls     int       `json:"llm_calls"`
	Country      string    `json:"country,omitempty"`
	ASNOrg       string    `json:"asn_org,omitempty"`
	Tags         []string  `json:"tags"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

// EventRecord mirrors a row in the events table.
type EventRecord struct {
	ID             int64     `json:"id"`
	SessionID      string    `json:"session_id"`
	IP             string    `json:"ip"`
	Tier           int       `json:"tier"`
	Timestamp      time.Time `json:"timestamp"`
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	Query          string    `json:"query"`
	HeadersJSON    string    `json:"headers_json"`
	BodySnippet    string    `json:"body_snippet"`
	StatusCode     int       `json:"status_code"`
	ResponseSource string    `json:"response_source"`
	ResponseBody   string    `json:"response_body"`
	DelayMs        int64     `json:"delay_ms"`
}

// BlocklistEntry mirrors a row in the blocklist table.
type BlocklistEntry struct {
	IP           string    `json:"ip"`
	Reason       string    `json:"reason"`
	FirstBlocked time.Time `json:"first_blocked"`
	LastSeen     time.Time `json:"last_seen"`
	HitCount     int       `json:"hit_count"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// PathCount holds a top-targeted path metric.
type PathCount struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
}

// OverviewStats holds aggregate dashboard telemetry.
type OverviewStats struct {
	TotalSessions  int         `json:"total_sessions"`
	Tier3Sessions  int         `json:"tier3_sessions"`
	TotalEvents    int         `json:"total_events"`
	TotalDelayMs   int64       `json:"total_delay_ms"`
	BlockedIPCount int         `json:"blocked_ip_count"`
	TopPaths       []PathCount `json:"top_paths"`
}

// WritePayload batches a session upsert, event insert, and optional blocklist upsert for the async worker.
type WritePayload struct {
	Session      SessionRecord
	Event        EventRecord
	BlocklistAdd *BlocklistEntry
}

// Store wraps a pure-Go SQLite database with WAL mode and a serialized async write worker.
type Store struct {
	db     *sql.DB
	logger *slog.Logger
	queue  chan WritePayload
	wg     sync.WaitGroup
	once   sync.Once
}

// Open initializes SQLite at sqlitePath, enables WAL mode, runs migrations, and starts the write worker.
func Open(sqlitePath string, logger *slog.Logger) (*Store, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if sqlitePath != ":memory:" {
		dir := filepath.Dir(sqlitePath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create sqlite dir %q: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", sqlitePath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", sqlitePath, err)
	}
	// Single connection serializes writes cleanly and avoids SQLITE_BUSY under concurrent scans.
	db.SetMaxOpenConns(1)

	if err := configureAndMigrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	s := &Store{
		db:     db,
		logger: logger,
		queue:  make(chan WritePayload, 1024),
	}
	s.wg.Add(1)
	go s.writeLoop()
	return s, nil
}

func configureAndMigrate(db *sql.DB) error {
	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			return fmt.Errorf("exec pragma %q: %w", p, err)
		}
	}

	schema := `
	CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		ip TEXT NOT NULL,
		user_agent TEXT NOT NULL DEFAULT '',
		persona TEXT NOT NULL,
		tier INTEGER NOT NULL,
		request_count INTEGER NOT NULL DEFAULT 1,
		total_delay_ms INTEGER NOT NULL DEFAULT 0,
		llm_calls INTEGER NOT NULL DEFAULT 0,
		country TEXT NOT NULL DEFAULT '',
		asn_org TEXT NOT NULL DEFAULT '',
		tags_json TEXT NOT NULL DEFAULT '[]',
		first_seen TEXT NOT NULL,
		last_seen TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_sessions_ip_last_seen ON sessions(ip, last_seen DESC);

	CREATE TABLE IF NOT EXISTS events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id TEXT NOT NULL,
		ip TEXT NOT NULL,
		tier INTEGER NOT NULL,
		timestamp TEXT NOT NULL,
		method TEXT NOT NULL,
		path TEXT NOT NULL,
		query TEXT NOT NULL DEFAULT '',
		headers_json TEXT NOT NULL DEFAULT '{}',
		body_snippet TEXT NOT NULL DEFAULT '',
		status_code INTEGER NOT NULL,
		response_source TEXT NOT NULL,
		response_body TEXT NOT NULL DEFAULT '',
		delay_ms INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, timestamp ASC);
	CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);

	CREATE TABLE IF NOT EXISTS blocklist (
		ip TEXT PRIMARY KEY,
		reason TEXT NOT NULL,
		first_blocked TEXT NOT NULL,
		last_seen TEXT NOT NULL,
		hit_count INTEGER NOT NULL DEFAULT 1,
		expires_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_blocklist_expires ON blocklist(expires_at);

	CREATE TABLE IF NOT EXISTS llm_cache (
		cache_key TEXT PRIMARY KEY,
		status INTEGER NOT NULL,
		content_type TEXT NOT NULL,
		body TEXT NOT NULL,
		breadcrumbs_json TEXT NOT NULL DEFAULT '[]',
		expires_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_llm_cache_expires ON llm_cache(expires_at);
	`
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("migrate sqlite schema: %w", err)
	}

	// Idempotent migrations for existing v1.0.0 SQLite databases missing country/asn_org columns.
	_, _ = db.Exec(`ALTER TABLE sessions ADD COLUMN country TEXT NOT NULL DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE sessions ADD COLUMN asn_org TEXT NOT NULL DEFAULT ''`)
	return nil
}

// GetLLMCache retrieves a non-expired persistent LLM decoy response by cache key.
func (s *Store) GetLLMCache(ctx context.Context, key string) (status int, contentType, body string, breadcrumbs []string, expiresAt time.Time, ok bool) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	var crumbsRaw, expRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT status, content_type, body, breadcrumbs_json, expires_at
		FROM llm_cache
		WHERE cache_key = ? AND expires_at > ?
	`, key, nowStr).Scan(&status, &contentType, &body, &crumbsRaw, &expRaw)
	if err != nil {
		return 0, "", "", nil, time.Time{}, false
	}
	_ = json.Unmarshal([]byte(crumbsRaw), &breadcrumbs)
	expiresAt, _ = time.Parse(time.RFC3339Nano, expRaw)
	return status, contentType, body, breadcrumbs, expiresAt, true
}

// SetLLMCache persists an LLM decoy response in SQLite for cross-restart reuse.
// Uses an independent bounded write context so a dropped scanner connection never aborts caching a paid LLM response.
func (s *Store) SetLLMCache(_ context.Context, key string, status int, contentType, body string, breadcrumbs []string, expiresAt time.Time) {
	writeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	crumbsJSON, _ := json.Marshal(breadcrumbs)
	_, err := s.db.ExecContext(writeCtx, `
		INSERT INTO llm_cache (cache_key, status, content_type, body, breadcrumbs_json, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(cache_key) DO UPDATE SET
			status = excluded.status,
			content_type = excluded.content_type,
			body = excluded.body,
			breadcrumbs_json = excluded.breadcrumbs_json,
			expires_at = excluded.expires_at
	`,
		truncateUTF8(key, 256),
		status,
		truncateUTF8(contentType, 128),
		truncateUTF8(body, maxBodyRunes),
		string(crumbsJSON),
		expiresAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		s.logger.Warn("llm_cache_write_failed", "error", err)
	}
}

// Enqueue queues a write payload without blocking HTTP request handlers.
func (s *Store) Enqueue(p WritePayload) {
	select {
	case s.queue <- p:
	default:
		s.logger.Warn("storage_queue_full_dropping_event", "ip", p.Session.IP, "path", p.Event.Path)
	}
}

// WriteSync persists a WritePayload immediately (useful for tests and synchronous callers).
func (s *Store) WriteSync(ctx context.Context, p WritePayload) error {
	return s.persist(ctx, p)
}

func (s *Store) writeLoop() {
	defer s.wg.Done()
	for payload := range s.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := s.persist(ctx, payload); err != nil {
			s.logger.Error("storage_persist_failed", "error", err)
		}
		cancel()
	}
}

func (s *Store) persist(ctx context.Context, p WritePayload) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	tagsJSON, _ := json.Marshal(p.Session.Tags)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO sessions (id, ip, user_agent, persona, tier, request_count, total_delay_ms, llm_calls, country, asn_org, tags_json, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			tier = MAX(sessions.tier, excluded.tier),
			request_count = excluded.request_count,
			total_delay_ms = excluded.total_delay_ms,
			llm_calls = excluded.llm_calls,
			country = CASE WHEN excluded.country != '' THEN excluded.country ELSE sessions.country END,
			asn_org = CASE WHEN excluded.asn_org != '' THEN excluded.asn_org ELSE sessions.asn_org END,
			tags_json = excluded.tags_json,
			last_seen = excluded.last_seen
	`,
		p.Session.ID,
		p.Session.IP,
		truncateUTF8(p.Session.UserAgent, maxUserAgentRunes),
		p.Session.Persona,
		p.Session.Tier,
		p.Session.RequestCount,
		p.Session.TotalDelayMs,
		p.Session.LLMCalls,
		truncateUTF8(p.Session.Country, 16),
		truncateUTF8(p.Session.ASNOrg, 128),
		string(tagsJSON),
		p.Session.FirstSeen.UTC().Format(time.RFC3339Nano),
		p.Session.LastSeen.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("upsert session: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO events (session_id, ip, tier, timestamp, method, path, query, headers_json, body_snippet, status_code, response_source, response_body, delay_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		p.Event.SessionID,
		p.Event.IP,
		p.Event.Tier,
		p.Event.Timestamp.UTC().Format(time.RFC3339Nano),
		p.Event.Method,
		truncateUTF8(p.Event.Path, maxPathRunes),
		truncateUTF8(p.Event.Query, maxQueryRunes),
		truncateUTF8(p.Event.HeadersJSON, maxHeadersRunes),
		truncateUTF8(p.Event.BodySnippet, maxBodyRunes),
		p.Event.StatusCode,
		p.Event.ResponseSource,
		truncateUTF8(p.Event.ResponseBody, maxBodyRunes),
		p.Event.DelayMs,
	)
	if err != nil {
		return fmt.Errorf("insert event: %w", err)
	}

	if p.BlocklistAdd != nil {
		if canonicalIP, ok := CanonicalIP(p.BlocklistAdd.IP); ok {
			b := p.BlocklistAdd
			_, err = tx.ExecContext(ctx, `
				INSERT INTO blocklist (ip, reason, first_blocked, last_seen, hit_count, expires_at)
				VALUES (?, ?, ?, ?, 1, ?)
				ON CONFLICT(ip) DO UPDATE SET
					reason = excluded.reason,
					last_seen = excluded.last_seen,
					hit_count = blocklist.hit_count + 1,
					expires_at = excluded.expires_at
			`,
				canonicalIP,
				truncateUTF8(b.Reason, 128),
				b.FirstBlocked.UTC().Format(time.RFC3339Nano),
				b.LastSeen.UTC().Format(time.RFC3339Nano),
				b.ExpiresAt.UTC().Format(time.RFC3339Nano),
			)
			if err != nil {
				return fmt.Errorf("upsert blocklist: %w", err)
			}
		}
	}

	return tx.Commit()
}

// CanonicalIP validates and canonicalizes an IP address, stripping IPv6 zone identifiers.
func CanonicalIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return addr.Unmap().WithZone("").String(), true
}

// ListSessions returns the most recently active sessions.
func (s *Store) ListSessions(ctx context.Context, limit int) ([]SessionRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, ip, user_agent, persona, tier, request_count, total_delay_ms, llm_calls, country, asn_org, tags_json, first_seen, last_seen
		FROM sessions
		ORDER BY last_seen DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]SessionRecord, 0)
	for rows.Next() {
		var r SessionRecord
		var tagsRaw, firstRaw, lastRaw string
		if err := rows.Scan(&r.ID, &r.IP, &r.UserAgent, &r.Persona, &r.Tier, &r.RequestCount, &r.TotalDelayMs, &r.LLMCalls, &r.Country, &r.ASNOrg, &tagsRaw, &firstRaw, &lastRaw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsRaw), &r.Tags)
		r.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstRaw)
		r.LastSeen, _ = time.Parse(time.RFC3339Nano, lastRaw)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetSession returns a single session by ID.
func (s *Store) GetSession(ctx context.Context, id string) (SessionRecord, error) {
	var r SessionRecord
	var tagsRaw, firstRaw, lastRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, ip, user_agent, persona, tier, request_count, total_delay_ms, llm_calls, country, asn_org, tags_json, first_seen, last_seen
		FROM sessions WHERE id = ?
	`, id).Scan(&r.ID, &r.IP, &r.UserAgent, &r.Persona, &r.Tier, &r.RequestCount, &r.TotalDelayMs, &r.LLMCalls, &r.Country, &r.ASNOrg, &tagsRaw, &firstRaw, &lastRaw)
	if err != nil {
		return SessionRecord{}, err
	}
	_ = json.Unmarshal([]byte(tagsRaw), &r.Tags)
	r.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstRaw)
	r.LastSeen, _ = time.Parse(time.RFC3339Nano, lastRaw)
	return r, nil
}

// GetSessionEvents returns the chronological transcript for a session.
func (s *Store) GetSessionEvents(ctx context.Context, sessionID string, limit int) ([]EventRecord, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, session_id, ip, tier, timestamp, method, path, query, headers_json, body_snippet, status_code, response_source, response_body, delay_ms
		FROM events
		WHERE session_id = ?
		ORDER BY timestamp ASC
		LIMIT ?
	`, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEvents(rows)
}

// ListRecentEvents returns the latest events across all sessions.
func (s *Store) ListRecentEvents(ctx context.Context, limit int) ([]EventRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, session_id, ip, tier, timestamp, method, path, query, headers_json, body_snippet, status_code, response_source, response_body, delay_ms
		FROM events
		ORDER BY timestamp DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEvents(rows)
}

func scanEvents(rows *sql.Rows) ([]EventRecord, error) {
	out := make([]EventRecord, 0)
	for rows.Next() {
		var e EventRecord
		var tsRaw string
		if err := rows.Scan(&e.ID, &e.SessionID, &e.IP, &e.Tier, &tsRaw, &e.Method, &e.Path, &e.Query, &e.HeadersJSON, &e.BodySnippet, &e.StatusCode, &e.ResponseSource, &e.ResponseBody, &e.DelayMs); err != nil {
			return nil, err
		}
		e.Timestamp, _ = time.Parse(time.RFC3339Nano, tsRaw)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListBlocklist returns all non-expired confirmed attacker IPs.
func (s *Store) ListBlocklist(ctx context.Context) ([]BlocklistEntry, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	rows, err := s.db.QueryContext(ctx, `
		SELECT ip, reason, first_blocked, last_seen, hit_count, expires_at
		FROM blocklist
		WHERE expires_at > ?
		ORDER BY last_seen DESC
	`, nowStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]BlocklistEntry, 0)
	for rows.Next() {
		var b BlocklistEntry
		var firstRaw, lastRaw, expRaw string
		if err := rows.Scan(&b.IP, &b.Reason, &firstRaw, &lastRaw, &b.HitCount, &expRaw); err != nil {
			return nil, err
		}
		b.FirstBlocked, _ = time.Parse(time.RFC3339Nano, firstRaw)
		b.LastSeen, _ = time.Parse(time.RFC3339Nano, lastRaw)
		b.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expRaw)
		out = append(out, b)
	}
	return out, rows.Err()
}

// RemoveBlocklistIP deletes a false-positive IP from the blocklist.
func (s *Store) RemoveBlocklistIP(ctx context.Context, ip string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blocklist WHERE ip = ?`, ip)
	return err
}

// Stats returns aggregate metrics for the admin overview dashboard.
func (s *Store) Stats(ctx context.Context) (OverviewStats, error) {
	st := OverviewStats{TopPaths: make([]PathCount, 0)}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN tier >= 3 THEN 1 ELSE 0 END), 0), COALESCE(SUM(total_delay_ms), 0) FROM sessions`).
		Scan(&st.TotalSessions, &st.Tier3Sessions, &st.TotalDelayMs); err != nil {
		return OverviewStats{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&st.TotalEvents); err != nil {
		return OverviewStats{}, err
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blocklist WHERE expires_at > ?`, nowStr).Scan(&st.BlockedIPCount); err != nil {
		return OverviewStats{}, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT path, COUNT(*) AS cnt
		FROM events
		GROUP BY path
		ORDER BY cnt DESC
		LIMIT 8
	`)
	if err != nil {
		return OverviewStats{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var pc PathCount
		if err := rows.Scan(&pc.Path, &pc.Count); err != nil {
			return OverviewStats{}, err
		}
		st.TopPaths = append(st.TopPaths, pc)
	}
	return st, rows.Err()
}

// Prune deletes sessions, events, expired blocklist rows, and expired llm_cache rows
// older than retentionDays and runs a WAL truncate checkpoint to keep disk usage bounded.
func (s *Store) Prune(ctx context.Context, retentionDays int) error {
	if retentionDays < 1 {
		return nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).Format(time.RFC3339Nano)
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE timestamp < ?`, cutoff); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen < ?`, cutoff); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM blocklist WHERE expires_at <= ?`, nowStr); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM llm_cache WHERE expires_at <= ?`, nowStr); err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`)
	return nil
}

// Close drains pending async writes and closes the SQLite handle cleanly.
func (s *Store) Close() error {
	var err error
	s.once.Do(func() {
		close(s.queue)
		s.wg.Wait()
		err = s.db.Close()
	})
	return err
}

func truncateUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}
