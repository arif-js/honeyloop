package storage

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSQLiteStorageLifecycleAndBlocklist(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "honeyloop.db")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	store, err := Open(dbPath, logger)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	now := time.Now().UTC()
	ctx := context.Background()

	payload := WritePayload{
		Session: SessionRecord{
			ID:           "sess-001",
			IP:           "203.0.113.99",
			UserAgent:    "scanner/2.0",
			Persona:      "saas-api",
			Tier:         3,
			RequestCount: 1,
			TotalDelayMs: 2500,
			Tags:         []string{"env_probe"},
			FirstSeen:    now,
			LastSeen:     now,
		},
		Event: EventRecord{
			SessionID:      "sess-001",
			IP:             "203.0.113.99",
			Tier:           3,
			Timestamp:      now,
			Method:         "GET",
			Path:           "/.env",
			StatusCode:     200,
			ResponseSource: "template",
			ResponseBody:   "APP_ENV=staging",
			DelayMs:        2500,
		},
		BlocklistAdd: &BlocklistEntry{
			IP:           "203.0.113.99",
			Reason:       "env_probe",
			FirstBlocked: now,
			LastSeen:     now,
			ExpiresAt:    now.Add(24 * time.Hour),
		},
	}

	if err := store.WriteSync(ctx, payload); err != nil {
		t.Fatalf("WriteSync failed: %v", err)
	}

	// Invalid IP must be rejected from blocklist to prevent malformed Nginx rules.
	badPayload := payload
	badPayload.Session.ID = "sess-bad"
	badPayload.Event.SessionID = "sess-bad"
	badPayload.BlocklistAdd = &BlocklistEntry{
		IP:           "not-an-ip; allow all",
		Reason:       "bad",
		FirstBlocked: now,
		LastSeen:     now,
		ExpiresAt:    now.Add(24 * time.Hour),
	}
	if err := store.WriteSync(ctx, badPayload); err != nil {
		t.Fatalf("WriteSync badPayload failed: %v", err)
	}

	bl, err := store.ListBlocklist(ctx)
	if err != nil || len(bl) != 1 || bl[0].IP != "203.0.113.99" {
		t.Fatalf("expected only valid canonical IP in blocklist, got %+v err=%v", bl, err)
	}

	if err := store.Prune(ctx, 30); err != nil {
		t.Fatalf("Prune failed: %v", err)
	}

	if err := store.RemoveBlocklistIP(ctx, "203.0.113.99"); err != nil {
		t.Fatalf("RemoveBlocklistIP failed: %v", err)
	}
	blAfter, _ := store.ListBlocklist(ctx)
	if len(blAfter) != 0 {
		t.Fatalf("expected empty blocklist after removal, got %d", len(blAfter))
	}
}

func TestTruncateUTF8PreservesValidRunes(t *testing.T) {
	multiByte := strings.Repeat("🔥", 10)
	got := truncateUTF8(multiByte, 5)
	if !utf8.ValidString(got) {
		t.Fatalf("truncateUTF8 split a multi-byte rune: %q", got)
	}
	if utf8.RuneCountInString(got) != 5 {
		t.Fatalf("expected 5 runes, got %d", utf8.RuneCountInString(got))
	}
}
