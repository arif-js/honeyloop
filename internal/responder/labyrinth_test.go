package responder

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTryLabyrinthOpenAPI(t *testing.T) {
	for _, path := range []string{"/openapi.json", "/swagger.json", "/api-docs"} {
		res, ok := TryLabyrinth("GET", path, "", "staging.example.test", "hlk_0123456789abcdef")
		if !ok {
			t.Fatalf("expected labyrinth match for %s", path)
		}
		if res.Source != SourceLabyrinth || res.Status != 200 {
			t.Fatalf("unexpected labyrinth result for %s: %+v", path, res)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(res.Body), &doc); err != nil {
			t.Fatalf("invalid OpenAPI JSON for %s: %v", path, err)
		}
		if doc["openapi"] != "3.0.3" {
			t.Fatalf("expected openapi 3.0.3, got %v", doc["openapi"])
		}
		if len(res.Breadcrumbs) == 0 {
			t.Fatalf("expected breadcrumbs from OpenAPI labyrinth")
		}
	}
}

func TestTryLabyrinthEndlessPagination(t *testing.T) {
	res1, ok := TryLabyrinth("GET", "/api/v1/records", "", "staging.example.test", "hlk_aaaabbbbccccdddd")
	if !ok {
		t.Fatalf("expected labyrinth match for /api/v1/records")
	}
	var page1 struct {
		Page       int              `json:"page"`
		HasMore    bool             `json:"has_more"`
		NextCursor string           `json:"next_cursor"`
		Items      []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(res1.Body), &page1); err != nil {
		t.Fatalf("invalid JSON page: %v", err)
	}
	if !page1.HasMore || page1.Page != 1 || !strings.HasPrefix(page1.NextCursor, "hl_2_") || len(page1.Items) != 4 {
		t.Fatalf("unexpected pagination page1: %+v", page1)
	}
	if !strings.Contains(res1.Body, "hlk_aaaabbbbccccdddd") {
		t.Fatalf("expected canary token planted in pagination items")
	}

	res2, ok := TryLabyrinth("GET", "/api/v1/records", "cursor="+page1.NextCursor, "staging.example.test", "hlk_aaaabbbbccccdddd")
	if !ok {
		t.Fatalf("expected labyrinth match for next cursor")
	}
	var page2 struct {
		Page       int    `json:"page"`
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal([]byte(res2.Body), &page2); err != nil {
		t.Fatalf("invalid JSON page2: %v", err)
	}
	if page2.Page != 2 || !strings.HasPrefix(page2.NextCursor, "hl_3_") {
		t.Fatalf("expected page=2 next=hl_3_*, got %+v", page2)
	}
}

func TestTryLabyrinthRecursiveHTMLDirectoryAndEscaping(t *testing.T) {
	res, ok := TryLabyrinth("GET", "/backups/<script>alert(1)</script>/2026", "", "hlk_1111222233334444", "saas-api")
	if !ok {
		t.Fatalf("expected labyrinth match for /backups/...")
	}
	if res.Source != SourceLabyrinth || !strings.Contains(res.ContentType, "text/html") {
		t.Fatalf("unexpected HTML directory response: %+v", res)
	}
	if strings.Contains(res.Body, "<script>alert(1)</script>") {
		t.Fatalf("raw script tag leaked into HTML directory listing")
	}
	if !strings.Contains(res.Body, "&lt;script&gt;") {
		t.Fatalf("expected escaped path in HTML directory listing")
	}
	if len(res.Breadcrumbs) == 0 {
		t.Fatalf("expected subdirectory breadcrumbs")
	}
}

func TestTryLabyrinthIgnoresNonMatchingRoutes(t *testing.T) {
	if _, ok := TryLabyrinth("POST", "/openapi.json", "", "", "saas-api"); ok {
		t.Fatalf("expected POST /openapi.json not to trigger labyrinth")
	}
	if _, ok := TryLabyrinth("GET", "/.env", "", "", "saas-api"); ok {
		t.Fatalf("expected GET /.env not to trigger labyrinth")
	}
	for _, sibling := range []string{"/_hl_agent_anything", "/files_other", "/archive_old", "/backups_test", "/api/v1/export_other"} {
		if _, ok := TryLabyrinth("GET", sibling, "", "", ""); ok {
			t.Fatalf("expected sibling path %q not to match labyrinth prefix", sibling)
		}
	}
}

func TestTryLabyrinthCapsDeepDirectoryLinks(t *testing.T) {
	deep := "/files" + strings.Repeat("/nested-shard", 60)
	res, ok := TryLabyrinth("GET", deep, "", "", "")
	if !ok {
		t.Fatalf("expected deep /files path to trigger labyrinth")
	}
	for _, b := range res.Breadcrumbs {
		if len(b) > 128 {
			t.Fatalf("expected capped breadcrumb length for deep path, got len=%d (%q)", len(b), b)
		}
	}
}
