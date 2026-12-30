package enrich

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCSVLongestPrefixAndIPv6(t *testing.T) {
	csvData := `
# Comment line
cidr,country,asn,org
203.0.113.0/24,US,AS64500,Example Cloud
203.0.113.128/25,DE,AS64501,Specific Hosting GmbH
2001:db8::/32,NL,AS64502,IPv6 Research Net
`
	e, err := ParseCSV(strings.NewReader(csvData))
	if err != nil {
		t.Fatalf("ParseCSV failed: %v", err)
	}

	// Longest prefix (/25) must win over /24.
	info := e.Lookup("203.0.113.200")
	if info.Country != "DE" || info.ASN != "AS64501" || info.Org != "Specific Hosting GmbH" {
		t.Fatalf("expected /25 match DE, got %+v", info)
	}
	if info.Label() != "DE / AS64501 Specific Hosting GmbH" {
		t.Fatalf("unexpected Label: %q", info.Label())
	}

	// Broader /24 matches lower half.
	info2 := e.Lookup("203.0.113.10")
	if info2.Country != "US" || info2.Org != "Example Cloud" {
		t.Fatalf("expected /24 match US, got %+v", info2)
	}

	// IPv6 match.
	info6 := e.Lookup("2001:db8::42")
	if info6.Country != "NL" || info6.ASN != "AS64502" {
		t.Fatalf("expected IPv6 match NL, got %+v", info6)
	}

	// Unknown IP and invalid IP return empty Info.
	if got := e.Lookup("198.51.100.1"); got.Country != "" || got.Org != "" {
		t.Fatalf("expected empty Info for unknown IP, got %+v", got)
	}
	if got := e.Lookup("not-an-ip"); got.Country != "" || got.Org != "" {
		t.Fatalf("expected empty Info for invalid IP, got %+v", got)
	}
}

func TestLoadCSVFileAndErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "geo.csv")
	if err := os.WriteFile(p, []byte("198.51.100.0/24,JP,AS64510,Tokyo ISP\n"), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	e, err := LoadCSV(p)
	if err != nil {
		t.Fatalf("LoadCSV failed: %v", err)
	}
	info := e.Lookup("198.51.100.55")
	if info.Country != "JP" || info.Org != "Tokyo ISP" {
		t.Fatalf("unexpected LoadCSV lookup: %+v", info)
	}

	if _, err := ParseCSV(strings.NewReader("bad-cidr,US,AS1,Org\n")); err == nil {
		t.Fatalf("expected error on invalid CIDR")
	}
}
