package enrich

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// Info holds offline GeoIP and ASN metadata for an attacker IP.
type Info struct {
	Country string `json:"country,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
}

// Label returns a concise human-readable summary like "US / AS14061 DigitalOcean".
func (i Info) Label() string {
	asnOrg := strings.TrimSpace(strings.TrimSpace(i.ASN + " " + i.Org))
	switch {
	case i.Country != "" && asnOrg != "":
		return i.Country + " / " + asnOrg
	case i.Country != "":
		return i.Country
	default:
		return asnOrg
	}
}

type entry struct {
	prefix netip.Prefix
	info   Info
}

// Enricher performs offline longest-prefix-match IP-to-Country/ASN lookup with zero network calls.
type Enricher struct {
	entries []entry
}

// LoadCSV loads a local CSV file with columns: cidr,country,asn,org (header row optional).
// Lines starting with '#' or empty lines are ignored.
func LoadCSV(path string) (*Enricher, error) {
	if strings.TrimSpace(path) == "" {
		return &Enricher{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open enrich cidr file %q: %w", path, err)
	}
	defer f.Close()
	return ParseCSV(f)
}

// ParseCSV parses CIDR enrichment records from any io.Reader.
func ParseCSV(r io.Reader) (*Enricher, error) {
	cr := csv.NewReader(r)
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true

	var entries []entry
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse enrich csv: %w", err)
		}
		if len(rec) < 2 {
			continue
		}
		rawCIDR := strings.TrimSpace(rec[0])
		if rawCIDR == "" || strings.EqualFold(rawCIDR, "cidr") || strings.EqualFold(rawCIDR, "network") {
			continue
		}
		prefix, err := parsePrefixOrIP(rawCIDR)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q in enrich file: %w", rawCIDR, err)
		}
		info := Info{
			Country: strings.ToUpper(strings.TrimSpace(field(rec, 1))),
			ASN:     strings.TrimSpace(field(rec, 2)),
			Org:     strings.TrimSpace(field(rec, 3)),
		}
		entries = append(entries, entry{prefix: prefix, info: info})
	}

	// Sort longest prefix first so the first match is always the most specific CIDR.
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].prefix.Bits() > entries[j].prefix.Bits()
	})
	return &Enricher{entries: entries}, nil
}

// Lookup returns offline country and ASN metadata for ipStr, or an empty Info if not matched.
func (e *Enricher) Lookup(ipStr string) Info {
	if e == nil || len(e.entries) == 0 {
		return Info{}
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return Info{}
	}
	addr = addr.Unmap().WithZone("")
	for _, ent := range e.entries {
		if ent.prefix.Contains(addr) {
			return ent.info
		}
	}
	return Info{}
}

func parsePrefixOrIP(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap().WithZone("")
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func field(rec []string, idx int) string {
	if idx < len(rec) {
		return rec[idx]
	}
	return ""
}
