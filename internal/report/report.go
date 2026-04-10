package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/azmogoo/ironport/internal/fingerprint"
	"github.com/azmogoo/ironport/internal/tlsinspect"
)

// Finding is a fully enriched open-port observation.
type Finding struct {
	Host       string              `json:"host"`
	Port       int                 `json:"port"`
	Open       bool                `json:"open"`
	LatencyMS  float64             `json:"latency_ms"`
	Banner     string              `json:"banner,omitempty"`
	Service    string              `json:"service,omitempty"`
	Product    string              `json:"product,omitempty"`
	Confidence string              `json:"confidence,omitempty"`
	TLS        *tlsinspect.Info    `json:"tls,omitempty"`
	Notes      string              `json:"notes,omitempty"`
	ScannedAt  time.Time           `json:"scanned_at"`
}

// Document is the JSON report envelope.
type Document struct {
	GeneratedAt time.Time  `json:"generated_at"`
	Findings    []Finding  `json:"findings"`
}

// WriteText renders findings as a columnar text report.
func WriteText(w io.Writer, findings []Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "no open ports found")
		return err
	}
	for _, f := range findings {
		line := fmt.Sprintf("%s:%d open (%.1fms)", f.Host, f.Port, f.LatencyMS)
		if f.Service != "" {
			line += " " + f.Service
		}
		if f.Product != "" {
			line += " [" + f.Product + "]"
		}
		if f.Banner != "" {
			line += " banner=" + truncate(f.Banner, 80)
		}
		if f.TLS != nil {
			line += " tls=" + tlsinspect.FormatSummary(f.TLS)
		}
		if f.Notes != "" {
			line += " (" + f.Notes + ")"
		}
		_, err := fmt.Fprintln(w, line)
		if err != nil {
			return err
		}
	}
	return nil
}

// WriteJSON encodes findings as indented JSON.
func WriteJSON(w io.Writer, findings []Finding) error {
	doc := Document{
		GeneratedAt: time.Now().UTC(),
		Findings:    findings,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// Enrich attaches fingerprint metadata to a base finding.
func Enrich(host string, port int, open bool, latency time.Duration, banner string, tls *tlsinspect.Info) Finding {
	tlsDetected := tls != nil
	match := fingerprint.Identify(port, banner, tlsDetected)
	service := match.Service
	if service == "unknown" {
		if wk := fingerprint.WellKnownName(port); wk != "" {
			service = wk
		}
	}
	notes := match.Notes
	if notes == "" && match.Confidence == "low" && banner == "" && tls == nil {
		notes = "no banner"
	}
	return Finding{
		Host:       host,
		Port:       port,
		Open:       open,
		LatencyMS:  float64(latency.Microseconds()) / 1000,
		Banner:     banner,
		Service:    service,
		Product:    match.Product,
		Confidence: match.Confidence,
		TLS:        tls,
		Notes:      notes,
		ScannedAt:  time.Now().UTC(),
	}
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
