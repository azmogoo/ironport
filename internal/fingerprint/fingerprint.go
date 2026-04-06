package fingerprint

import (
	"strings"
)

// Match describes a catalog entry for a known service.
type Match struct {
	Service     string
	Product     string
	Confidence  string // high, medium, low
	Notes       string
}

type rule struct {
	ports   map[int]struct{}
	needTLS bool
	substr  []string
	prefix  []string
	service string
	product string
	conf    string
	notes   string
}

var catalog = []rule{
	{
		ports: map[int]struct{}{22: {}},
		prefix: []string{"SSH-"},
		service: "ssh", product: "OpenSSH", conf: "high",
	},
	{
		ports: map[int]struct{}{25: {}, 587: {}},
		prefix: []string{"220 "},
		service: "smtp", product: "", conf: "medium",
	},
	{
		ports: map[int]struct{}{80: {}, 8080: {}, 8000: {}},
		substr: []string{"HTTP/"},
		service: "http", product: "", conf: "high",
	},
	{
		ports: map[int]struct{}{443: {}, 8443: {}},
		needTLS: true,
		service: "https", product: "", conf: "high", notes: "tls service",
	},
	{
		ports: map[int]struct{}{21: {}},
		prefix: []string{"220"},
		service: "ftp", product: "", conf: "medium",
	},
	{
		ports: map[int]struct{}{3306: {}},
		substr: []string{"mysql", "MariaDB"},
		service: "mysql", product: "MySQL/MariaDB", conf: "high",
	},
	{
		ports: map[int]struct{}{5432: {}},
		substr: []string{"PostgreSQL"},
		service: "postgresql", product: "PostgreSQL", conf: "high",
	},
	{
		ports: map[int]struct{}{6379: {}},
		prefix: []string{"-ERR", "+PONG", "$"},
		service: "redis", product: "Redis", conf: "medium",
	},
	{
		ports: map[int]struct{}{27017: {}},
		service: "mongodb", product: "MongoDB", conf: "low", notes: "port heuristic",
	},
}

// Identify maps port, banner, and tls presence to a service fingerprint.
func Identify(port int, banner string, tlsDetected bool) Match {
	bannerLower := strings.ToLower(banner)

	for _, r := range catalog {
		if len(r.ports) > 0 {
			if _, ok := r.ports[port]; !ok {
				continue
			}
		}
		if r.needTLS && !tlsDetected {
			continue
		}
		if !matchBanner(r, banner, bannerLower) && (len(r.prefix) > 0 || len(r.substr) > 0) {
			continue
		}
		return Match{
			Service:    r.service,
			Product:    r.product,
			Confidence: r.conf,
			Notes:      r.notes,
		}
	}

	if tlsDetected {
		return Match{Service: "tls", Confidence: "medium", Notes: "encrypted stream"}
	}
	if banner != "" {
		return Match{Service: "unknown", Confidence: "low", Notes: "banner present"}
	}
	return Match{Service: "unknown", Confidence: "low"}
}

func matchBanner(r rule, banner, bannerLower string) bool {
	if len(r.prefix) == 0 && len(r.substr) == 0 {
		return true
	}
	for _, p := range r.prefix {
		if strings.HasPrefix(banner, p) {
			return true
		}
	}
	for _, s := range r.substr {
		if strings.Contains(bannerLower, strings.ToLower(s)) {
			return true
		}
	}
	return false
}

// WellKnownName returns IANA-style name for common ports when no fingerprint matched.
func WellKnownName(port int) string {
	switch port {
	case 22:
		return "ssh"
	case 25:
		return "smtp"
	case 80:
		return "http"
	case 443:
		return "https"
	case 445:
		return "smb"
	case 3389:
		return "rdp"
	default:
		return ""
	}
}
