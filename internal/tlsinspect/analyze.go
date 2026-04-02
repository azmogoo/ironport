package tlsinspect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Info summarizes a TLS endpoint after handshake.
type Info struct {
	Version     string
	CipherSuite string
	ServerName  string
	Subject     string
	Issuer      string
	NotBefore   time.Time
	NotAfter    time.Time
	DNSNames    []string
	SelfSigned  bool
}

// Analyze performs a TLS client handshake and extracts certificate metadata.
func Analyze(ctx context.Context, host string, port int, timeout time.Duration) (*Info, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: timeout}

	serverName := host
	if ip := net.ParseIP(host); ip != nil {
		serverName = ""
	}

	cfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS10,
	}

	conn, err := tls.DialWithDialer(&d, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	info := &Info{
		Version:     tlsVersionLabel(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		ServerName:  state.ServerName,
	}

	if len(state.PeerCertificates) == 0 {
		return info, nil
	}
	cert := state.PeerCertificates[0]
	info.Subject = cert.Subject.String()
	info.Issuer = cert.Issuer.String()
	info.NotBefore = cert.NotBefore
	info.NotAfter = cert.NotAfter
	info.DNSNames = append([]string(nil), cert.DNSNames...)
	info.SelfSigned = cert.Subject.String() == cert.Issuer.String()
	return info, nil
}

func tlsVersionLabel(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown (0x%04x)", v)
	}
}

// IsLikelyTLS returns true when a banner looks like TLS binary data.
func IsLikelyTLS(banner string) bool {
	return strings.HasPrefix(banner, "TLS") || len(banner) > 0 && banner[0] < 32
}

// FormatSummary returns a single-line human-readable TLS summary.
func FormatSummary(info *Info) string {
	if info == nil {
		return ""
	}
	parts := []string{info.Version}
	if info.CipherSuite != "" {
		parts = append(parts, info.CipherSuite)
	}
	if info.Subject != "" {
		parts = append(parts, "subj="+info.Subject)
	}
	if info.SelfSigned {
		parts = append(parts, "self-signed")
	}
	return strings.Join(parts, " ")
}

// VerifyHostname checks whether the cert matches the dial host (informational).
func VerifyHostname(host string, cert *x509.Certificate) error {
	if cert == nil {
		return fmt.Errorf("no certificate")
	}
	return cert.VerifyHostname(host)
}
