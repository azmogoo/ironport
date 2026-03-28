package banner

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"time"
)

const maxBannerBytes = 512

// Grab reads an initial service banner from an open TCP port.
func Grab(ctx context.Context, host string, port int, timeout time.Duration) (string, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// some protocols expect a client probe first
	if port == 80 || port == 8080 || port == 8000 {
		_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	} else if port == 21 || port == 22 || port == 25 {
		// wait for server greeting
	}

	reader := bufio.NewReader(conn)
	buf := make([]byte, maxBannerBytes)
	n, err := reader.Read(buf)
	if err != nil && n == 0 {
		return "", err
	}

	text := strings.TrimSpace(string(buf[:n]))
	text = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, text)
	return strings.Join(strings.Fields(text), " "), nil
}
