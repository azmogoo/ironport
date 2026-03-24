package scan

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/azmogoo/ironport/internal/target"
)

// Result describes the outcome of a single TCP connect probe.
type Result struct {
	Host     string
	Port     int
	Open     bool
	Latency  time.Duration
	Err      error
}

// Options tune concurrent scanning behavior.
type Options struct {
	Timeout    time.Duration
	Workers    int
	RateLimit  int // max new dials per second, 0 disables
}

// Scanner performs parallel TCP connect scans.
type Scanner struct {
	opts Options
}

// New returns a scanner with sane defaults applied to opts.
func New(opts Options) *Scanner {
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	if opts.Workers <= 0 {
		opts.Workers = 200
	}
	return &Scanner{opts: opts}
}

// Scan probes every endpoint and sends results on the returned channel.
// The channel is closed when all probes finish or ctx is cancelled.
func (s *Scanner) Scan(ctx context.Context, endpoints []target.Endpoint) <-chan Result {
	out := make(chan Result, s.opts.Workers)

	go func() {
		defer close(out)

		sem := make(chan struct{}, s.opts.Workers)
		var wg sync.WaitGroup

		var tick <-chan time.Time
		if s.opts.RateLimit > 0 {
			ticker := time.NewTicker(time.Second / time.Duration(s.opts.RateLimit))
			defer ticker.Stop()
			tick = ticker.C
		}

		for _, ep := range endpoints {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			default:
			}

			if tick != nil {
				select {
				case <-ctx.Done():
					wg.Wait()
					return
				case <-tick:
				}
			}

			ep := ep
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				res := s.probe(ctx, ep)
				select {
				case out <- res:
				case <-ctx.Done():
				}
			}()
		}
		wg.Wait()
	}()

	return out
}

func (s *Scanner) probe(ctx context.Context, ep target.Endpoint) Result {
	addr := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
	start := time.Now()

	d := net.Dialer{Timeout: s.opts.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	latency := time.Since(start)

	if err != nil {
		return Result{
			Host:    ep.Host,
			Port:    ep.Port,
			Open:    false,
			Latency: latency,
			Err:     err,
		}
	}
	_ = conn.Close()
	return Result{
		Host:    ep.Host,
		Port:    ep.Port,
		Open:    true,
		Latency: latency,
	}
}
