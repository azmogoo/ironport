package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/azmogoo/ironport/internal/banner"
	"github.com/azmogoo/ironport/internal/report"
	"github.com/azmogoo/ironport/internal/scan"
	"github.com/azmogoo/ironport/internal/target"
	"github.com/azmogoo/ironport/internal/tlsinspect"
)

func run(args []string) error {
	fs := flag.NewFlagSet("ironport", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	hostsFlag := fs.String("hosts", "127.0.0.1", "comma-separated hosts or ipv4 cidr")
	portsFlag := fs.String("ports", "22,80,443", "ports or ranges (e.g. 1-1024,8080)")
	timeout := fs.Duration("timeout", 2*time.Second, "tcp dial timeout")
	workers := fs.Int("workers", 200, "concurrent probe workers")
	rate := fs.Int("rate", 0, "max new connections per second (0 = unlimited)")
	format := fs.String("format", "text", "output format: text or json")
	grab := fs.Bool("banner", true, "grab service banners on open ports")
	tlsProbe := fs.Bool("tls", true, "inspect tls certificates on likely tls ports")

	if err := fs.Parse(args); err != nil {
		return err
	}

	hosts, err := target.ParseHost(*hostsFlag)
	if err != nil {
		return fmt.Errorf("hosts: %w", err)
	}
	ports, err := target.ParsePorts(*portsFlag)
	if err != nil {
		return fmt.Errorf("ports: %w", err)
	}

	endpoints := target.BuildEndpoints(hosts, ports)
	sc := scan.New(scan.Options{
		Timeout:   *timeout,
		Workers:   *workers,
		RateLimit: *rate,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	results := sc.Scan(ctx, endpoints)
	var open []report.Finding

	for res := range results {
		if !res.Open {
			continue
		}
		var b string
		if *grab {
			b, _ = banner.Grab(ctx, res.Host, res.Port, *timeout)
		}

		var tlsInfo *tlsinspect.Info
		if *tlsProbe && shouldTLS(res.Port, b) {
			tlsInfo, _ = tlsinspect.Analyze(ctx, res.Host, res.Port, *timeout)
		}

		open = append(open, report.Enrich(res.Host, res.Port, true, res.Latency, b, tlsInfo))
	}

	sort.Slice(open, func(i, j int) bool {
		if open[i].Host != open[j].Host {
			return open[i].Host < open[j].Host
		}
		return open[i].Port < open[j].Port
	})

	switch strings.ToLower(*format) {
	case "json":
		return report.WriteJSON(os.Stdout, open)
	case "text":
		return report.WriteText(os.Stdout, open)
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
}

func shouldTLS(port int, bannerText string) bool {
	switch port {
	case 443, 8443, 993, 995, 465, 636, 3389:
		return true
	default:
		return tlsinspect.IsLikelyTLS(bannerText)
	}
}
