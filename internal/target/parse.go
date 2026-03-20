package target

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Endpoint is a host and port pair ready for scanning.
type Endpoint struct {
	Host string
	Port int
}

// ParseHost resolves a host expression to concrete hostnames or IPs.
// Supports comma-separated lists and CIDR notation for IPv4 networks.
func ParseHost(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty host")
	}

	var hosts []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			expanded, err := expandCIDR(part)
			if err != nil {
				return nil, err
			}
			hosts = append(hosts, expanded...)
			continue
		}
		hosts = append(hosts, part)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no hosts parsed from %q", raw)
	}
	return hosts, nil
}

func expandCIDR(cidr string) ([]string, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid cidr %q: %w", cidr, err)
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("only ipv4 cidr supported: %q", cidr)
	}

	maskSize, _ := ipNet.Mask.Size()
	if maskSize < 24 {
		return nil, fmt.Errorf("cidr too large (max /24): %q", cidr)
	}

	var out []string
	for ip := ip.Mask(ipNet.Mask); ipNet.Contains(ip); incIPv4(ip) {
		out = append(out, ip.String())
		if len(out) > 256 {
			break
		}
	}
	// skip network and broadcast for typical subnets
	if len(out) >= 3 && maskSize <= 30 {
		out = out[1 : len(out)-1]
	}
	return out, nil
}

func incIPv4(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// ParsePorts expands a port specification into individual port numbers.
// Supports single ports, ranges (e.g. 1-1024), and comma-separated lists.
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty port specification")
	}

	seen := make(map[int]struct{})
	var ports []int

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			lo, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port in range %q: %w", part, err)
			}
			hi, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port in range %q: %w", part, err)
			}
			if lo > hi || lo < 1 || hi > 65535 {
				return nil, fmt.Errorf("port range out of bounds: %q", part)
			}
			for p := lo; p <= hi; p++ {
				if _, ok := seen[p]; ok {
					continue
				}
				seen[p] = struct{}{}
				ports = append(ports, p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", part, err)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port out of range: %d", p)
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		ports = append(ports, p)
	}

	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports parsed from %q", spec)
	}
	return ports, nil
}

// BuildEndpoints combines hosts and ports into scan targets.
func BuildEndpoints(hosts []string, ports []int) []Endpoint {
	out := make([]Endpoint, 0, len(hosts)*len(ports))
	for _, h := range hosts {
		for _, p := range ports {
			out = append(out, Endpoint{Host: h, Port: p})
		}
	}
	return out
}
