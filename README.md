# ironport

ironport is a small Go network scanner focused on fast TCP discovery, banner grabbing, TLS certificate inspection, and lightweight service fingerprinting. It is intended for authorized security assessments and lab environments only.

## Features

- Concurrent TCP connect scanning with configurable workers and optional rate limiting
- Host parsing for comma-separated targets and small IPv4 CIDR blocks (up to /24)
- Flexible port syntax (`443`, `1-1024`, mixed lists)
- Banner grabbing with simple protocol probes where helpful
- TLS handshake and certificate metadata (version, cipher, subject, validity)
- Heuristic service identification from a built-in fingerprint catalog
- Human-readable text or JSON output

## Requirements

- Go 1.22 or newer

## Build

```bash
make build
```

The binary is written to `bin/ironport`.

## Usage

```bash
./bin/ironport -hosts 192.168.1.0/24 -ports 22,80,443,8080
./bin/ironport -hosts scanme.nmap.org -ports 1-1024 -format json
```

### Common flags

| Flag | Default | Description |
|------|---------|-------------|
| `-hosts` | `127.0.0.1` | Targets (comma-separated or IPv4 CIDR) |
| `-ports` | `22,80,443` | Ports or ranges |
| `-timeout` | `2s` | Dial timeout per probe |
| `-workers` | `200` | Concurrent workers |
| `-rate` | `0` | Max new connections per second |
| `-format` | `text` | `text` or `json` |
| `-banner` | `true` | Grab banners on open ports |
| `-tls` | `true` | Inspect TLS where applicable |

## Legal and ethics

Only scan systems you own or have explicit permission to test. Unauthorized port scanning may violate law or policy.

## License

MIT — see [LICENSE](LICENSE).
