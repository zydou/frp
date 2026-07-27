# frp - Brute Force Protection Fork

This fork adds **brute force protection** to frp, helping protect your exposed services (like SSH) from unauthorized access attempts.

> **Note:** For full frp documentation and other configuration options, please refer to the [original frp repository](https://github.com/fatedier/frp).

---

## Brute Force Protection Feature

frp's simple TCP proxy mode forwards all connections to your internal service, making it vulnerable to brute force attacks from the internet. This feature adds rate limiting and automatic IP banning at the frps (server) level.

### How It Works

- Tracks connection attempts per source IP within a configurable time window
- Automatically bans IPs that exceed the connection limit
- Supports per-proxy configuration override (frpc can override frps settings)
- Whitelist support for trusted IPs/CIDRs

### Configuration

> **Note:** Time values are specified in **seconds** (e.g., `60` = 1 minute, `600` = 10 minutes).

#### Server-side (frps.toml)

Global brute force protection settings that apply to all proxies:

```toml
[bruteForceProtection]
enable = true
perIPLimit = 30       # Max connections per IP within the window
window = 60           # Time window in seconds (60 = 1 minute)
banDuration = 600     # Ban duration in seconds (600 = 10 minutes)
maxIPs = 10000        # Max number of IPs to track (LRU eviction)
whitelist = ["1.2.3.4", "10.0.0.0/8"]  # Trusted IPs/CIDRs (optional)
```

#### Client-side (frpc.toml) - Per-Proxy Override

Override global settings for specific proxies. This is useful when you want stricter limits for SSH while keeping HTTP proxies more permissive:

```toml
[[proxies]]
name = "ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000

[proxies.bruteForceProtection]
enable = true
perIPLimit = 3        # Stricter limit for SSH
banDuration = 1800    # Longer ban for SSH attackers (30 minutes)
```

### Configuration Priority

1. **Proxy-level** (frpc.toml `[proxies.bruteForceProtection]`) — highest priority
2. **Server-level** (frps.toml `[bruteForceProtection]`) — used when proxy doesn't override
3. **Defaults** — used when neither is configured

### Configuration Reference

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enable` | bool | `false` | Enable brute force protection |
| `perIPLimit` | int | `10` | Max connections per IP within the window |
| `window` | int (seconds) | `60` | Time window for counting connections |
| `banDuration` | int (seconds) | `600` | How long to ban an offending IP |
| `maxIPs` | int | `10000` | Max number of IPs to track (LRU eviction) |
| `whitelist` | []string | `[]` | Trusted IPs or CIDRs (always allowed) |

### Recommended Settings

| Use Case | perIPLimit | window | banDuration |
|----------|-----------|--------|-------------|
| SSH (strict) | 3-5 | 60 (1m) | 1800 (30m) |
| HTTP (permissive) | 30-50 | 60 (1m) | 600 (10m) |
| Global default | 10-30 | 60 (1m) | 600 (10m) |

### Example: Protecting SSH

**frps.toml:**
```toml
[bruteForceProtection]
enable = true
perIPLimit = 30
window = 60
banDuration = 600
whitelist = ["your-home-ip"]
```

**frpc.toml:**
```toml
[[proxies]]
name = "ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000

[proxies.bruteForceProtection]
enable = true
perIPLimit = 3
banDuration = 1800
```

---

## Building

```bash
make build
```

## Running Tests

```bash
go test ./pkg/util/bruteforce/... -v
```

---

For complete frp documentation, visit the [original repository](https://github.com/fatedier/frp).
