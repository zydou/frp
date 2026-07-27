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

#### Server-side (frps.toml)

Global brute force protection settings that apply to all proxies:

```toml
[bruteForceProtection]
enable = true
perIPLimit = 30       # Max connections per IP within the window
window = "1m"         # Time window for counting connections
banDuration = "10m"   # How long to ban an offending IP
maxIPs = 10000        # Max number of IPs to track (LRU eviction)
whitelist = ["1.2.3.4", "10.0.0.0/8"]  # Trusted IPs/CIDRs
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
banDuration = "30m"   # Longer ban for SSH attackers
```

### Configuration Priority

1. **Proxy-level** (frpc.toml `[proxies.bruteForceProtection]`) — highest priority
2. **Server-level** (frps.toml `[bruteForceProtection]`) — used when proxy doesn't override
3. **Defaults** — used when neither is configured

### Recommended Settings

| Use Case | perIPLimit | window | banDuration |
|----------|-----------|--------|-------------|
| SSH (strict) | 3-5 | 1m | 30m |
| HTTP (permissive) | 30-50 | 1m | 10m |
| Global default | 10-30 | 1m | 10m |

### Example: Protecting SSH

**frps.toml:**
```toml
[bruteForceProtection]
enable = true
perIPLimit = 30
window = "1m"
banDuration = "10m"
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
banDuration = "30m"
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
