# Network Audit Tools v2.2

A modular Python toolkit for auditing your local network for security issues.

**⚠️ AUTHORIZED USE ONLY** - Only use these tools on networks you own or have explicit permission to test.

## What's New in v2.2

- **Unified Full Audit** - Single command `full_audit.py` runs complete security audit
- **CVE/Vulnerability Matching** - Detects known vulnerable versions (OpenSSH, Apache, nginx, MySQL, etc.)
- **UDP Scanning** - Protocol-specific probes for DNS, SNMP, NTP, Minecraft Bedrock, game servers
- **Internal ↔ External Correlation** - Maps external ports to internal services
- **Improved Version Detection** - Better banner parsing for MySQL, PostgreSQL

## What's in v2.1

- **Active Web Fingerprinting** - Identifies 30+ services by probing endpoints, not guessing by port
- **External Exposure Scanner** - Check what services are visible from the internet
- **SMB/NetBIOS Enumeration** - Share listing, null session testing
- **SNMP/DNS/RPC/NFS Enumeration** - Protocol-specific security checks
- **Expanded Service Detection** - NAS platforms, *arr stack, media servers, dashboards

## Project Structure

```
network_audit_tools/
├── full_audit.py            # Unified audit - runs everything (NEW)
├── credential_audit.py      # Credential auditor entry point
├── recon_advanced_v2.py     # Network scanner
├── external_audit.py        # External exposure scanner
├── requirements.txt         # Python dependencies
├── README.md
├── lib/                     # Modular library
│   ├── __init__.py
│   ├── auditor.py           # Main CredentialAuditor class
│   ├── colors.py            # ANSI color utilities
│   ├── credentials.py       # Default credential dictionaries
│   ├── findings.py          # Finding/AuditResult data classes
│   ├── vulnerability.py     # CVE matching module (NEW)
│   ├── testers/             # Service-specific testers
│   │   ├── ssh.py, database.py, network.py, web.py
│   │   ├── smb.py, enumeration.py, fingerprint.py
│   └── scanner/             # Port scanning modules
│       ├── port_scanner.py  # TCP/UDP port scanner
│       ├── udp_probes.py    # UDP protocol probes (NEW)
│       ├── models.py, ports.py, discovery.py
└── output/                  # Scan and audit reports
```

## Installation

```bash
cd network_audit_tools

# Create virtual environment
python3 -m venv venv

# Activate it
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## Quick Start

```bash
# Option 1: Run full audit (recommended)
python3 full_audit.py

# Option 2: Run individual tools
python3 recon_advanced_v2.py --banner      # Scan network
python3 credential_audit.py -i output/scan_*.json  # Test credentials
python3 external_audit.py                  # Check external exposure
```

## Full Audit (NEW)

Single command for complete security audit:

```bash
# Full audit of local network
python3 full_audit.py

# Scan specific network
python3 full_audit.py -t 192.168.1.0/24

# Skip external exposure check
python3 full_audit.py --skip-external

# Skip credential testing
python3 full_audit.py --skip-credentials

# Include UDP scanning (slower)
python3 full_audit.py --udp
```

**Phases:**
1. Network Discovery & Port Scan
2. Service Fingerprinting
3. Credential & Service Audit
4. Vulnerability Matching (CVE detection)
5. External Exposure Check
6. Internal ↔ External Correlation

## Network Scanner

Discovers hosts, open ports, services, and OS fingerprinting.

```bash
# Basic scan (auto-detects local network)
python3 recon_advanced_v2.py

# Scan with banner grabbing (recommended)
python3 recon_advanced_v2.py --banner

# Scan specific network
python3 recon_advanced_v2.py -t 192.168.1.0/24 --banner

# Scan single host with extended ports
python3 recon_advanced_v2.py -t 192.168.1.100 --extended --banner

# Scan ALL 65535 ports (slow - several minutes per host)
python3 recon_advanced_v2.py -t 192.168.1.100 -p 1-65535 --banner
```

**Options:**
| Flag | Description |
|------|-------------|
| `-t, --target` | Target IP or network (e.g., 192.168.1.0/24) |
| `-p, --ports` | Custom ports (e.g., "22,80,443", "1-1024", or "1-65535" for all) |
| `-T, --threads` | Thread count (default: 100) |
| `--timeout` | Connection timeout in seconds (default: 1.0) |
| `--extended` | Scan ~50 common ports |
| `--banner` | Grab service banners |
| `--skip-ports` | Host discovery only |

## Credential Auditor

Tests discovered hosts for default/weak credentials with parallel execution.

```bash
# Basic audit
python3 credential_audit.py -i output/audit_192.168.1.0_24_*.json

# Faster with more threads
python3 credential_audit.py -i output/audit_*.json -T 20

# Test all web services
python3 credential_audit.py -i output/audit_*.json --web-all
```

**Options:**
| Flag | Description |
|------|-------------|
| `-i, --input` | JSON file from scanner (required) |
| `-T, --threads` | Parallel threads (default: 10) |
| `--timeout` | Connection timeout (default: 5.0) |
| `--web-all` | Test generic web credentials on all HTTP services |
| `-q, --quiet` | Only show findings |
| `-v, --verbose` | Show debug info |

## External Exposure Auditor

Scans your public IP to identify services exposed to the internet.

```bash
# Auto-detect public IP and scan
python3 external_audit.py

# Quick scan (fewer ports)
python3 external_audit.py -q

# Compare with internal scan
python3 external_audit.py -c output/audit_*.json

# Use Shodan for additional intelligence
python3 external_audit.py --shodan

# Scan specific public IP
python3 external_audit.py -t 203.0.113.42
```

**Options:**
| Flag | Description |
|------|-------------|
| `-t, --target` | Specific public IP to scan |
| `-q, --quick` | Quick scan (fewer ports) |
| `-c, --compare` | Compare with internal scan JSON |
| `--shodan` | Query Shodan for intel (requires API key) |
| `--shodan-key` | Shodan API key (or set SHODAN_API_KEY env var) |
| `-o, --output` | Save report to file |
| `--json` | Output as JSON |

**Risk Levels:**
- **CRITICAL**: SSH, RDP, SMB, databases exposed - immediate action required
- **HIGH**: FTP, Telnet, unprotected services
- **MEDIUM**: Web services - verify intentional
- **LOW**: Expected exposures (HTTPS, Plex)

## Active Service Fingerprinting

v2.1 identifies services by probing actual endpoints, not guessing by port number. This means your qBittorrent on port 9090 will be correctly detected.

**Detected Services:**

| Category | Services |
|----------|----------|
| **NAS Platforms** | Unraid, Synology, TrueNAS, OpenMediaVault, QNAP |
| **Media Stack** | Sonarr, Radarr, Lidarr, Prowlarr, Readarr, Bazarr, Overseerr, Ombi |
| **Streaming** | Jellyfin, Plex, Emby |
| **Torrent** | qBittorrent, Transmission, Deluge, ruTorrent |
| **Monitoring** | Prometheus, Grafana, Netdata, Uptime Kuma |
| **Dev Tools** | Gitea, GitLab, code-server, pgAdmin, Adminer |
| **Dashboards** | Heimdall, Homepage, Homarr, Organizr |
| **Network** | Traefik, Nginx Proxy Manager, Caddy, UniFi, pfSense, OPNsense |
| **Home Automation** | Home Assistant, Node-RED |
| **Virtualization** | Proxmox, ESXi |

## What It Tests

### Service Credentials
- **SSH**: root:root, pi:raspberry, ubuntu:ubuntu, etc.
- **FTP**: anonymous, admin:admin, etc.
- **MySQL**: root:(empty), root:root, etc.
- **PostgreSQL**: postgres:postgres, etc.
- **Redis**: No authentication check
- **MongoDB**: No authentication check
- **SMB**: Null sessions, guest access, common passwords

### Web Application Logins
| Service | Default Credentials |
|---------|---------------------|
| Zabbix | Admin:zabbix |
| Pi-hole | (password only) |
| UniFi | ubnt:ubnt |
| Grafana | admin:admin |
| Nextcloud | admin:admin |
| Gitea | admin:admin |
| iDRAC | root:calvin |
| Portainer | admin:admin |
| Nginx Proxy Manager | admin@example.com:changeme |
| Synology | admin:(empty) |
| OpenMediaVault | admin:openmediavault |
| Proxmox | root:proxmox |
| Jellyfin | admin:admin |
| qBittorrent | admin:adminadmin |
| *arr apps | (checks for no API key) |

### Enumeration Checks
- **SMB**: Share enumeration, null session access
- **SNMP**: Community string testing (public, private, etc.)
- **DNS**: Zone transfer attempts
- **RPC**: Service enumeration
- **NFS**: Export listing

## Output Files

```
output/
├── audit_192.168.1.0_24_20240115_143022.txt   # Human-readable scan
├── audit_192.168.1.0_24_20240115_143022.json  # Machine-readable data
├── credential_report_20240115_144500.txt      # Credential audit report
└── credential_report_20240115_144500.json     # Audit findings (JSON)
```

## Example Workflow

```bash
# Activate environment
source venv/bin/activate

# Run full network scan with banners
python3 recon_advanced_v2.py --banner --extended

# Run credential audit with 20 threads
python3 credential_audit.py -i output/audit_*.json -T 20

# Check external exposure
python3 external_audit.py

# Review critical findings
grep -A 5 "CRITICAL" output/credential_report_*.txt

# Deactivate when done
deactivate
```

## Troubleshooting

**Permission Denied:**
```bash
sudo python3 recon_advanced_v2.py
```

**Missing Modules:**
```bash
source venv/bin/activate
pip install -r requirements.txt
```

**Paramiko Errors:**
The tool now suppresses verbose SSH error messages. Use `-v` to see them.

**Shodan Integration:**
```bash
# Set API key
export SHODAN_API_KEY="your-key-here"
pip install shodan

# Run with Shodan
python3 external_audit.py --shodan
```

## License

For personal/educational use only. Use responsibly and ethically.
