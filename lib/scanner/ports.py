"""Port definitions and service mappings"""

# Most common ports - scanned first for quick results
COMMON_PORTS = {
    22: 'SSH', 80: 'HTTP', 443: 'HTTPS', 21: 'FTP', 23: 'Telnet',
    25: 'SMTP', 53: 'DNS', 110: 'POP3', 111: 'RPC', 135: 'MSRPC',
    139: 'NetBIOS', 143: 'IMAP', 445: 'SMB', 993: 'IMAPS', 995: 'POP3S',
    1433: 'MSSQL', 1521: 'Oracle', 3306: 'MySQL', 3389: 'RDP',
    5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Proxy',
    8443: 'HTTPS-Alt', 27017: 'MongoDB'
}

# Extended ports for thorough scanning
EXTENDED_PORTS = {
    **COMMON_PORTS,
    20: 'FTP-Data', 69: 'TFTP', 88: 'Kerberos', 161: 'SNMP', 162: 'SNMP-Trap',
    389: 'LDAP', 636: 'LDAPS', 1080: 'SOCKS', 1723: 'PPTP', 2049: 'NFS',
    2181: 'Zookeeper', 3000: 'Dev-Server', 4443: 'Pharos', 5000: 'UPnP',
    5001: 'Synology', 5672: 'RabbitMQ', 6443: 'K8s-API', 8000: 'HTTP-Alt',
    8081: 'HTTP-Alt', 8888: 'HTTP-Alt', 9000: 'PHP-FPM', 9090: 'Prometheus',
    9200: 'Elasticsearch', 9300: 'ES-Transport', 11211: 'Memcached'
}

# Priority order for port scanning (most likely to be open first)
PRIORITY_PORTS = [22, 80, 443, 8080, 21, 23, 25, 53, 3306, 5432, 3389, 445, 139]


def get_service_name(port: int) -> str:
    """Get service name for a port"""
    return EXTENDED_PORTS.get(port, COMMON_PORTS.get(port, 'Unknown'))


def parse_port_spec(port_spec: str) -> list[int]:
    """Parse port specification string (e.g., '22,80,443' or '1-1024')"""
    ports = set()
    for part in port_spec.split(','):
        part = part.strip()
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(ports)
