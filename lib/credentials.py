"""Default credentials dictionaries for various services"""

# Common default credentials by service type
DEFAULT_CREDENTIALS = {
    'ssh': [
        ('root', 'root'), ('root', 'toor'), ('root', 'password'), ('root', 'admin'),
        ('root', '123456'), ('root', 'raspberry'), ('pi', 'raspberry'),
        ('admin', 'admin'), ('admin', 'password'), ('admin', '1234'),
        ('user', 'user'), ('user', 'password'), ('ubuntu', 'ubuntu'),
        ('test', 'test'), ('guest', 'guest'), ('oracle', 'oracle'),
    ],
    'ftp': [
        ('anonymous', ''), ('anonymous', 'anonymous'), ('ftp', 'ftp'),
        ('admin', 'admin'), ('admin', 'password'), ('root', 'root'),
        ('user', 'user'), ('guest', 'guest'),
    ],
    'telnet': [
        ('root', 'root'), ('admin', 'admin'), ('admin', 'password'),
        ('admin', '1234'), ('user', 'user'), ('guest', 'guest'),
    ],
    'mysql': [
        ('root', ''), ('root', 'root'), ('root', 'password'), ('root', 'mysql'),
        ('admin', 'admin'), ('mysql', 'mysql'),
    ],
    'postgresql': [
        ('postgres', 'postgres'), ('postgres', 'password'), ('postgres', 'admin'),
        ('admin', 'admin'),
    ],
    'redis': [
        (None, ''),
    ],
    'mongodb': [
        (None, None),
    ],
    'vnc': [
        (None, 'password'), (None, '123456'), (None, 'vnc'),
    ],
    'smb': [
        ('', ''),  # Null session
        ('guest', ''), ('guest', 'guest'),
        ('administrator', ''), ('administrator', 'admin'), ('administrator', 'password'),
        ('admin', 'admin'), ('admin', 'password'), ('admin', '1234'),
    ],
}

# SNMP community strings to test
SNMP_COMMUNITIES = [
    'public', 'private', 'community', 'snmp', 'admin', 'manager',
    'cisco', 'router', 'switch', 'default', 'test', 'monitor',
    'read', 'write', 'secret', 'internal', 'network',
]

# Web application default credentials
WEB_CREDENTIALS = {
    'zabbix': [
        ('Admin', 'zabbix'),
        ('admin', 'zabbix'),
        ('guest', ''),
    ],
    'pihole': [
        (None, 'admin'),
        (None, 'password'),
        (None, 'pihole'),
    ],
    'unifi': [
        ('ubnt', 'ubnt'),
        ('admin', 'admin'),
        ('root', 'ubnt'),
    ],
    'grafana': [
        ('admin', 'admin'),
        ('admin', 'grafana'),
    ],
    'nextcloud': [
        ('admin', 'admin'),
        ('admin', 'password'),
        ('admin', 'nextcloud'),
    ],
    'gitea': [
        ('admin', 'admin'),
        ('gitea', 'gitea'),
    ],
    'idrac': [
        ('root', 'calvin'),
        ('admin', 'admin'),
    ],
    'keycloak': [
        ('admin', 'admin'),
        ('admin', 'password'),
    ],
    'homeassistant': [
        (None, None),  # Check for exposed API/onboarding
    ],
    'immich': [
        ('admin@immich.app', 'admin'),
        ('admin', 'admin'),
    ],
    'uptimekuma': [
        (None, None),  # Check for setup page exposure
    ],
    'canon': [
        ('admin', ''), ('admin', 'admin'),
        (None, None),  # No auth check
    ],
    'glinet': [
        ('root', 'goodlife'), ('root', 'admin'),
        ('admin', 'admin'),
    ],
    'nginx_proxy_manager': [
        ('admin@example.com', 'changeme'),
    ],
    'portainer': [
        ('admin', 'admin'),
        ('admin', 'portainer'),
    ],
    'proxmox': [
        ('root', 'proxmox'),
        ('root', 'password'),
    ],
    'truenas': [
        ('root', 'root'),
        ('admin', 'admin'),
    ],
    'synology': [
        ('admin', ''),
        ('admin', 'admin'),
    ],
    'qnap': [
        ('admin', 'admin'),
    ],
    'hp_printer': [
        ('admin', ''),
        ('admin', 'admin'),
        (None, None),
    ],
    'generic_router': [
        ('admin', 'admin'),
        ('admin', 'password'),
        ('admin', '1234'),
        ('root', 'root'),
        ('user', 'user'),
    ],
    # NAS Platforms
    'unraid': [
        (None, None),  # Check for no auth / setup wizard
        ('root', 'password'),
        ('root', 'unraid'),
    ],
    'openmediavault': [
        ('admin', 'openmediavault'),
        ('admin', 'admin'),
    ],
    # Media stack (*arr apps use API keys - check for no API key required)
    'sonarr': [(None, None)],
    'radarr': [(None, None)],
    'lidarr': [(None, None)],
    'prowlarr': [(None, None)],
    'readarr': [(None, None)],
    'bazarr': [(None, None)],
    'overseerr': [(None, None)],
    'ombi': [(None, None)],
    # Streaming / Media Servers
    'jellyfin': [
        (None, None),  # Check for setup wizard
        ('admin', 'admin'),
        ('admin', 'password'),
    ],
    'plex': [
        (None, None),  # Check for unclaimed server
    ],
    'emby': [
        (None, None),
        ('admin', 'admin'),
    ],
    # Torrent Clients
    'qbittorrent': [
        ('admin', 'adminadmin'),  # Default password
        ('admin', 'admin'),
    ],
    'transmission': [
        ('transmission', 'transmission'),
        ('admin', 'admin'),
    ],
    'deluge': [
        ('admin', 'deluge'),
        ('deluge', 'deluge'),
    ],
    # Dev/Monitoring Tools
    'prometheus': [(None, None)],  # Usually no auth
    'netdata': [(None, None)],
    'code_server': [
        (None, 'password'),  # Password-only auth
    ],
    'pgadmin': [
        ('admin@admin.com', 'admin'),
        ('pgadmin@pgadmin.org', 'admin'),
    ],
    # Dashboards (usually no auth)
    'heimdall': [(None, None)],
    'homepage': [(None, None)],
    'homarr': [(None, None)],
    'organizr': [(None, None)],
    # Network/Routing
    'traefik': [(None, None)],  # Check dashboard exposure
    'openwrt': [
        ('root', ''),
        ('root', 'admin'),
    ],
    'pfsense': [
        ('admin', 'pfsense'),
    ],
    'opnsense': [
        ('root', 'opnsense'),
    ],
    # Virtualization
    'esxi': [
        ('root', 'vmware'),
        ('root', 'password'),
    ],
}

# Known vulnerable service versions
VULNERABLE_VERSIONS = {
    'openssh': [
        ('< 7.0', 'CVE-2016-0777', 'Roaming vulnerability - memory disclosure'),
        ('< 8.3', 'CVE-2020-15778', 'Command injection via scp'),
    ],
    'apache': [
        ('2.4.49', 'CVE-2021-41773', 'Path traversal vulnerability'),
        ('2.4.50', 'CVE-2021-42013', 'Path traversal and RCE'),
    ],
    'nginx': [
        ('< 1.17.7', 'CVE-2019-20372', 'HTTP request smuggling'),
    ],
    'vsftpd': [
        ('2.3.4', 'CVE-2011-2523', 'Backdoor command execution'),
    ],
    'proftpd': [
        ('1.3.5', 'CVE-2015-3306', 'mod_copy unauthenticated file copy'),
    ],
}
