"""Active web service fingerprinting - identifies services by probing, not guessing by port"""

import warnings
from typing import Optional

warnings.filterwarnings('ignore', message='Unverified HTTPS request')


class WebFingerprinter:
    """Identify web services by actively probing endpoints"""

    # Service fingerprints: paths to probe and signatures to match
    FINGERPRINTS = {
        # NAS Platforms
        'unraid': {
            'paths': ['/Main', '/Dashboard', '/webGui/', '/'],
            'signatures': ['unraid', 'lime technology', 'unraid server', 'tower::'],
        },
        'synology': {
            'paths': ['/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query', '/'],
            'signatures': ['syno.', 'diskstation', 'synology'],
        },
        'truenas': {
            'paths': ['/api/v2.0/system/info', '/ui/', '/'],
            'signatures': ['truenas', 'freenas', 'ixsystems'],
        },
        'openmediavault': {
            'paths': ['/rpc.php', '/'],
            'signatures': ['openmediavault', '"omv"'],
        },
        'qnap': {
            'paths': ['/cgi-bin/authLogin.cgi', '/'],
            'signatures': ['qnap', 'qts', 'qutscloud'],
        },

        # Media Stack (*arr)
        'sonarr': {
            'paths': ['/api/v3/system/status', '/'],
            'signatures': ['"appname":"sonarr"', 'sonarr'],
        },
        'radarr': {
            'paths': ['/api/v3/system/status', '/'],
            'signatures': ['"appname":"radarr"', 'radarr'],
        },
        'lidarr': {
            'paths': ['/api/v1/system/status', '/'],
            'signatures': ['"appname":"lidarr"', 'lidarr'],
        },
        'prowlarr': {
            'paths': ['/api/v1/system/status', '/'],
            'signatures': ['"appname":"prowlarr"', 'prowlarr'],
        },
        'readarr': {
            'paths': ['/api/v1/system/status', '/'],
            'signatures': ['"appname":"readarr"', 'readarr'],
        },
        'bazarr': {
            'paths': ['/api/system/status', '/'],
            'signatures': ['bazarr'],
        },
        'overseerr': {
            'paths': ['/api/v1/status', '/'],
            'signatures': ['overseerr'],
        },
        'ombi': {
            'paths': ['/api/v1/Status', '/'],
            'signatures': ['ombi'],
        },

        # Streaming / Media Servers
        'jellyfin': {
            'paths': ['/System/Info/Public', '/'],
            'signatures': ['"productname":"jellyfin"', 'jellyfin'],
        },
        'plex': {
            'paths': ['/identity', '/web/', '/'],
            'signatures': ['"machineidentifier"', 'plex'],
        },
        'emby': {
            'paths': ['/System/Info/Public', '/'],
            'signatures': ['"productname":"emby"', 'emby server'],
        },

        # Torrent Clients
        'qbittorrent': {
            'paths': ['/api/v2/app/version', '/'],
            'signatures': ['qbittorrent', 'qb-'],
        },
        'transmission': {
            'paths': ['/transmission/web/', '/'],
            'signatures': ['transmission'],
        },
        'deluge': {
            'paths': ['/json', '/'],
            'signatures': ['deluge'],
        },
        'rutorrent': {
            'paths': ['/rutorrent/', '/'],
            'signatures': ['rutorrent'],
        },

        # Monitoring & Dev Tools
        'prometheus': {
            'paths': ['/-/ready', '/-/healthy', '/'],
            'signatures': ['prometheus'],
        },
        'grafana': {
            'paths': ['/api/health', '/login', '/'],
            'signatures': ['grafana', '"database":"ok"'],
        },
        'portainer': {
            'paths': ['/api/status', '/'],
            'signatures': ['portainer'],
        },
        'netdata': {
            'paths': ['/api/v1/info', '/'],
            'signatures': ['netdata'],
        },
        'uptime_kuma': {
            'paths': ['/', '/dashboard'],
            'signatures': ['uptime kuma', 'uptime-kuma'],
        },

        # Code & Git
        'gitea': {
            'paths': ['/api/v1/version', '/'],
            'signatures': ['gitea', '"version"'],
            'headers': {'x-gitea-version': ''},
        },
        'gitlab': {
            'paths': ['/-/health', '/'],
            'signatures': ['gitlab'],
        },
        'code_server': {
            'paths': ['/healthz', '/'],
            'signatures': ['code-server', 'code server'],
        },

        # Databases & Admin
        'pgadmin': {
            'paths': ['/misc/ping', '/login', '/'],
            'signatures': ['pgadmin', 'postgresql'],
        },
        'adminer': {
            'paths': ['/'],
            'signatures': ['adminer', 'database management'],
        },
        'phpmyadmin': {
            'paths': ['/'],
            'signatures': ['phpmyadmin'],
        },

        # Dashboards
        'heimdall': {
            'paths': ['/'],
            'signatures': ['heimdall'],
        },
        'homepage': {
            'paths': ['/api/hash', '/'],
            'signatures': ['homepage', 'gethomepage'],
        },
        'homarr': {
            'paths': ['/'],
            'signatures': ['homarr'],
        },
        'organizr': {
            'paths': ['/'],
            'signatures': ['organizr'],
        },

        # Reverse Proxies & Networking
        'traefik': {
            'paths': ['/api/version', '/dashboard/', '/'],
            'signatures': ['traefik'],
        },
        'nginx_proxy_manager': {
            'paths': ['/api/tokens', '/'],
            'signatures': ['nginx proxy manager', 'npm'],
        },
        'caddy': {
            'paths': ['/'],
            'signatures': ['caddy'],
            'headers': {'server': 'caddy'},
        },

        # Home Automation
        'homeassistant': {
            'paths': ['/api/', '/api/config', '/'],
            'signatures': ['home assistant', 'homeassistant', 'hass.io'],
        },
        'node_red': {
            'paths': ['/'],
            'signatures': ['node-red'],
        },

        # Routers & Network Devices
        'unifi': {
            'paths': ['/api/login', '/manage/', '/'],
            'signatures': ['unifi', 'ubiquiti'],
        },
        'glinet': {
            'paths': ['/cgi-bin/api/router/hello', '/'],
            'signatures': ['gl-inet', 'gl.inet', 'goodcloud'],
        },
        'openwrt': {
            'paths': ['/cgi-bin/luci/', '/'],
            'signatures': ['openwrt', 'luci'],
        },
        'pfsense': {
            'paths': ['/'],
            'signatures': ['pfsense'],
        },
        'opnsense': {
            'paths': ['/'],
            'signatures': ['opnsense'],
        },

        # Virtualization
        'proxmox': {
            'paths': ['/api2/json/version', '/'],
            'signatures': ['proxmox', 'pve'],
        },
        'esxi': {
            'paths': ['/ui/', '/'],
            'signatures': ['vmware', 'esxi', 'vsphere'],
        },
    }

    def __init__(self, timeout: float = 3.0):
        self.timeout = timeout
        self._requests = None

    @property
    def requests(self):
        """Lazy load requests module"""
        if self._requests is None:
            try:
                import requests
                self._requests = requests
            except ImportError:
                return None
        return self._requests

    def _get_session(self):
        """Create a requests session"""
        if not self.requests:
            return None
        session = self.requests.Session()
        session.verify = False
        session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Security Audit Tool)'
        })
        return session

    def fingerprint(self, host: str, port: int) -> Optional[str]:
        """Probe an HTTP service to identify what it is"""
        if not self.requests:
            return None

        session = self._get_session()
        scheme = 'https' if port in (443, 8443, 5001, 9443) else 'http'

        # Also try HTTPS on common ports that might use it
        schemes_to_try = [scheme]
        if scheme == 'http' and port not in (80, 8080):
            schemes_to_try.append('https')

        for try_scheme in schemes_to_try:
            base_url = f"{try_scheme}://{host}:{port}"

            # Try each service fingerprint
            for service_name, config in self.FINGERPRINTS.items():
                if self._check_service(session, base_url, config):
                    return service_name

        return None

    def _check_service(self, session, base_url: str, config: dict) -> bool:
        """Check if a service matches the given fingerprint config"""
        paths = config.get('paths', ['/'])
        signatures = config.get('signatures', [])
        expected_headers = config.get('headers', {})

        for path in paths:
            try:
                url = f"{base_url}{path}"
                resp = session.get(url, timeout=self.timeout, allow_redirects=True)

                # Check response body for signatures
                body_lower = resp.text.lower()
                for sig in signatures:
                    if sig.lower() in body_lower:
                        return True

                # Check headers
                for header_name, header_value in expected_headers.items():
                    actual = resp.headers.get(header_name, '').lower()
                    if header_value:
                        if header_value.lower() in actual:
                            return True
                    elif actual:  # Just check header exists
                        return True

            except Exception:
                continue

        return False

    def fingerprint_all_http_ports(self, host: str, ports: list) -> dict:
        """Fingerprint all HTTP-capable ports on a host"""
        results = {}

        for port in ports:
            detected = self.fingerprint(host, port)
            if detected:
                results[port] = detected

        return results
