"""Web application credential testing"""

import re
import warnings
from typing import Optional, Tuple

warnings.filterwarnings('ignore', message='Unverified HTTPS request')


class WebAuthTester:
    """Test web application authentication"""

    def __init__(self, timeout: float = 5.0, verify_ssl: bool = False):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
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
        """Create a requests session with common settings"""
        if not self.requests:
            return None
        session = self.requests.Session()
        session.verify = self.verify_ssl
        session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Security Audit Tool)'
        })
        return session

    def test_zabbix(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Zabbix web login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            api_url = f"{base_url}/api_jsonrpc.php"
            payload = {
                "jsonrpc": "2.0",
                "method": "user.login",
                "params": {"user": username, "password": password},
                "id": 1
            }
            resp = session.post(api_url, json=payload, timeout=self.timeout, verify=False)
            if resp.status_code == 200:
                data = resp.json()
                if 'result' in data and data['result']:
                    return True
        except Exception:
            pass
        return False

    def test_grafana(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Grafana web login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            login_url = f"{base_url}/login"
            resp = session.post(
                login_url,
                json={"user": username, "password": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                return True

            resp = session.get(
                f"{base_url}/api/org",
                auth=(username, password),
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                return True
        except Exception:
            pass
        return False

    def test_unifi(self, host: str, port: int, username: str, password: str) -> bool:
        """Test UniFi Controller login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            login_url = f"{base_url}/api/login"
            resp = session.post(
                login_url,
                json={"username": username, "password": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                return True
        except Exception:
            pass
        return False

    def test_pihole(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Pi-hole admin login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            login_url = f"{base_url}/admin/index.php?login"
            resp = session.post(
                login_url,
                data={"pw": password},
                timeout=self.timeout,
                verify=False,
                allow_redirects=True
            )
            if 'dashboard' in resp.url or 'Logout' in resp.text:
                return True
        except Exception:
            pass
        return False

    def test_nextcloud(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Nextcloud login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            webdav_url = f"{base_url}/remote.php/dav/"
            resp = session.get(
                webdav_url,
                auth=(username, password),
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code in (200, 207):
                return True
        except Exception:
            pass
        return False

    def test_gitea(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Gitea login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            api_url = f"{base_url}/api/v1/user"
            resp = session.get(
                api_url,
                auth=(username, password),
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                return True
        except Exception:
            pass
        return False

    def test_idrac(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Dell iDRAC login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            login_url = f"{base_url}/redfish/v1/SessionService/Sessions"
            resp = session.post(
                login_url,
                json={"UserName": username, "Password": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code in (200, 201):
                return True

            login_url = f"{base_url}/data/login"
            resp = session.post(
                login_url,
                data={"user": username, "password": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200 and 'authResult' in resp.text:
                return True
        except Exception:
            pass
        return False

    def test_keycloak(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Keycloak admin console login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            admin_url = f"{base_url}/admin/"
            resp = session.get(admin_url, timeout=self.timeout, verify=False, allow_redirects=True)

            if 'kc-form-login' in resp.text or 'login-form' in resp.text:
                action_match = re.search(r'action="([^"]+)"', resp.text)
                if action_match:
                    action_url = action_match.group(1).replace('&amp;', '&')
                    if not action_url.startswith('http'):
                        action_url = f"{base_url}{action_url}"

                    resp = session.post(
                        action_url,
                        data={"username": username, "password": password},
                        timeout=self.timeout,
                        verify=False,
                        allow_redirects=True
                    )
                    if 'Invalid' not in resp.text and 'error' not in resp.url:
                        if 'admin/master' in resp.url or 'console' in resp.url:
                            return True
        except Exception:
            pass
        return False

    def test_nginx_proxy_manager(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Nginx Proxy Manager login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            login_url = f"{base_url}/api/tokens"
            resp = session.post(
                login_url,
                json={"identity": username, "secret": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                data = resp.json()
                if 'token' in data:
                    return True
        except Exception:
            pass
        return False

    def test_portainer(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Portainer login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 9443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            login_url = f"{base_url}/api/auth"
            resp = session.post(
                login_url,
                json={"username": username, "password": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                data = resp.json()
                if 'jwt' in data:
                    return True
        except Exception:
            pass
        return False

    def test_generic_basic_auth(self, host: str, port: int, username: str, password: str) -> bool:
        """Test generic HTTP Basic Authentication"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            resp = session.get(base_url, timeout=self.timeout, verify=False)
            if resp.status_code != 401:
                return False

            resp = session.get(
                base_url,
                auth=(username, password),
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                return True
        except Exception:
            pass
        return False

    def test_no_auth_web(self, host: str, port: int) -> Tuple[bool, str]:
        """Check if web interface has no authentication"""
        if not self.requests:
            return False, ""
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            resp = session.get(base_url, timeout=self.timeout, verify=False, allow_redirects=True)

            admin_indicators = [
                'dashboard', 'admin', 'settings', 'configuration',
                'logout', 'sign out', 'log out'
            ]
            content_lower = resp.text.lower()

            for indicator in admin_indicators:
                if indicator in content_lower:
                    login_indicators = ['login', 'sign in', 'password', 'authenticate']
                    if not any(li in content_lower for li in login_indicators):
                        return True, f"Admin interface accessible without auth (found: {indicator})"
        except Exception:
            pass
        return False, ""

    def test_synology(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Synology DSM login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 5001) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Try Synology API login
            api_url = f"{base_url}/webapi/auth.cgi"
            params = {
                'api': 'SYNO.API.Auth',
                'version': '3',
                'method': 'login',
                'account': username,
                'passwd': password,
                'format': 'cookie'
            }
            resp = session.get(api_url, params=params, timeout=self.timeout, verify=False)
            if resp.status_code == 200:
                data = resp.json()
                if data.get('success'):
                    return True
        except Exception:
            pass
        return False

    def test_homeassistant(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Home Assistant login / exposed API"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Check if API is exposed without auth (very dangerous)
            api_url = f"{base_url}/api/"
            resp = session.get(api_url, timeout=self.timeout, verify=False)
            if resp.status_code == 200:
                data = resp.json()
                if 'message' in data:
                    return True  # API accessible without auth

            # Check for onboarding (fresh install)
            onboard_url = f"{base_url}/api/onboarding"
            resp = session.get(onboard_url, timeout=self.timeout, verify=False)
            if resp.status_code == 200:
                return True  # Onboarding accessible

        except Exception:
            pass
        return False

    def test_immich(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Immich login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            login_url = f"{base_url}/api/auth/login"
            resp = session.post(
                login_url,
                json={"email": username, "password": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 201:
                data = resp.json()
                if 'accessToken' in data:
                    return True
        except Exception:
            pass
        return False

    def test_uptimekuma(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Uptime Kuma - check for setup page exposure"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Check if setup is required (no admin created yet)
            resp = session.get(base_url, timeout=self.timeout, verify=False)
            if resp.status_code == 200:
                if 'setup' in resp.url.lower() or 'Setup' in resp.text:
                    return True  # Setup page accessible - can create admin

            # Try socket.io based login check
            api_url = f"{base_url}/api/status-page/heartbeat/main"
            resp = session.get(api_url, timeout=self.timeout, verify=False)
            if resp.status_code == 200:
                return True  # Status page publicly accessible

        except Exception:
            pass
        return False

    def test_canon_printer(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Canon printer Remote UI"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Check if Remote UI is accessible
            resp = session.get(base_url, timeout=self.timeout, verify=False)
            if resp.status_code == 200:
                content_lower = resp.text.lower()
                if 'canon' in content_lower or 'remote ui' in content_lower:
                    # Check for login page
                    if 'login' not in content_lower and 'password' not in content_lower:
                        return True  # No auth required

                    # Try login with provided credentials
                    if username and password:
                        login_url = f"{base_url}/English/general/login/login.html"
                        resp = session.post(
                            login_url,
                            data={'LOGIN': username, 'PASS': password},
                            timeout=self.timeout,
                            verify=False,
                            allow_redirects=True
                        )
                        if resp.status_code == 200 and 'invalid' not in resp.text.lower():
                            return True

        except Exception:
            pass
        return False

    def test_glinet(self, host: str, port: int, username: str, password: str) -> bool:
        """Test GL.iNet router login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # GL.iNet API login
            login_url = f"{base_url}/cgi-bin/api/router/login"
            resp = session.post(
                login_url,
                json={"method": "login", "params": {"username": username, "password": password}},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get('code') == 0 or 'token' in str(data):
                    return True

            # Try alternative endpoint
            alt_login_url = f"{base_url}/rpc"
            resp = session.post(
                alt_login_url,
                json={"jsonrpc": "2.0", "method": "challenge", "params": {"username": username}, "id": 1},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200 and 'result' in resp.text:
                return True

        except Exception:
            pass
        return False

    def test_nas_device(self, host: str, port: int, username: str, password: str) -> bool:
        """Test generic NAS device login (QNAP, TrueNAS, etc.)"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # QNAP style login
            login_url = f"{base_url}/cgi-bin/authLogin.cgi"
            resp = session.post(
                login_url,
                data={"user": username, "pwd": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200 and 'authSid' in resp.text:
                return True

            # TrueNAS style login
            login_url = f"{base_url}/api/v2.0/auth/login_ex"
            resp = session.post(
                login_url,
                json={"username": username, "password": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                return True

        except Exception:
            pass
        return False

    def test_unraid(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Unraid WebGUI login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Check for Unraid signature first
            resp = session.get(base_url, timeout=self.timeout, verify=False)
            if 'unraid' not in resp.text.lower() and 'lime technology' not in resp.text.lower():
                return False

            # Check if username/password is None - just checking for exposure
            if username is None and password is None:
                # Check if already logged in or no auth required
                main_url = f"{base_url}/Main"
                resp = session.get(main_url, timeout=self.timeout, verify=False, allow_redirects=True)
                if resp.status_code == 200 and 'login' not in resp.url.lower():
                    return True  # No auth required - very dangerous
                return False

            # Try login
            login_url = f"{base_url}/login"
            resp = session.post(
                login_url,
                data={"username": username, "password": password},
                timeout=self.timeout,
                verify=False,
                allow_redirects=True
            )
            if resp.status_code == 200 and 'login' not in resp.url.lower():
                return True

        except Exception:
            pass
        return False

    def test_openmediavault(self, host: str, port: int, username: str, password: str) -> bool:
        """Test OpenMediaVault login via RPC"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # OMV uses JSON-RPC
            rpc_url = f"{base_url}/rpc.php"
            payload = {
                "service": "Session",
                "method": "login",
                "params": {"username": username, "password": password},
                "options": None
            }
            resp = session.post(
                rpc_url,
                json=payload,
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get('response') and not data.get('error'):
                    return True

        except Exception:
            pass
        return False

    def test_proxmox(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Proxmox VE login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8006) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Proxmox API login
            login_url = f"{base_url}/api2/json/access/ticket"
            resp = session.post(
                login_url,
                data={"username": f"{username}@pam", "password": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                data = resp.json()
                if 'data' in data and 'ticket' in data['data']:
                    return True

        except Exception:
            pass
        return False

    def test_arr_app(self, host: str, port: int, username: str, password: str) -> bool:
        """Test *arr apps (Sonarr, Radarr, etc.) - they use API keys, not passwords"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Check if API is accessible without key (dangerous)
            for api_path in ['/api/v3/system/status', '/api/v1/system/status', '/api/system/status']:
                try:
                    resp = session.get(f"{base_url}{api_path}", timeout=self.timeout, verify=False)
                    if resp.status_code == 200:
                        return True  # No API key required - exposed
                except Exception:
                    continue

        except Exception:
            pass
        return False

    def test_jellyfin(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Jellyfin login"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 8443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Check for setup wizard (unconfigured)
            if username is None and password is None:
                resp = session.get(f"{base_url}/web/", timeout=self.timeout, verify=False)
                if 'wizard' in resp.text.lower() or 'setup' in resp.text.lower():
                    return True  # Setup wizard exposed
                return False

            # Try login
            login_url = f"{base_url}/Users/AuthenticateByName"
            session.headers.update({
                'X-Emby-Authorization': 'MediaBrowser Client="Audit Tool", Device="Python", DeviceId="audit", Version="1.0"'
            })
            resp = session.post(
                login_url,
                json={"Username": username, "Pw": password},
                timeout=self.timeout,
                verify=False
            )
            if resp.status_code == 200:
                return True

        except Exception:
            pass
        return False

    def test_plex(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Plex - check for unclaimed server"""
        if not self.requests:
            return False
        try:
            scheme = 'https' if port in (443, 32443) else 'http'
            base_url = f"{scheme}://{host}:{port}"
            session = self._get_session()

            # Check if server is unclaimed
            resp = session.get(f"{base_url}/identity", timeout=self.timeout, verify=False)
            if resp.status_code == 200:
                # Check for claim status
                if 'claimed' in resp.text.lower():
                    return False  # Server is claimed
                return True  # Server may be unclaimed

        except Exception:
            pass
        return False

    def get_test_function(self, service_type: str):
        """Get the appropriate test function for a service type"""
        test_functions = {
            'zabbix': self.test_zabbix,
            'grafana': self.test_grafana,
            'unifi': self.test_unifi,
            'pihole': self.test_pihole,
            'nextcloud': self.test_nextcloud,
            'gitea': self.test_gitea,
            'idrac': self.test_idrac,
            'keycloak': self.test_keycloak,
            'nginx_proxy_manager': self.test_nginx_proxy_manager,
            'portainer': self.test_portainer,
            'synology': self.test_synology,
            'homeassistant': self.test_homeassistant,
            'immich': self.test_immich,
            'uptimekuma': self.test_uptimekuma,
            'uptime_kuma': self.test_uptimekuma,
            'canon': self.test_canon_printer,
            'glinet': self.test_glinet,
            'qnap': self.test_nas_device,
            'truenas': self.test_nas_device,
            # NAS platforms
            'unraid': self.test_unraid,
            'openmediavault': self.test_openmediavault,
            'proxmox': self.test_proxmox,
            # Media stack (*arr apps)
            'sonarr': self.test_arr_app,
            'radarr': self.test_arr_app,
            'lidarr': self.test_arr_app,
            'prowlarr': self.test_arr_app,
            'readarr': self.test_arr_app,
            'bazarr': self.test_arr_app,
            'overseerr': self.test_arr_app,
            'ombi': self.test_arr_app,
            # Streaming / media servers
            'jellyfin': self.test_jellyfin,
            'plex': self.test_plex,
            'emby': self.test_jellyfin,  # Similar API to Jellyfin
        }
        return test_functions.get(service_type, self.test_generic_basic_auth)
