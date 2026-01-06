"""SSH credential testing"""

import socket
import logging
import os
from ..colors import Colors, safe_print


class SSHTester:
    """Test SSH credentials"""

    def __init__(self, timeout: float = 5.0, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        self._paramiko = None
        self._setup_logging()

    def _setup_logging(self):
        """Suppress paramiko logging"""
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)
        logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

    @property
    def paramiko(self):
        """Lazy load paramiko module"""
        if self._paramiko is None:
            try:
                import paramiko
                # Suppress logging
                paramiko.util.log_to_file(os.devnull)
                self._paramiko = paramiko
            except ImportError:
                return None
        return self._paramiko

    def test(self, host: str, port: int, username: str, password: str) -> bool:
        """Test SSH credentials"""
        if not self.paramiko:
            if self.verbose:
                safe_print(f"{Colors.YELLOW}[!] paramiko not installed, skipping SSH tests{Colors.RESET}")
            return False

        try:
            client = self.paramiko.SSHClient()
            client.set_missing_host_key_policy(self.paramiko.AutoAddPolicy())

            try:
                client.connect(
                    host, port=port, username=username, password=password,
                    timeout=self.timeout, allow_agent=False, look_for_keys=False,
                    banner_timeout=self.timeout
                )
                client.close()
                return True
            except self.paramiko.AuthenticationException:
                return False
            except self.paramiko.SSHException:
                return False
            except (socket.error, socket.timeout, OSError):
                return False
            except Exception:
                return False
            finally:
                try:
                    client.close()
                except Exception:
                    pass
        except Exception:
            return False
