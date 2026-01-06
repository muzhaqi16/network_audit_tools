"""Network service credential testing (FTP, Telnet, VNC)"""

import socket


class FTPTester:
    """Test FTP credentials"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def test(self, host: str, port: int, username: str, password: str) -> bool:
        """Test FTP credentials"""
        try:
            from ftplib import FTP
            ftp = FTP()
            ftp.connect(host, port, timeout=self.timeout)
            ftp.login(username, password)
            ftp.quit()
            return True
        except Exception:
            return False


class TelnetTester:
    """Test Telnet credentials"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def test(self, host: str, port: int, username: str, password: str) -> bool:
        """Test Telnet credentials"""
        try:
            import telnetlib
            tn = telnetlib.Telnet(host, port, timeout=self.timeout)
            tn.read_until(b"login: ", timeout=3)
            tn.write(username.encode() + b"\n")
            tn.read_until(b"Password: ", timeout=3)
            tn.write(password.encode() + b"\n")
            result = tn.read_some().decode('utf-8', errors='ignore')
            tn.close()
            if 'incorrect' in result.lower() or 'denied' in result.lower():
                return False
            return True
        except Exception:
            return False


class VNCTester:
    """Test VNC password"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def test(self, host: str, port: int, password: str) -> bool:
        """Test VNC password (basic check only)"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            version = sock.recv(12)
            sock.close()
            # VNC is running if we get RFB header
            # Full auth testing would require VNC library
            return False
        except Exception:
            return False
