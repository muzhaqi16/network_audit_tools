"""Database credential testing (MySQL, PostgreSQL, Redis, MongoDB)"""

import socket
from ..colors import Colors, safe_print


class MySQLTester:
    """Test MySQL credentials"""

    def __init__(self, timeout: float = 5.0, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        self._module = None

    @property
    def module(self):
        if self._module is None:
            try:
                import mysql.connector
                self._module = mysql.connector
            except ImportError:
                return None
        return self._module

    def test(self, host: str, port: int, username: str, password: str) -> bool:
        """Test MySQL credentials"""
        if not self.module:
            if self.verbose:
                safe_print(f"{Colors.YELLOW}[!] mysql-connector not installed{Colors.RESET}")
            return False

        try:
            conn = self.module.connect(
                host=host, port=port, user=username, password=password,
                connection_timeout=int(self.timeout)
            )
            conn.close()
            return True
        except Exception:
            return False


class PostgreSQLTester:
    """Test PostgreSQL credentials"""

    def __init__(self, timeout: float = 5.0, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        self._module = None

    @property
    def module(self):
        if self._module is None:
            try:
                import psycopg2
                self._module = psycopg2
            except ImportError:
                return None
        return self._module

    def test(self, host: str, port: int, username: str, password: str) -> bool:
        """Test PostgreSQL credentials"""
        if not self.module:
            if self.verbose:
                safe_print(f"{Colors.YELLOW}[!] psycopg2 not installed{Colors.RESET}")
            return False

        try:
            conn = self.module.connect(
                host=host, port=port, user=username, password=password,
                connect_timeout=int(self.timeout)
            )
            conn.close()
            return True
        except Exception:
            return False


class RedisTester:
    """Test Redis authentication"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def _send_command(self, sock, command: str) -> str:
        """Send a Redis command and get response"""
        sock.send(f"{command}\r\n".encode())
        response = b""
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if response.endswith(b"\r\n"):
                    break
        except socket.timeout:
            pass
        return response.decode('utf-8', errors='ignore')

    def test_no_auth(self, host: str, port: int) -> bool:
        """Test if Redis has no authentication"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            sock.send(b"PING\r\n")
            response = sock.recv(1024)
            sock.close()
            return b"+PONG" in response
        except Exception:
            return False

    def enumerate(self, host: str, port: int) -> dict:
        """Enumerate Redis data if no auth required"""
        result = {
            'accessible': False,
            'info': {},
            'dbsize': 0,
            'sample_keys': [],
            'dangerous_configs': []
        }

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))

            # Test access
            sock.send(b"PING\r\n")
            response = sock.recv(1024)
            if b"+PONG" not in response:
                sock.close()
                return result

            result['accessible'] = True

            # Get INFO
            info_resp = self._send_command(sock, "INFO")
            if info_resp.startswith('$'):
                info_lines = info_resp.split('\r\n')
                for line in info_lines:
                    if ':' in line and not line.startswith('#'):
                        key, _, value = line.partition(':')
                        if key in ('redis_version', 'os', 'used_memory_human',
                                   'connected_clients', 'total_connections_received',
                                   'role', 'db0', 'db1', 'db2'):
                            result['info'][key] = value

            # Get DBSIZE
            dbsize_resp = self._send_command(sock, "DBSIZE")
            if dbsize_resp.startswith(':'):
                try:
                    result['dbsize'] = int(dbsize_resp[1:].strip())
                except ValueError:
                    pass

            # Get sample keys (limit to 20)
            keys_resp = self._send_command(sock, "KEYS *")
            if keys_resp.startswith('*'):
                lines = keys_resp.split('\r\n')
                for line in lines[1:21]:
                    if line.startswith('$'):
                        continue
                    if line and not line.startswith('*'):
                        result['sample_keys'].append(line)

            # Check dangerous configs
            dangerous_settings = [
                ('protected-mode', 'no', 'Protected mode is disabled'),
                ('bind', '', 'Bound to all interfaces'),
                ('requirepass', '', 'No password required'),
            ]

            for setting, bad_value, description in dangerous_settings:
                config_resp = self._send_command(sock, f"CONFIG GET {setting}")
                if bad_value in config_resp.lower() or (bad_value == '' and setting in config_resp):
                    result['dangerous_configs'].append(description)

            sock.close()

        except Exception:
            pass

        return result


class MongoDBTester:
    """Test MongoDB authentication"""

    def __init__(self, timeout: float = 5.0, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        self._module = None

    @property
    def module(self):
        if self._module is None:
            try:
                from pymongo import MongoClient
                self._module = MongoClient
            except ImportError:
                return None
        return self._module

    def test_no_auth(self, host: str, port: int) -> bool:
        """Test if MongoDB has no authentication"""
        if not self.module:
            if self.verbose:
                safe_print(f"{Colors.YELLOW}[!] pymongo not installed{Colors.RESET}")
            return False

        try:
            client = self.module(host, port, serverSelectionTimeoutMS=int(self.timeout * 1000))
            client.admin.command('ping')
            client.close()
            return True
        except Exception:
            return False

    def enumerate(self, host: str, port: int) -> dict:
        """Enumerate MongoDB data if no auth required"""
        result = {
            'accessible': False,
            'server_info': {},
            'databases': []
        }

        if not self.module:
            return result

        try:
            client = self.module(host, port, serverSelectionTimeoutMS=int(self.timeout * 1000))

            # Test access
            try:
                client.admin.command('ping')
            except Exception:
                client.close()
                return result

            result['accessible'] = True

            # Get server info
            try:
                info = client.server_info()
                result['server_info'] = {
                    'version': info.get('version', 'unknown'),
                    'git_version': info.get('gitVersion', '')[:12],
                    'os': info.get('sysInfo', '')[:50],
                }
            except Exception:
                pass

            # List databases
            try:
                db_names = client.list_database_names()
                for db_name in db_names[:10]:  # Limit to 10 databases
                    db_info = {
                        'name': db_name,
                        'collections': []
                    }

                    try:
                        db = client[db_name]
                        collections = db.list_collection_names()

                        for coll_name in collections[:10]:  # Limit to 10 collections
                            coll_info = {
                                'name': coll_name,
                                'count': 0,
                                'sample_fields': []
                            }

                            try:
                                coll = db[coll_name]
                                coll_info['count'] = coll.estimated_document_count()

                                # Get sample document to infer schema
                                sample = coll.find_one()
                                if sample:
                                    coll_info['sample_fields'] = list(sample.keys())[:10]
                            except Exception:
                                pass

                            db_info['collections'].append(coll_info)
                    except Exception:
                        pass

                    result['databases'].append(db_info)
            except Exception:
                pass

            client.close()

        except Exception:
            pass

        return result


class MySQLEnumerator:
    """Enumerate MySQL database contents after successful auth"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._module = None

    @property
    def module(self):
        if self._module is None:
            try:
                import mysql.connector
                self._module = mysql.connector
            except ImportError:
                return None
        return self._module

    def enumerate(self, host: str, port: int, username: str, password: str) -> dict:
        """Enumerate MySQL databases and tables"""
        result = {
            'accessible': False,
            'version': '',
            'databases': [],
            'sensitive_tables': []
        }

        if not self.module:
            return result

        try:
            conn = self.module.connect(
                host=host, port=port, user=username, password=password,
                connection_timeout=int(self.timeout)
            )
            cursor = conn.cursor()
            result['accessible'] = True

            # Get version
            cursor.execute("SELECT VERSION()")
            result['version'] = cursor.fetchone()[0]

            # List databases
            cursor.execute("SHOW DATABASES")
            databases = [row[0] for row in cursor.fetchall()]

            sensitive_patterns = ['user', 'pass', 'cred', 'secret', 'key', 'token', 'auth']

            for db_name in databases[:15]:  # Limit to 15 databases
                if db_name in ('information_schema', 'performance_schema', 'mysql', 'sys'):
                    continue

                db_info = {'name': db_name, 'tables': []}

                try:
                    cursor.execute(f"USE `{db_name}`")
                    cursor.execute("SHOW TABLES")
                    tables = [row[0] for row in cursor.fetchall()]

                    for table_name in tables[:20]:  # Limit to 20 tables
                        table_info = {'name': table_name, 'row_count': 0}

                        try:
                            cursor.execute(f"SELECT COUNT(*) FROM `{table_name}`")
                            table_info['row_count'] = cursor.fetchone()[0]
                        except Exception:
                            pass

                        db_info['tables'].append(table_info)

                        # Check for sensitive tables
                        table_lower = table_name.lower()
                        for pattern in sensitive_patterns:
                            if pattern in table_lower:
                                result['sensitive_tables'].append(f"{db_name}.{table_name}")
                                break

                except Exception:
                    pass

                result['databases'].append(db_info)

            cursor.close()
            conn.close()

        except Exception:
            pass

        return result


class PostgreSQLEnumerator:
    """Enumerate PostgreSQL database contents after successful auth"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._module = None

    @property
    def module(self):
        if self._module is None:
            try:
                import psycopg2
                self._module = psycopg2
            except ImportError:
                return None
        return self._module

    def enumerate(self, host: str, port: int, username: str, password: str) -> dict:
        """Enumerate PostgreSQL databases and tables"""
        result = {
            'accessible': False,
            'version': '',
            'databases': [],
            'sensitive_tables': []
        }

        if not self.module:
            return result

        try:
            conn = self.module.connect(
                host=host, port=port, user=username, password=password,
                connect_timeout=int(self.timeout)
            )
            cursor = conn.cursor()
            result['accessible'] = True

            # Get version
            cursor.execute("SELECT version()")
            result['version'] = cursor.fetchone()[0].split(',')[0]

            # List databases
            cursor.execute("SELECT datname FROM pg_database WHERE datistemplate = false")
            databases = [row[0] for row in cursor.fetchall()]

            cursor.close()
            conn.close()

            sensitive_patterns = ['user', 'pass', 'cred', 'secret', 'key', 'token', 'auth']

            for db_name in databases[:10]:  # Limit to 10 databases
                db_info = {'name': db_name, 'tables': []}

                try:
                    conn = self.module.connect(
                        host=host, port=port, user=username, password=password,
                        database=db_name, connect_timeout=int(self.timeout)
                    )
                    cursor = conn.cursor()

                    # List tables
                    cursor.execute("""
                        SELECT schemaname, tablename
                        FROM pg_tables
                        WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
                    """)
                    tables = cursor.fetchall()

                    for schema, table_name in tables[:20]:  # Limit to 20 tables
                        table_info = {'name': f"{schema}.{table_name}", 'row_count': 0}

                        try:
                            cursor.execute(f'SELECT COUNT(*) FROM "{schema}"."{table_name}"')
                            table_info['row_count'] = cursor.fetchone()[0]
                        except Exception:
                            pass

                        db_info['tables'].append(table_info)

                        # Check for sensitive tables
                        table_lower = table_name.lower()
                        for pattern in sensitive_patterns:
                            if pattern in table_lower:
                                result['sensitive_tables'].append(f"{db_name}.{schema}.{table_name}")
                                break

                    cursor.close()
                    conn.close()

                except Exception:
                    pass

                result['databases'].append(db_info)

        except Exception:
            pass

        return result
