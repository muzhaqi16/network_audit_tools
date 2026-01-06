"""ANSI color codes for terminal output"""

import sys
import threading

# Thread-safe print lock
print_lock = threading.Lock()


class Colors:
    """ANSI color codes"""
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'
    RESET = '\033[0m'

    @classmethod
    def disable(cls):
        """Disable all colors"""
        for attr in ['GREEN', 'YELLOW', 'RED', 'BLUE', 'CYAN', 'MAGENTA', 'BOLD', 'RESET']:
            setattr(cls, attr, '')


def safe_print(*args, **kwargs):
    """Thread-safe print function"""
    with print_lock:
        print(*args, **kwargs)
