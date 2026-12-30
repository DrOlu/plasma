"""Small cross-process file lock shared by agent-facing stores.

Uses an O_EXCL lock file so it works identically on POSIX and Windows
without extra dependencies. Locks are short-lived (a read-modify-write of a
small JSON file); a stale lock older than `stale_seconds` is broken so a
crashed process cannot wedge the store forever.
"""

from __future__ import annotations

import os
import time
from contextlib import contextmanager
from pathlib import Path

LOCK_TIMEOUT_SECONDS = 10.0
STALE_LOCK_SECONDS = 30.0


class LockTimeout(TimeoutError):
    pass


@contextmanager
def locked(path, timeout: float = LOCK_TIMEOUT_SECONDS):
    """Hold an exclusive lock on a sidecar file (never created empty)."""
    lock = Path(str(path) + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    token = f"{os.getpid()}:{time.time():.6f}"
    fd = None
    while fd is None:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                age = time.time() - lock.stat().st_mtime
                if age > STALE_LOCK_SECONDS:
                    try:
                        lock.unlink()
                    except OSError:
                        pass
                    continue
            except OSError:
                continue
            if time.monotonic() > deadline:
                raise LockTimeout(f"could not acquire lock {lock}")
            time.sleep(0.02)
    try:
        os.write(fd, token.encode("ascii"))
        yield lock
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            # Only remove the lock file if it is still ours: after a stale
            # reclaim another process can own a new file at the same path.
            if lock.read_text(encoding="ascii", errors="replace") == token:
                lock.unlink()
        except OSError:
            pass
