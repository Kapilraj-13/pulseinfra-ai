#!/usr/bin/env python3
"""Minimal TCP listener simulating Salik_Payment_DB on 127.0.0.1:5432."""
from __future__ import annotations

import os
import signal
import socket
import sys
from pathlib import Path

PID_FILE = Path("/var/run/pulseinfra/postgresql.pid")
HOST = "127.0.0.1"
PORT = 5432
_RUNNING = True


def _stop_handler(_signum: int, _frame: object) -> None:
    global _RUNNING
    _RUNNING = False


def _write_pid_safely(pid_path: Path) -> None:
    pid_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(pid_path), flags, 0o644)
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
    finally:
        os.close(fd)


def main() -> int:
    signal.signal(signal.SIGTERM, _stop_handler)
    signal.signal(signal.SIGINT, _stop_handler)
    _write_pid_safely(PID_FILE)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(16)
    srv.settimeout(0.5)

    try:
        while _RUNNING:
            try:
                conn, _ = srv.accept()
                conn.close()
            except TimeoutError:
                continue
    finally:
        srv.close()
        if PID_FILE.exists() and not PID_FILE.is_symlink():
            PID_FILE.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
