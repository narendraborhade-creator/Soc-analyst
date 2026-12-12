"""Syslog/UDP ingest listener — free network/host log source."""

from __future__ import annotations

import socket
import threading
from typing import Callable

from .ingest import index_alert

HOST = "0.0.0.0"
PORT = 514


def parse_syslog(line: str) -> dict:
    # Minimal RFC-3164-ish parse; treat everything as a low-severity custom alert.
    return {
        "@timestamp": None,
        "source": "syslog",
        "severity": "low",
        "description": "Syslog event",
        "full_log": line,
        "raw": {"message": line},
    }


def _listen(on_alert: Callable[[dict], None], stop: threading.Event) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, PORT))
    sock.settimeout(1.0)
    while not stop.is_set():
        try:
            data, _ = sock.recvfrom(65535)
        except socket.timeout:
            continue
        line = data.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        alert = parse_syslog(line)
        index_alert(alert)


_listener_thread: threading.Thread | None = None
_stop_event: threading.Event | None = None


def start_syslog_listener() -> None:
    global _listener_thread, _stop_event
    if _listener_thread and _listener_thread.is_alive():
        return
    _stop_event = threading.Event()
    _listener_thread = threading.Thread(target=_listen, args=(lambda a: None, _stop_event), daemon=True)
    _listener_thread.start()


def stop_syslog_listener() -> None:
    global _listener_thread, _stop_event
    if _stop_event:
        _stop_event.set()
    if _listener_thread:
        _listener_thread.join(timeout=2)
