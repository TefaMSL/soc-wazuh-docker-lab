#!/usr/bin/env python3
"""
alert_responder.py — Lightweight SOC Webhook Receiver & Alert Deduplicator.

Receives JSON alerts from Wazuh / Suricata / custom scripts, enforces a minimum
severity threshold, deduplicates noisy alert bursts within a sliding TTL window,
writes a structured JSONL audit log, and optionally forwards to a Slack/Teams webhook.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("LISTEN_PORT", "8088"))
MIN_LEVEL = int(os.getenv("MIN_ALERT_LEVEL", "7"))
DEDUP_TTL_S = int(os.getenv("DEDUP_TTL_SECONDS", "300"))
FORWARD_WEBHOOK = os.getenv("FORWARD_WEBHOOK_URL", "").strip()
AUDIT_LOG = Path(os.getenv("AUDIT_LOG_PATH", "/var/log/soc-responder/alerts.jsonl"))

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-7s | %(message)s", stream=sys.stdout)
logger = logging.getLogger("soc-responder")

_seen: dict[str, float] = {}
_lock = threading.Lock()


def is_duplicate(key: str, now: float) -> bool:
    with _lock:
        expired = [k for k, ts in _seen.items() if now - ts > DEDUP_TTL_S]
        for k in expired:
            del _seen[k]
        if key in _seen:
            return True
        _seen[key] = now
        return False


def write_audit(record: dict) -> None:
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def forward_alert(summary: str) -> None:
    if not FORWARD_WEBHOOK:
        return
    payload = json.dumps({"text": summary}).encode("utf-8")
    req = urllib.request.Request(
        FORWARD_WEBHOOK,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "soc-wazuh-responder/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            logger.info("Forwarded alert to webhook (HTTP %s)", resp.status)
    except Exception as exc:
        logger.error("Webhook forward failed: %s", exc)


class ResponderHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        logger.debug("%s - %s", self.address_string(), fmt % args)

    def _reply(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._reply(200, {"status": "ok", "min_level": MIN_LEVEL, "dedup_ttl_s": DEDUP_TTL_S})
        else:
            self._reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/webhook":
            self._reply(404, {"error": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 262144:
            self._reply(400, {"error": "invalid payload size"})
            return

        try:
            alert = json.loads(self.rfile.read(length).decode("utf-8"))
        except json.JSONDecodeError:
            self._reply(400, {"error": "invalid json"})
            return

        rule = alert.get("rule", {}) if isinstance(alert.get("rule"), dict) else {}
        agent = alert.get("agent", {}) if isinstance(alert.get("agent"), dict) else {}
        level = int(rule.get("level", alert.get("level", 0)))
        rule_id = str(rule.get("id", alert.get("rule_id", "unknown")))
        desc = str(rule.get("description", alert.get("description", "Security alert")))
        host = str(agent.get("name", alert.get("host", "unknown-host")))
        src_ip = str(alert.get("srcip", alert.get("data", {}).get("srcip", "n/a")))

        if level < MIN_LEVEL:
            self._reply(200, {"action": "ignored", "reason": "below threshold", "level": level})
            return

        dedup_key = f"{rule_id}:{host}:{src_ip}"
        now = time.time()
        if is_duplicate(dedup_key, now):
            logger.info("Suppressed duplicate alert %s", dedup_key)
            self._reply(200, {"action": "deduplicated", "key": dedup_key})
            return

        record = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "rule_id": rule_id,
            "level": level,
            "host": host,
            "src_ip": src_ip,
            "description": desc,
        }
        write_audit(record)
        summary = f"[SOC L{level}] Rule {rule_id} on {host} (src={src_ip}): {desc}"
        logger.warning("%s", summary)
        forward_alert(summary)
        self._reply(202, {"action": "accepted", "alert": record})


def main() -> int:
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), ResponderHandler)
    logger.info("SOC Alert Responder listening on %s:%d (min_level=%d)", LISTEN_HOST, LISTEN_PORT, MIN_LEVEL)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    signal.signal(signal.SIGINT, lambda *_: threading.Thread(target=server.shutdown).start())
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
