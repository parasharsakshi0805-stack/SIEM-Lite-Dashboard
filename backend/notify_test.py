#!/usr/bin/env python3
"""
Send ONE test message to your webhook, so you can check the setup without waiting for an attack.

    docker compose exec backend python notify_test.py
"""
import sys

import notifier


def main():
    n = notifier.Notifier.from_env()
    if not n.enabled:
        print("NOTIFY_WEBHOOK_URL is not set (or is not http/https). Set it in backend/.env, "
              "then run: docker compose restart backend worker")
        return 1

    class Demo:                                   # looks like an incident, but is never saved
        id = 0
        entity = "ip:203.0.113.7"
        source_ip = "203.0.113.7"
        severity = "high"
        status = "open"
        title = "TEST: Likely compromise from 203.0.113.7 (logged in as 'deploy')"
        summary = "This is a test message from SIEM-Lite. If you can read it, notifications work."
        next_steps = ["Nothing to do: this is only a test."]
        enrichment = None

    payload = n.build_payload(Demo, "opened")
    ok, error = n.send_fn(n.url, payload, n.timeout)
    print(f"Format: {n.fmt} | minimum severity: {n.min_severity} | detail: {n.detail}")
    print("Sent OK. Check your channel." if ok else f"FAILED: {error}")
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
