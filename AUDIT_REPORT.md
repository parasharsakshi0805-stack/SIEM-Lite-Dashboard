# SIEM-Lite Dashboard Audit Report

## 1. Executive Summary
Overall, SIEM-Lite has a strong foundation for a portfolio project, featuring thoughtful architecture (FastAPI + Redis + Workers) and a solid rule-engine implementation. However, there are significant gaps in production readiness. The top 5 risks are:
1. **Timing Attack Vulnerability:** Agent API key verification uses standard string comparison.
2. **Detector Blinding:** Time-window detectors rely entirely on client-provided timestamps, allowing an attacker to send one future-dated log to blind the detector to subsequent attacks.
3. **Idempotency/Duplication:** The worker acknowledges Redis messages *after* committing to Postgres; worker crashes result in duplicated logs and inflated anomalies.
4. **Denial of Service (DoS):** Unbounded payload sizes (`raw_message`) and unbounded pagination (`skip`) can easily exhaust memory and database resources.
5. **Disk Exhaustion:** No data retention policy exists, meaning the database will grow unbounded.

## 2. Findings Table

| ID | Area | Severity | Confirmed/Suspected | Evidence (path:line) | What is wrong | Why it matters | Suggested fix | Fix effort | Risk of fixing | How to verify |
|---|---|---|---|---|---|---|---|---|---|---|
| SEC-1 | A | High | Confirmed | `backend/auth.py:77` | String comparison (`!=`) used for API key validation. | Vulnerable to timing attacks, allowing attackers to guess the API key letter by letter. | Use `secrets.compare_digest(x_api_key, AGENT_API_KEY)`. | S | Low | Run unit tests for agent authentication to ensure valid keys still pass. |
| BUG-1 | B | High | Confirmed | `backend/detector.py:32`, `backend/rules.py:75` | Detectors advance their "now" window based on log timestamps (`ev.ts`). | An attacker can send a log stamped 5 minutes in the future, advancing the window. Subsequent real-time attacks will be seen as "too old" and discarded, blinding the SIEM. | Enforce a strict ceiling on timestamps (e.g., clamp to server `now`) or use server arrival time for windowing. | M | Low | Send a future-stamped log followed by a brute-force burst; verify the burst is detected. |
| BUG-2 | B | High | Confirmed | `backend/worker.py:248-256` | Logs are saved and committed to DB before the Redis stream is acknowledged. | If the worker crashes (or `notifier` fails) before `acknowledge()`, the logs are retried. Since DB inserts aren't idempotent, logs and anomalies are duplicated. | Add a unique constraint in DB (e.g., log UUID from agent or Redis ID) and use `ON CONFLICT DO NOTHING`. | M | Med | Kill worker immediately after DB commit; restart and verify no duplicate logs exist. |
| SEC-2 | A | Medium | Confirmed | `backend/schemas.py:9` | Pydantic schema lacks `max_length` limits for string fields (especially `raw_message`). | A compromised agent can send multi-megabyte payloads, causing memory exhaustion (OOM) or DB bloat. | Add `Field(max_length=...)` to all string fields in `LogCreate`. | S | Low | Send a 1MB string via `/logs/ingest`; verify HTTP 422 response. |
| SEC-3 | A | Medium | Confirmed | `backend/main.py:121` | The `/logs` endpoint allows an unbounded `skip` parameter. | Deep pagination (large OFFSET) forces Postgres to scan all preceding rows, leading to DB DoS. | Implement keyset pagination (cursor-based) or set `le=10000` on `skip`. | S | Low | Request `/logs?skip=1000000`; verify HTTP 422 response. |
| REL-1 | C | Medium | Confirmed | `docker-compose.yml` | No database retention policy or log rotation mechanism. | The database will grow infinitely, eventually crashing Postgres due to disk exhaustion. | Add a daily cron job or worker task to delete `logs` older than 30-90 days. | S | Low | Insert 90-day old mock data, trigger cleanup job, and verify deletion. |
| REL-2 | C | Low | Confirmed | `backend/worker.py:237` | Unreadable logs are sent to `DEAD_STREAM` but never cleared. | `DEAD_STREAM` will slowly consume Redis RAM indefinitely. | Add a max length (`MAXLEN`) to the `XADD` call for the dead letter queue. | S | Low | Produce bad logs, verify the dead stream doesn't exceed the max length. |
| HYG-1 | H | Low | Confirmed | Project Root | Stray `.log` files (`demo_auth.log`, `test.json`, `nextwork`) exist in the repo. | Clutters the repository and increases the risk of accidentally committing sensitive data. | Move to a `tests/fixtures/` directory and add `*.log` to `.gitignore`. | S | Low | Run `git status` to ensure a clean tree. |

## 3. Safe to fix automatically
*Findings that are tiny, additive, and testable:*
- **SEC-1**: Replace `!=` with `secrets.compare_digest` in `auth.py`.
- **SEC-2**: Add `max_length` bounds to `schemas.py`.
- **SEC-3**: Add `le=10000` to the `skip` query parameter in `main.py`.
- **REL-2**: Add `maxlen=1000` to Redis `XADD` for `DEAD_STREAM`.

## 4. Needs my decision
*Findings where a fix changes behaviour, data, config, or secrets:*
- **BUG-1 (Detector Blinding):** Do we drop logs from the future entirely at the ingest API level, or clamp them silently at the worker level?
- **BUG-2 (Idempotency):** Adding a unique constraint for idempotency requires an Alembic migration. Should agents generate a UUID, or should we use the Redis Stream ID?
- **REL-1 (Retention Policy):** How long should logs actually be kept? Do we need cold storage (S3) before deletion?

## 5. Do NOT touch
*Things that look odd but are probably intentional:*
- **Single Worker Limitation (`worker.py`):** Do NOT scale the worker beyond 1 instance. The detectors (especially `rules.py` and `detector.py`) maintain state in memory. Multiple workers would split traffic, blinding the stateful detectors.
- **`raw_message` unescaped in DB:** It is safe to store unescaped text in the DB. XSS is mitigated because the React frontend inherently escapes text (no `dangerouslySetInnerHTML` found).
- **AI Payload Anonymization:** `ai_assistant.py` sends numbers and pseudonymized strings to Anthropic. It explicitly strips raw logs to prevent prompt injection. Do not try to "enrich" the AI prompt with raw logs.

## 6. Improvement Roadmap
*To make the project excellent, ordered by value vs effort:*
1. **Idempotency & Limits (Effort: Low, Impact: High)** - Fix the worker crash loop bug and add schema size limits.
2. **Data Retention (Effort: Low, Impact: High)** - Implement a simple scheduled task to drop logs older than 30 days.
3. **HTTPS & Secure Cookies (Effort: Medium, Impact: High)** - Use a reverse proxy (like Traefik or Caddy) to handle TLS automatically, allowing `COOKIE_SECURE=true`.
4. **Stateless Detectors (Effort: High, Impact: Medium)** - Move detector memory out of Python into Redis (e.g., using Redis sets/counters). This removes the single-worker limitation and allows horizontal scaling.

## 7. Test and Verification Gaps
- **Concurrency Testing:** No tests exist for worker crashes mid-batch to verify data integrity/idempotency.
- **Malicious Payload Testing:** Tests do not cover massive strings, malicious characters in usernames, or future-dated timestamps.
- **Frontend Fallbacks:** Unclear if the frontend correctly handles HTTP 503 from the backend when the queue is full.

## 8. Questions for the User
1. Do you want to enforce log idempotency via a newly generated UUID at the agent level, or by reusing the Redis Stream Entry ID?
2. What should be the official data retention period for PostgreSQL logs?
3. Should logs with timestamps >5 minutes in the future be rejected by the API (HTTP 400), or silently clamped to the current time by the worker?
