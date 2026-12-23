# Audit Report – Application-Layer Firewall and Reverse HTTP Proxy

**Date:** 22 December 2026
**Scope:** The whole existing project (proxy, security, backend, logging, tests, evaluation), compared with the eight evaluation requirements and the security monitoring dashboard requested in the task.
**Method:** I read every source and configuration file and ran the existing test suite (200 tests, all passing). I then started the firewall and sent probe requests to check behaviour that the tests did not cover, such as the log fields, the 405 accounting and the response headers. A feature was not counted as working just because its code existed.

---

## 1. Findings – state of the project before this work

### 1.1 Requirement status (before)

| # | Requirement | Status before | Evidence / gap |
|---|---|---|---|
| 1 | SQL injection detection | **Implemented and tested** | 16 scored regex rules plus canonicalisation. Requests through the proxy tested in query, form, JSON, cookie and parameter name. |
| 2 | XSS detection | **Implemented and tested** | 14 rules. Script tags, event handlers, `javascript:`, entity/full-width/double-encoded payloads tested through the proxy. |
| 3 | Legitimate traffic / false positives | **Implemented and tested** | 41 benign checks through the proxy, plus the false-positive rate in `run_evaluation.py`. The false-positive rate was only visible in the report, with nothing live. |
| 4 | Request smuggling protection | **Implemented and tested** | The custom raw-byte parser *can* inspect raw framing, unlike `http.server`. CL+TE, duplicate CL, obfuscated TE, line folding, bare LF and chunk errors all return 400 and close the connection. 43 raw-socket tests. |
| 5 | Response header sanitisation | **Implemented but needed improvement** | `Server`/`X-Powered-By` removed and 5 security headers added. Missing: `X-XSS-Protection` and cookie `HttpOnly`/`SameSite` flags, both promised in the literature review. The `X-WAF-Block-Reason` header was **always** sent, which tells an attacker which rule fired (information disclosure). |
| 6 | Performance and latency | **Partially implemented** | Mean, median, P95 and max were measured, but min and P99 were missing from the report. There was no live view of latency. |
| 7 | Throughput | **Partially implemented** | Only measured *through* the proxy. There was **no direct-backend comparison**, and the request count and concurrency were hard-coded. |
| 8 | JSON audit logging | **Implemented but needed improvement** | The log was valid JSON Lines with most fields, but **no `path` field** (`url` included the query string). There was no explicit detection-result field. Writes were synchronous, although the literature review promised an asynchronous logger. No test checked the field set of every record type. |
| – | Web dashboard | **Missing** | Monitoring was possible only through the terminal, `/__waf/stats` (raw JSON) and the log file. |

### 1.2 Bugs and design problems found

| Severity | Problem | Fix |
|---|---|---|
| Bug | `405 Method Not Allowed` (a policy decision, not an attack) was counted in `rejected_protocol_violations`. This inflated the "malformed request" figure. | Counted separately as `rejected_policy`. Test: `test_policy_reject_not_counted_as_protocol_violation`. |
| Bug (found during this work) | Restarting the firewall within about 60 s failed with *"Address already in use"* on Linux. The proxy closes every connection itself, which leaves sockets in TIME_WAIT. | `SO_REUSEADDR` on POSIX and `SO_EXCLUSIVEADDRUSE` on Windows. Plain `SO_REUSEADDR` on Windows would let another program hijack the port. |
| Security | The block reason was always revealed to the client. | New option `security.expose_block_reason`. It stays on for the demo, and can be set to `false` in production. Test: `test_block_reason_can_be_hidden`. |
| Design | Rules could only be changed by restarting the firewall. | Safe hot reload: an atomic swap of the compiled rule set. A broken `rules.json` never replaces working rules. Tests: `test_rules_hot_reload_and_bad_file_keeps_old_rules` and `test_rule_toggle_takes_effect_in_live_firewall`. |
| Duplication | `percentile`/`summarize` and the latency loop lived only inside the evaluation script, so a dashboard would have needed a second copy. | Moved to `evaluation/benchmark.py`, which the evaluation script, the dashboard and the tests now all use. |
| Testing gap | No test checked that every log record type has every required field, or that async logging loses nothing. | `tests/test_logging.py`. |

### 1.3 Do the existing tests check full proxy behaviour?

**Yes, with one small exception.** 197 of the 200 original tests start a real backend and a real firewall, then send HTTP requests or raw socket bytes and check status codes, headers and the audit log. Only 3 tests call `canonicalize()` directly, as unit tests supporting the end-to-end tests.

---

## 2. Improvements implemented

**Firewall core**
- An asynchronous JSON audit logger. Request threads only queue a line, and a background thread writes it to disk. Dropped records are counted rather than silently lost, and the queue is flushed on shutdown.
- New log fields: `path`, `detection_result` (`clean` / `malicious` / `protocol_violation` / `policy_violation`) and `latency_ms`. All existing fields are kept.
- Rule hot-reload from `rules.json`, checked every 2 s (configurable).
- Cookie hardening (`HttpOnly`, `SameSite=Lax`), configurable. The `Secure` flag is off because the demo runs over plain HTTP.
- `X-XSS-Protection: 0`. Current OWASP guidance disables the legacy browser filter because it could itself be abused. Your literature review mentions `1; mode=block`, which you can set in `config.json` if your report requires it.
- A richer `/__waf/stats`: running state, loaded rules, reload errors and logger queue statistics.
- The 405 accounting fix, the restart fix and the `expose_block_reason` option described above.

**Measurement**
- `evaluation/benchmark.py` measures real latency (mean, median, P95, P99, min, max) and compares throughput directly against the backend and through the firewall, with configurable request counts and concurrency.
- `run_evaluation.py` now takes `--throughput-requests` and `--concurrency`, and reports min, P99 and both throughputs.

**Security monitoring dashboard** (new, `dashboard/`, at http://127.0.0.1:9090)
- **Overview:** 7 live cards, a 5-minute traffic chart, detections by type and recent blocked attacks.
- **Live Traffic:** an auto-refreshing table that loads only new rows. It has filters for decision, attack type and source (real or test traffic), full-text search (URL, IP, request ID, rule ID, payload), Pause and Clear, and a click-through to the full request details.
- **Attack Detection:** counts per category (SQLi, XSS, smuggling, malformed, evasion, policy), the most-triggered rules, recent blocked attacks, recent malformed and smuggling rejections, and a "Run detection test" button that measures the live detection and false-positive rates.
- **Performance:** live latency (average, proxy overhead, min/max), requests per second, a latency chart, and a "Run benchmark" button that compares direct and proxied latency and throughput. It also shows benchmark history and the last evaluation report.
- **Audit Logs:** search, decision and category filters, pagination, the full JSON record, download of the `.jsonl` file and export of the filtered results.
- **Settings & Rules:** firewall, backend and audit-log status; a read-only configuration summary; per-rule on/off switches with a **"Loaded"** column showing what the running firewall actually uses; and Clear all filters.
- **Where the data comes from:** everything is read from `logs/audit.log`, `/__waf/stats`, the backend `/health` check or measurements run on request. Nothing is hard-coded, random or simulated. Traffic sent by the built-in tests is tagged (User-Agent) and marked **TEST** in the tables.
- **The dashboard's own security:**
  - It listens on localhost only, with a Host-header check against DNS rebinding.
  - Changes are accepted only as JSON from the same origin (CSRF protection).
  - A strict CSP with no inline scripts or styles.
  - All logged attack text is inserted with `textContent`, so XSS payloads stored in the log can never run in the admin console.
- **No fake controls:** there is no "start/stop firewall" button. The dashboard is a separate process and reports the firewall's state truthfully. `start_all.py` starts and stops everything.

**Convenience**
- `start_all.py` runs backend, firewall and dashboard with one command, waits until each is ready, opens the browser and stops everything on Ctrl+C.
- The backend has a new `/preferences` endpoint that sets a cookie, used to show cookie hardening.

---

## 3. Files created or modified

| Change | File |
|---|---|
| **Created** | `dashboard/app.py`, `dashboard/log_store.py`, `dashboard/jobs.py`, `dashboard/templates/index.html`, `dashboard/static/dashboard.js`, `dashboard/static/charts.js`, `dashboard/static/dashboard.css`, `dashboard/static/favicon.svg`, `dashboard/__init__.py` |
| **Created** | `evaluation/benchmark.py`, `start_all.py`, `tests/test_dashboard.py`, `tests/test_logging.py`, `AUDIT_REPORT.md` |
| **Modified** | `proxy/server.py` (log fields, status, hot-reload hook, block-reason option, socket options) |
| **Modified** | `proxy/metrics.py` (policy counter) |
| **Modified** | `security/detection.py` (atomic hot reload, `status()`) |
| **Modified** | `security/headers.py` (cookie hardening) |
| **Modified** | `logging_system/audit_logger.py` (asynchronous writer) |
| **Modified** | `config/config.json` (new options: `rules_reload_seconds`, `expose_block_reason`, `cookie_flags`, `X-XSS-Protection`, `queue_size`, `dashboard`) |
| **Modified** | `evaluation/run_evaluation.py` (shared benchmark, direct-vs-proxy throughput, CLI options) |
| **Modified** | `backend/app.py` (`/preferences`) |
| **Modified** | `tests/conftest.py`, `tests/test_proxy.py`, `tests/test_performance.py` |
| **Modified** | `README.md`, `MANUAL_TESTS.md`, `reports/*` (regenerated by a real run) |
| **Unchanged** | `proxy/parser.py`, `proxy/forwarding.py`, `proxy/config_loader.py`, `security/canonicalization.py`, `security/rules.py`, `config/rules.json`, `main.py`, the backend templates, and the existing SQLi, XSS and smuggling tests |

No existing feature was removed. All 200 original tests still pass unmodified.

---

## 4. Test results for the eight requirements (after)

Automated suite: **`python -m pytest` → 228 passed** (200 original + 28 new). The suite was run repeatedly with the same result.

| # | Requirement | Status | Verified by |
|---|---|---|---|
| 1 | SQL injection | **Implemented and tested** | `tests/test_sqli.py` (54 tests). Evaluation: 42/45 SQLi payloads blocked. |
| 2 | XSS | **Implemented and tested** | `tests/test_xss.py` (42 tests). Evaluation: 40/42 XSS payloads blocked. |
| 3 | Legitimate traffic | **Implemented and tested** | 41 benign tests in `test_proxy.py`. `test_detection_job_measures_dataset` checks that the false-positive rate is **0 %** on 63 tricky benign inputs, measured live through the dashboard. |
| 4 | Request smuggling | **Implemented and tested** (with the limits in §5) | `tests/test_smuggling.py` (43 tests). Evaluation: 15/15 cases as expected. |
| 5 | Header sanitisation | **Implemented and tested** | `test_disclosure_headers_removed_and_security_headers_added`, `test_cookie_flags_added_without_breaking_cookie`, `test_x_xss_protection_header`, `test_block_reason_can_be_hidden`. |
| 6 | Performance and latency | **Implemented and tested** | `test_latency_benchmark_reports_min_max_and_added`, `test_performance_numbers_come_from_log`, `test_benchmark_job_measures_real_requests`. |
| 7 | Throughput | **Implemented and tested** | `test_throughput_direct_vs_proxied_configurable`, `test_concurrent_requests`, plus the benchmark job test. |
| 8 | JSON audit logging | **Implemented and tested** | `tests/test_logging.py` (5 tests), plus the dashboard's download and export tests. |
| – | Dashboard shows real data | **Implemented and tested** | `test_summary_matches_audit_log_exactly`, `test_summary_agrees_with_live_firewall_counters` (dashboard = log = firewall counters), `test_rule_toggle_takes_effect_in_live_firewall`, `test_dashboard_security_controls`. All 6 pages were also opened in headless Chrome: no console or CSP errors, and the benchmark, detection test and rule switch were clicked through. |

**Measured evaluation results** (`python evaluation\run_evaluation.py`, Linux, Python 3.13 – re-run on your Windows PC for your report):

| Metric | Result |
|---|---|
| Detection rate | 94.2 % (82/87) |
| False-positive rate | 0.0 % (0/63) |
| Smuggling / malformed-request cases | 15/15 |
| Mean latency, direct → through firewall | 1.47 ms → 2.26 ms (added 0.78 ms) |
| Min / max through firewall | 1.70 ms / 4.61 ms |
| Throughput, direct → through firewall (10 clients) | 958.5 → 683.4 req/s (−28.7 %) |

---

## 5. Remaining limitations

1. **Windows was not executed by me.** All development and testing ran on Linux (Python 3.13). The code uses only portable standard-library APIs, sets Windows-specific socket options, retries file replacement for Windows file locking and prints only ASCII to the console. Run `python -m pytest` on your Windows PC to confirm.
2. **Regex detection can be evaded.** Five evaluation payloads are missed (listed in the report and on the dashboard). The detection rate is measured on the project's own dataset, so it is optimistic.
3. **Smuggling protection covers this proxy, not every possible chain.** It rejects ambiguous HTTP/1.1 framing and uses one request per connection. HTTP/2 downgrade attacks are out of scope.
4. **Plain HTTP only.** There is no TLS, so there is no HSTS and no `Secure` cookie flag.
5. **Dashboard totals cover the log since the dashboard started.** At start-up it reads the current `audit.log` in full. Records in older rotated files (`audit.log.2`…) are not counted.
6. **A log-rotation edge case on Windows.** If the dashboard happens to be reading `audit.log` at the exact moment the firewall rotates it (every 5 MB), Windows refuses the rename. Logging continues in the same file and rotation is retried on the next write; no records are lost.
7. **No authentication on the dashboard.** It is protected by being localhost-only, and it is a local demo tool. Anyone with access to your PC can switch rules off.
8. **The Flask development server is used** for the backend and the dashboard, which is appropriate for a local demo.

---

## 6. Running on Windows

```bat
cd C:\path\to\WAF_Project
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt

python start_all.py
```

- **Dashboard:** **http://127.0.0.1:9090/**
- **Protected website:** **http://127.0.0.1:8080/**

Tests: `python -m pytest`. Full evaluation: `python evaluation\run_evaluation.py`.
