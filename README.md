# Application-Layer Firewall and Reverse HTTP Proxy

A working Web Application Firewall (WAF) written in Python. It sits between a browser and a web application as a **reverse HTTP proxy**. Every incoming request is inspected, SQL injection, cross-site scripting (XSS) and malformed/smuggling requests are blocked, legitimate requests are forwarded, response headers are hardened and every decision is written to a JSON audit log.

A **security monitoring dashboard** (http://127.0.0.1:9090) shows live traffic, attacks, performance, the audit log and the detection rules. All of it comes from the firewall's real data.

**Quick start (Windows):** `python start_all.py` starts everything and opens the dashboard. See section 3.

The audit of the project and the list of changes are in [`AUDIT_REPORT.md`](AUDIT_REPORT.md).

Everything runs locally on Windows with Python. No Linux, VMs, Docker, Burp Suite, Wireshark or cloud services are needed.

```
 Browser / HTTP client
          |
          v
 +------------------------------------------------+
 |  Application-Layer Firewall (127.0.0.1:8080)  |
 |  1. strict HTTP parsing + smuggling checks     |
 |  2. canonicalisation (decode / normalise)      |
 |  3. SQLi / XSS rules with scoring              |
 |  4. block (403) or forward                     |
 |  5. response header sanitisation               |
 |  6. JSON audit log + metrics                   |
 +------------------------------------------------+
          |  (+ secret X-WAF-Auth header)
          v
 Flask backend web application (127.0.0.1:8000)
 (refuses requests that did not come through the firewall)

 Dashboard (127.0.0.1:9090) - separate process, reads logs/audit.log
 and the firewall's /__waf/stats endpoint (local only)
```

---

## 1. Project structure

```
WAF_Project/
    main.py                      Starts the firewall (command-line options below)
    start_all.py                 Starts backend + firewall + dashboard with one command
    AUDIT_REPORT.md              Requirement audit, changes, test results, limitations
    requirements.txt             Flask, requests, pytest
    pytest.ini                   Test configuration
    README.md
    proxy/
        server.py                Threaded TCP server; the request pipeline; error pages; logging calls
        parser.py                Strict HTTP/1.x parser + framing (request smuggling) validation
        forwarding.py            Forwards approved requests to the backend (http.client), hop-by-hop handling
        config_loader.py         Loads/validates config.json and rules.json
        metrics.py               Thread-safe counters exposed at /__waf/stats
    security/
        canonicalization.py      URL/HTML/Unicode decoding, case + whitespace + SQL-comment normalisation
        detection.py             Extracts every input, applies rules, scores, decides
        rules.py                 Compiles rules from rules.json
        headers.py               Removes disclosure headers, adds security headers
    backend/
        app.py                   Flask test application (home, search, form, safe echo, health)
        templates/, static/      HTML templates and CSS for the test application
    logging_system/
        audit_logger.py          Asynchronous JSON Lines audit log (background writer thread, rotation)
    dashboard/
        app.py                   Flask dashboard + JSON API (localhost only, CSP, CSRF/Host checks)
        log_store.py             Reads the audit log incrementally and computes all statistics
        jobs.py                  Runs benchmark / detection-test jobs in the background
        templates/index.html     Single-page dashboard (6 sections)
        static/                  dashboard.js, charts.js (SVG charts, no CDN), dashboard.css
    config/
        config.json              Ports, backend URL, limits, security options, logging
        rules.json               Detection rules (regex, score, category) - editable
    tests/
        conftest.py              Starts a real backend + real firewall for the tests
        test_proxy.py            Forwarding, GET/POST, false positives, headers, logging, 502/504, monitor mode
        test_sqli.py             SQL injection through the proxy (+ canonicalisation checks)
        test_xss.py              XSS through the proxy
        test_smuggling.py        Malformed requests, CL/TE conflicts, chunked parsing, pipelining
        test_performance.py      Proxy-added latency, min/max, throughput direct vs proxied, concurrency
        test_logging.py          Every log record type: valid JSON + all required fields; async writer
        test_dashboard.py        Dashboard numbers == audit log == firewall counters; filters, logs, rules, jobs, security
    evaluation/
        run_evaluation.py        Full evaluation, writes reports/evaluation_report.md
        benchmark.py             Latency / throughput measurement shared by evaluation, dashboard and tests
        dataset.json             Labelled benign + malicious requests used by the evaluation
        demo_attacks.py          Short live demo for the presentation
    logs/                        audit.log is created here
    reports/                     evaluation_report.md / evaluation_results.json
```

### What each module does

| Module | Responsibility |
|---|---|
| `proxy/parser.py` | Reads raw bytes from the client socket. It rejects anything ambiguous: malformed request line, unsupported HTTP version, header names with spaces (`Transfer-Encoding : chunked`), obsolete line folding, bare LF, control characters, missing/duplicate `Host`, duplicate or invalid `Content-Length`, `Content-Length` together with `Transfer-Encoding`, any `Transfer-Encoding` other than exactly `chunked`, and malformed chunks. A custom parser is used because Python's `http.server` merges headers and would hide these problems. |
| `proxy/server.py` | Runs the pipeline for each connection: parse → method allow-list → framing checks → body → inspection → block or forward → sanitise headers → respond → log. Each connection carries **one request** and always gets `Connection: close`. Bytes smuggled after a body are therefore never treated as a second request. |
| `proxy/forwarding.py` | Sends the original, unmodified request to the backend using `http.client`. It removes hop-by-hop headers and adds `X-Forwarded-For`/`X-Real-IP` and the secret `X-WAF-Auth` header (any copy sent by the client is dropped). Connection failures become 502 and timeouts become 504. |
| `security/canonicalization.py` | Builds three canonical forms of each value: **normalized** (URL-decoded up to 3 times, HTML entities decoded, Unicode NFKC, control/zero-width characters removed, lower-case, whitespace collapsed), **no_comments** (SQL `/*...*/` comments removed, MySQL `/*!...*/` unwrapped) and **compact** (all whitespace removed, for `java\tscript:`). Decoding is limited, and still-encoded values are flagged as evasion. |
| `security/detection.py` | Inspects the path, every query/form/JSON/multipart field (names and values), the whole query string, and the `User-Agent`, `Referer` and `Cookie` headers. The scores of every rule matched by one value are added up per category, and a value reaching the threshold (5) makes the request malicious. |
| `security/headers.py` | Removes `Server`, `X-Powered-By` and similar headers. Adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy` and `Content-Security-Policy` when the backend has not set them. |
| `logging_system/audit_logger.py` | Writes one JSON object per line to `logs/audit.log` from a background thread, so disk I/O never delays a response. Rotates the file at 5 MB and counts dropped records instead of losing them silently. |
| `dashboard/log_store.py` | Reads new log lines incrementally, survives rotation, counts invalid lines, and computes every dashboard figure from real records. |
| `dashboard/app.py` | The dashboard's JSON API and page. Rule switches are written to `rules.json`, which the firewall reloads within 2 s without a restart. |
| `backend/app.py` | Test application. It only accepts requests carrying the proxy's secret header, so the browser **has to** go through the firewall. |

### How the detection scoring works (no single keyword blocks)

| Example input | Rules matched | Score | Result |
|---|---|---|---|
| `Can I select an item from the list?` | SQLI-011 `select…from` (weak, 3) | 3 | allowed |
| `O'Brien` | none | 0 | allowed |
| `' OR '1'='1` | SQLI-002 quote + OR + comparison (6) | 6 | **blocked** |
| `1 UNION SELECT user, pass FROM t` | SQLI-001 (6) + SQLI-011 (3) | 9 | **blocked** |
| `<img src=x onerror=alert(1)>` | XSS-002 (6) + XSS-004 (3) + XSS-010 (2) | 11 | **blocked** |
| `javascript tutorial` | none (needs `javascript:` scheme) | 0 | allowed |

---

## 2. Installation (Windows)

**Requirements:** Windows 10/11 and **Python 3.9 or newer** (3.11–3.13 recommended) from <https://www.python.org/downloads/>. During installation, tick **"Add python.exe to PATH"**.

Open **CMD** (or the VS Code terminal: *Terminal → New Terminal*) inside the `WAF_Project` folder:

```bat
cd C:\path\to\WAF_Project
python --version
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
```

If `python` is not found, use the launcher: `py -m venv venv`.
In **PowerShell**, activate with `venv\Scripts\Activate.ps1`. If scripts are blocked, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

In VS Code: *Ctrl+Shift+P → Python: Select Interpreter → `.\venv\Scripts\python.exe`*.

---

## 3. Start everything with one command (recommended)

```bat
venv\Scripts\activate
python start_all.py
```

This starts the backend, the firewall and the dashboard as three processes, waits until each one answers, then opens the dashboard in your browser. Press **Ctrl+C** to stop all three. Each process's console output goes to `logs\backend_console.log`, `logs\firewall_console.log` and `logs\dashboard_console.log`.

| What | URL |
|---|---|
| **Dashboard (monitoring console)** | **http://127.0.0.1:9090/** |
| Protected website (through the firewall) | http://127.0.0.1:8080/ |
| Backend (refuses direct access - intended) | http://127.0.0.1:8000/ |

Options: `--no-browser` and `--mode monitor`.

If you prefer separate terminals, use sections 3a–3c instead.

### 3a. Start the backend (terminal 1)

```bat
venv\Scripts\activate
python backend\app.py
```

It listens on `http://127.0.0.1:8000`. If you open that address directly, it answers **403 "only accepts requests that come through the Application Firewall"**. This is intended.

### 3b. Start the firewall (terminal 2)

```bat
venv\Scripts\activate
python main.py
```

Each request then appears as one line, for example:

```
18:01:04 ALLOW   200 GET /search?q=mouse (10.7 ms)
18:01:04 BLOCK   403 GET /search?q=1'%20OR%20'1'='1 [SQL Injection] (0.5 ms)
```

Options: `--port 8080`, `--backend http://127.0.0.1:8000`, `--mode monitor` (detect and log but do not block), `--config path\to\config.json`, `--quiet`. Stop the firewall with **Ctrl+C**.

### 3c. Start the dashboard (terminal 3)

```bat
venv\Scripts\activate
python dashboard\app.py
```

Then open **http://127.0.0.1:9090/**.

## 4. The security dashboard

You don't need the terminal to monitor the firewall; everything is in the dashboard.

| Page | What it shows (all from real firewall data) |
|---|---|
| **Overview** | Cards for total, allowed, blocked, SQLi, XSS, other suspicious requests and firewall status. A 5-minute traffic chart, detections by type and recent blocked attacks. Updates every 2 s. |
| **Live Traffic** | Every request, newest first, added live: time, client, method, URL, attack type, decision and status. Filter by decision, attack type or source, search any field (URL, IP, request ID, rule ID, payload), pause, and click a row for full details and the raw JSON. |
| **Attack Detection** | Counts per category (SQLi, XSS, smuggling, malformed, evasion, policy), the most-triggered rules, recent blocked attacks, and recent malformed and smuggling requests with the reason. **Run detection test** sends the labelled dataset through the live firewall and shows the detection and false-positive rates. |
| **Performance** | Average latency, added proxy latency, min/max, requests per second, total processed, and a latency chart. **Run benchmark** measures direct-backend versus through-firewall latency (mean/median/P95/P99/min/max) and throughput with request counts and concurrency you choose. Also shows benchmark history and the last evaluation report. |
| **Audit Logs** | Search, filter by decision and category, page through records, open the full JSON, **download the audit log** (`.jsonl`) or export the filtered records (`.json`). Shows the file path, its size and the number of invalid JSON lines (should be 0). |
| **Settings & Rules** | Firewall, backend and audit-log status; the security configuration; a switch for each detection rule, with a **Loaded** column showing what the running firewall actually uses; Clear all filters. |

Things to know:
- **Test traffic is marked.** Requests sent by **Run benchmark** and **Run detection test** really go through the firewall, so they are counted. They are marked **TEST**, and you can hide them with *All sources → Real traffic only*.
- **Rule switches take effect without a restart.** They edit `config\rules.json`, and the firewall reloads it within 2 s. A broken file never replaces the working rules.
- **The dashboard cannot start or stop the firewall.** It is a separate process. Use `start_all.py` or the firewall's terminal.
- **The dashboard is local only.** It answers only on 127.0.0.1 or localhost. Attack text from the log is always displayed as text and is never executed.

## 5. Use the application through the proxy

Open **<http://127.0.0.1:8080/>** in a browser. You can then use the search box, the echo box and the feedback form normally.

Firewall statistics are at <http://127.0.0.1:8080/__waf/stats> (available to local clients only).

---

## 6. Run all tests

No servers need to be running, because the tests start their own backend and firewall on free ports:

```bat
venv\Scripts\activate
python -m pytest
```

Useful variants:

```bat
python -m pytest -v                         :: one line per test
python -m pytest tests\test_smuggling.py    :: one file
python -m pytest tests\test_performance.py -s   :: show the measured latencies
```

The suite has **228 tests**. Every attack test sends a real HTTP request (or raw socket bytes) to the running proxy and checks the status code, headers and/or audit log. Tests do not just call the regex functions.

| Required test case | Where |
|---|---|
| 1. Normal GET | `test_proxy.py::test_normal_get_*` |
| 2. Normal POST | `test_proxy.py::test_normal_post_form`, `test_normal_post_json` |
| 3. SQL injection | `test_sqli.py` (query, form, JSON, cookie, parameter name) |
| 4. XSS | `test_xss.py` (query, form, path, Referer, User-Agent) |
| 5. URL-encoded attack | `test_sqli.py::test_sqli_url_encoded_blocked`, `..._double_url_encoded_...`, `test_xss.py::test_xss_*encoded*` |
| 6. Malformed HTTP request | `test_smuggling.py::test_malformed_request_line`, missing Host, bare LF, … |
| 7. Conflicting framing headers | `test_smuggling.py::test_cl_and_te_together_rejected`, duplicate CL, obfuscated TE |
| 8. Backend unavailable | `test_proxy.py::test_backend_unavailable_returns_502` (and `..._timeout_returns_504`) |
| 9. Normal requests not blocked | `test_proxy.py::test_benign_*` (20 tricky inputs × query and form) |

The eight evaluation requirements:

| Requirement | Tests |
|---|---|
| 1 SQL injection | `test_sqli.py` |
| 2 XSS | `test_xss.py` |
| 3 Legitimate traffic / false positives | `test_proxy.py::test_benign_*`, `test_dashboard.py::test_detection_job_measures_dataset` (0 % false positives on the dataset) |
| 4 Request smuggling | `test_smuggling.py` |
| 5 Header sanitisation | `test_proxy.py::test_disclosure_headers_*`, `test_cookie_flags_*`, `test_x_xss_protection_header`, `test_block_reason_can_be_hidden` |
| 6 Performance / latency | `test_performance.py::test_latency_benchmark_reports_min_max_and_added`, `test_dashboard.py::test_performance_numbers_come_from_log` |
| 7 Throughput | `test_performance.py::test_throughput_direct_vs_proxied_configurable`, `test_concurrent_requests` |
| 8 JSON audit logging | `test_logging.py`, `test_dashboard.py::test_logs_pagination_filters_download_export` |
| Dashboard uses real data | `test_dashboard.py::test_summary_matches_audit_log_exactly`, `test_summary_agrees_with_live_firewall_counters` |

---

## 7. Demonstrate SQLi and XSS detection safely

Only test **your own local application** (127.0.0.1) or systems you are authorised to test.

**A. Scripted demo** (backend and firewall running in two terminals):

```bat
python evaluation\demo_attacks.py
```

It prints which requests were allowed or blocked, shows that `Server`/`X-Powered-By` were removed, and lists the last audit log entries.

**B. In the browser:** type these into the search or echo box at <http://127.0.0.1:8080/>:

| Input | Expected |
|---|---|
| `keyboard` | results page (200) |
| `O'Reilly` | results page (200), not a false positive |
| `' OR '1'='1` | **403 – blocked: SQL Injection** |
| `1 UNION SELECT username, password FROM users` | **403 – SQL Injection** |
| `<script>alert(1)</script>` (echo box) | **403 – Cross-Site Scripting** |
| `<img src=x onerror=alert(1)>` (echo box) | **403 – Cross-Site Scripting** |

You can also type `admin'--` into the feedback form's name field.

**C. With curl** (built into Windows 10/11). In PowerShell, type `curl.exe`, not `curl`:

```bat
curl.exe -i "http://127.0.0.1:8080/search?q=keyboard"
curl.exe -i "http://127.0.0.1:8080/search?q=%27%20OR%20%271%27%3D%271"
curl.exe -i "http://127.0.0.1:8080/echo?msg=%3Cscript%3Ealert(1)%3C/script%3E"
curl.exe -i -d "name=admin'--&message=x" http://127.0.0.1:8080/feedback
```

**D. Show the log:** open `logs\audit.log` in VS Code. Each line is one JSON decision, for example:

```json
{"timestamp": "2026-12-20T16:01:05.003+00:00", "request_id": "6dc1544ea2d4", "client_ip": "127.0.0.1",
 "client_port": 54236, "method": "GET", "url": "/echo?msg=%3Cscript%3Ealert(1)%3C/script%3E",
 "http_version": "HTTP/1.1", "user_agent": "curl/8.5.0", "mode": "block",
 "detection": {"malicious": true, "attack_categories": ["Cross-Site Scripting"], "scores": {"xss": 8},
   "matched_rules": [{"rule_id": "XSS-001", "category": "xss", "score": 6, "location": "query.msg",
   "matched_text": "<script"}, ...]},
 "status": 403, "decision": "block", "detected": true, "attack_categories": ["Cross-Site Scripting"],
 "backend_status": null, "timing_ms": {"total": 0.382, "backend": null}}
```

`decision` is one of `allow`, `block` (attack, 403), `monitor` (attack detected in monitor mode and forwarded), `reject` (malformed/smuggling/policy, 4xx) or `error` (backend down, 502/504). `detection_result` is `clean`, `malicious`, `protocol_violation` or `policy_violation`, and `path` is the request path without the query string.

**E. Show it on the dashboard (recommended for the presentation):** keep http://127.0.0.1:9090/#traffic open next to the website. Every request you make appears within 2 seconds, green for allowed and red for blocked. Click a blocked row to show the rule that fired and the exact text it matched. Then open **Settings & Rules**, switch off `XSS-001`, and show that `<script>x` is now allowed. Switch it back on.

---

## 8. Evaluation (performance + effectiveness)

```bat
python evaluation\run_evaluation.py
```

This command starts its own backend and firewall on ports 18000/18080 and runs:

1. The labelled dataset (`evaluation/dataset.json`: 87 attacks and 63 tricky benign inputs, sent as query, form and JSON).
2. 15 raw framing/smuggling cases.
3. 200 interleaved requests each: direct to the backend, through the proxy, and blocked by the proxy.
4. Throughput: 400 requests from 10 concurrent clients, first directly to the backend, then through the firewall.

The counts are configurable: `--latency-requests 1000 --throughput-requests 2000 --concurrency 25`. You can also run the same measurement from the dashboard with **Performance → Run benchmark**.

It then writes `reports\evaluation_report.md` and `reports\evaluation_results.json`.

**Results of the run included in `reports/`.** These were measured on Linux with Python 3.13 while developing. Re-run the evaluation on your Windows PC and quote *those* numbers in your report.

| Metric | Measured |
|---|---|
| Detection rate | **94.2 %** (82 / 87). SQLi 93.3 %, XSS 95.2 % |
| False positive rate | **0.0 %** (0 / 63 benign inputs blocked) |
| Malicious requests detected / blocked | 282 / 282 (block mode) |
| Smuggling / malformed-request checks | 15 / 15 behaved as expected |
| Mean response time direct → through proxy | 1.47 ms → 2.26 ms |
| Min / max through the proxy | 1.70 ms / 4.61 ms |
| Proxy-added latency | **≈ 0.78 ms** mean |
| Throughput, direct → through proxy (10 clients) | 958.5 → 683.4 requests/s (28.7 % lower) |
| Requests processed during the run | 986 |

The 5 missed attacks are listed in the report. They are honest examples of what the regex rules don't cover, such as `1' AND @@version--`, `1 AND 3>2`, `<link rel=import …>` and template injection `{{constructor.constructor(...)}}`. I did **not** tune the rules to these samples after seeing the results, because that would make the number meaningless.

---

## 9. Configuration reference (`config/config.json`)

| Setting | Meaning |
|---|---|
| `proxy.listen_host` / `listen_port` | Firewall address (default 127.0.0.1:8080) |
| `proxy.backend_url` | Where approved requests go (default http://127.0.0.1:8000) |
| `proxy.connect_timeout_seconds` / `read_timeout_seconds` | Backend timeouts → 504 |
| `proxy.client_timeout_seconds` | Slow or incomplete client requests → 408 |
| `proxy.max_*` | Size limits (request line 414, headers 431, body 413, backend response 502) |
| `proxy.allowed_methods` | Others get 405 |
| `proxy.backend_auth_header` / `backend_auth_token` | Shared secret proving a request came through the firewall. **Change the token**; the backend reads the same file. |
| `backend.enforce_proxy_only` | `false` lets the backend accept direct requests |
| `security.mode` | `block` or `monitor` |
| `security.rules_reload_seconds` | How often the firewall checks `rules.json` for changes (default 2; 0 = never) |
| `security.expose_block_reason` | `true` adds `X-WAF-Block-Reason` and names the category on the 403 page (handy for demos). Set `false` in production so attackers learn nothing. |
| `security.inspection.*` | Which parts are inspected, decode depth (`max_decode_passes`), evasion blocking |
| `security.smuggling.*` | Turn individual framing checks on/off |
| `security.response_headers.remove` / `add` / `override_existing` | Header sanitisation (`X-XSS-Protection` is `0`, the current OWASP advice; change it to `1; mode=block` if your report requires that) |
| `security.response_headers.cookie_flags` | Adds `HttpOnly` / `SameSite=Lax` to backend cookies that lack them (`secure` is off because the demo is plain HTTP) |
| `logging.*` | Log folder/file, rotation size, whether allowed requests and matched payload snippets are logged, writer queue size |
| `dashboard.*` | Dashboard port (9090), refresh interval, records kept in memory, benchmark limits |
| `admin.stats_endpoint_enabled` / `stats_path` | Metrics endpoint |

**Rules (`config/rules.json`)** – each rule has an `id`, `category` (`sqli` or `xss`), `pattern` (Python regex, case-insensitive), `score`, `forms` (`normalized`, `no_comments`, `compact`) and `enabled`. Category thresholds are set in `categories`. The running firewall reloads the file within `rules_reload_seconds`, so no restart is needed. The dashboard's rule switches edit this file. An invalid file or regex is refused at start-up with a clear error message; while running, it is ignored and the previous rules stay active (the error is shown on the dashboard).

---

## 10. Known limitations (please state these in the report)

**Detection (regex signatures)**
- Signatures only recognise patterns someone has already written down. New or carefully obfuscated payloads can get through (see the missed attacks). A regex has no understanding of SQL or HTML grammar. Grammar-aware tools (e.g. libinjection) or ML-based anomaly detection do better.
- There is a trade-off between missed attacks and false positives. The tricky-benign dataset produced 0 false positives, but a site where users legitimately post code (a programming forum, for example) would need per-endpoint exceptions, which are not implemented.
- The firewall cannot see the context the backend uses a value in (SQL string vs. number, HTML attribute vs. text). It is **defence in depth, not a replacement** for parameterised queries and output encoding. The demo backend uses both.
- Only SQLi, XSS and encoding evasion are covered. Path traversal, command injection, SSRF and XXE are not, and there is no rate limiting or bot protection.
- Binary bodies and uploaded file contents are not inspected by default. Bodies over 1 MB are refused (413).

**HTTP request smuggling**
- The proxy rejects the ambiguous framing used by the known CL.TE, TE.CL and TE.TE techniques, and uses one request per connection on both sides. This blocks the classic attacks *through this proxy*, and the 15 evaluation cases plus the tests show it. It is **not** a proof of complete protection. Differences in how other servers interpret obscure parts of HTTP/1.1 could still exist, and HTTP/2 downgrade smuggling is out of scope (the proxy only speaks HTTP/1.x).
- Identical duplicate `Content-Length` headers are rejected too. This is stricter than RFC 9112 requires, and safer.

**Proxy / deployment**
- The proxy only handles plain HTTP: it does not terminate TLS, so HSTS is not added. A real deployment would put it behind TLS or add `ssl` support.
- There is no connection keep-alive or pooling. That is simple and safe, but every request pays the TCP connection setup cost.
- Threads are created per connection. This is fine for a demo; it is not built for thousands of simultaneous clients, and slow-loris clients are limited only by the 15 s timeout.
- WebSockets and `Upgrade` are not supported.
- The Flask development server is used as the backend, which is fine for local testing only.
**Dashboard**
- The totals cover everything in the current `audit.log`, read when the dashboard starts, plus everything logged afterwards. Older rotated files (`audit.log.2` …) are not counted.
- There is no login. The dashboard is protected only by being reachable from your own PC (127.0.0.1). Anyone using your PC can switch rules off.
- On Windows, if the dashboard happens to be reading `audit.log` at the moment the firewall rotates it (every 5 MB), the rename is refused. Logging continues in the same file and rotation is retried; no records are lost.

**Platform**
- Tested on Linux with Python 3.13 during development. The code uses only portable standard-library calls, but run `python -m pytest` on your Windows machine to confirm. On Windows, a connection to a closed local port takes about 2 s to fail, so the "backend unavailable" test is slower there.

---

## 11. Troubleshooting

| Problem | Fix |
|---|---|
| Dashboard says "Firewall offline" | The firewall is not running, or runs on another port. Start `python main.py` (the dashboard still shows the existing log). |
| `start_all.py` says a part "did not start" | Open the matching `logs\*_console.log`. Usually a port (8000/8080/9090) is in use; close the other program or change the port in `config\config.json`. |
| `Cannot listen on 127.0.0.1:8080` | Another program uses the port. Find it with `netstat -ano \| findstr :8080` or run `python main.py --port 8081`. |
| Browser shows 502 Bad Gateway | The backend is not running. Start `python backend\app.py`. |
| Backend shows "only accepts requests that come through the Application Firewall" | You opened port 8000. Use 8080. |
| `ModuleNotFoundError: flask` | Activate the venv (`venv\Scripts\activate`) and install the requirements. |
| Tests fail with proxy errors on a company network | `HTTP_PROXY` environment variables are set. The tests ignore them; for curl use `--noproxy "*"`. |

---

## 12. Mapping to the project phases

| Phase / objective | Implementation |
|---|---|
| **Proposal** – reverse proxy between client and web app | `proxy/server.py`, `proxy/forwarding.py`, ports 8080 → 8000, backend proxy-only enforcement |
| **Proposal** – inspect, block malicious, forward legitimate | `security/detection.py`, 403 block page, `config/rules.json` |
| **Proposal** – logging and evaluation | `logging_system/audit_logger.py`, `proxy/metrics.py`, `evaluation/run_evaluation.py` |
| **Literature review** – signature-based detection vs. evasion | Scored regex rules + `canonicalization.py` (multi-layer decoding, Unicode, comments) |
| **Literature review** – HTTP request smuggling (CL.TE / TE.CL / TE.TE) | `proxy/parser.py::validate_framing`, one-request-per-connection design |
| **Literature review** – information disclosure / security headers | `security/headers.py` |
| **Literature review** – false positives as the main practical WAF problem | Scoring thresholds, monitor mode, tricky-benign dataset, FP rate in the report |
| **Literature review** – Improvement 4: asynchronous JSON audit logger | `logging_system/audit_logger.py` (queue + background writer, drop counter) |
| **Literature review** – cookie flags / security headers (Paper 12) | `security/headers.py` cookie hardening, `X-XSS-Protection` |
| **Proposal** – monitoring and evaluation | `dashboard/` (live monitoring), `evaluation/benchmark.py` (direct vs. proxied latency and throughput) |
