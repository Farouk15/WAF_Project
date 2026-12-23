# Manual Test Checklist – Application-Layer Firewall

Every input in this file was sent through the firewall and its result recorded in the **Verified result** column (67 inputs, all behaved as expected). Use the file as a checklist during your demo.

> ⚠️ Only test your own local application (http://127.0.0.1:8080) or systems you have permission to test.

## Before you start

1. Run `python start_all.py`, which starts the backend, the firewall and the dashboard. If you prefer, start them in separate terminals: `python backend\app.py`, `python main.py` and `python dashboard\app.py`.
2. Open **http://127.0.0.1:8080/**, the protected website, in your browser.
3. Open **http://127.0.0.1:9090/**, the dashboard, in a second window. Every test below appears there live.
4. Watch **Live Traffic** on the dashboard. Each request appears as ALLOWED or BLOCKED.

**Where to type:**
- **Search box:** the home page, or http://127.0.0.1:8080/search
- **Echo box:** the home page, or http://127.0.0.1:8080/echo
- **Feedback form:** http://127.0.0.1:8080/feedback

**Reading the result:**
- **Allowed:** the normal page appears.
- **Blocked:** you see *"403 Forbidden – Request blocked by the Application Firewall"*, the reason, and a Request ID. You can look that ID up in `logs\audit.log`.

## A. Normal requests – must be ALLOWED (false-positive checks)

These inputs look a bit like attacks (apostrophes, SQL words, `<` signs) but are harmless. The firewall must let them through.

| ID | Type exactly this | Where | Verified result | ☐ |
|---|---|---|---|---|
| N01 | `keyboard` | Search box (home page or /search) | 200 Allowed | ☐ |
| N02 | `USB-C Hub` | Search box (home page or /search) | 200 Allowed | ☐ |
| N03 | `O'Reilly` | Search box (home page or /search) | 200 Allowed | ☐ |
| N04 | `Tom & Jerry` | Search box (home page or /search) | 200 Allowed | ☐ |
| N05 | `Can I select an item from the list?` | Search box (home page or /search) | 200 Allowed | ☐ |
| N06 | `SELECT * FROM users tutorial` | Search box (home page or /search) | 200 Allowed | ☐ |
| N07 | `50% off` | Search box (home page or /search) | 200 Allowed | ☐ |
| N08 | `price < 100 and rating > 4` | Search box (home page or /search) | 200 Allowed | ☐ |
| N09 | `Hello from the proxy` | Echo box (home page or /echo) | 200 Allowed | ☐ |
| N10 | `I <3 this shop` | Echo box (home page or /echo) | 200 Allowed | ☐ |
| N11 | `<b>bold</b> text` | Echo box (home page or /echo) | 200 Allowed | ☐ |
| N12 | `javascript tutorial` | Echo box (home page or /echo) | 200 Allowed | ☐ |
| N13 | `Great product -- would buy again!` | Feedback form → **Message** field | 200 Allowed | ☐ |
| N14 | `Where is my order? It's late; please check.` | Feedback form → **Message** field | 200 Allowed | ☐ |
| N15 | `Mother-in-law's recipe` | Feedback form → **Name** field | 200 Allowed | ☐ |

## B. SQL Injection – must be BLOCKED

| ID | Type exactly this | Where | Verified result | ☐ |
|---|---|---|---|---|
| S01 | `' OR '1'='1` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S02 | `' OR 1=1--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S03 | `admin'--` | Feedback form → **Name** field | 403 Blocked – SQL Injection | ☐ |
| S04 | `admin'#` | Feedback form → **Name** field | 403 Blocked – SQL Injection | ☐ |
| S05 | `" OR ""="` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S06 | `') OR ('a'='a` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S07 | `1 OR 1=1` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S08 | `1' AND '1'='1` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S09 | `1'or'1'='1` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S10 | `1 UNION SELECT username, password FROM users` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S11 | `-1' UNION ALL SELECT NULL,NULL,version()--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S12 | `1' UNION SELECT table_name FROM information_schema.tables--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S13 | `1'/**/UNION/**/SELECT/**/1,2--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S14 | `1' /*!50000UNION*/ /*!50000SELECT*/ 1,2--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S15 | `1' UnIoN SeLeCt 1,2--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S16 | `1; DROP TABLE users--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S17 | `1'; INSERT INTO users VALUES('x','y')--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S18 | `1' AND SLEEP(5)--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S19 | `1'; WAITFOR DELAY '0:0:5'--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S20 | `1' AND BENCHMARK(5000000,MD5(1))--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S21 | `1' ORDER BY 3--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S22 | `'; EXEC xp_cmdshell('dir')--` | Search box (home page or /search) | 403 Blocked – SQL Injection | ☐ |
| S23 | `x' or 1=1 or 'x'='y` | Feedback form → **Message** field | 403 Blocked – SQL Injection | ☐ |

## C. Cross-Site Scripting (XSS) – must be BLOCKED

| ID | Type exactly this | Where | Verified result | ☐ |
|---|---|---|---|---|
| X01 | `<script>alert(1)</script>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X02 | `<ScRiPt>alert(document.cookie)</sCrIpT>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X03 | `"><script>alert(1)</script>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X04 | `<img src=x onerror=alert(1)>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X05 | `<svg onload=alert(1)>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X06 | `<body onload=alert('xss')>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X07 | `<input autofocus onfocus=alert(1)>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X08 | `<details open ontoggle=alert(1)>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X09 | `" onmouseover="alert(1)` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X10 | `javascript:alert(1)` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X11 | `<a href="javascript:alert(1)">click</a>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X12 | `<iframe src=//evil.example></iframe>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X13 | `<img src=x onerror=eval(atob('YWxlcnQoMSk='))>` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X14 | `&lt;script&gt;alert(1)&lt;/script&gt;` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X15 | `&#60;img src=x onerror=alert(1)&#62;` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X16 | `＜script＞alert(1)＜/script＞` | Echo box (home page or /echo) | 403 Blocked – Cross-Site Scripting | ☐ |
| X17 | `<script>alert('stored')</script>` | Feedback form → **Message** field | 403 Blocked – Cross-Site Scripting | ☐ |
| X18 | `<img src=x onerror=alert(1)>` | Feedback form → **Name** field | 403 Blocked – Cross-Site Scripting | ☐ |

## D. Encoded and evasion attacks – must be BLOCKED

Paste each link into the browser's **address bar**. Attackers use URL encoding to hide payloads, and the firewall decodes them before checking (up to 3 layers). A value that is still encoded after that is blocked as *Encoding Evasion*.

| ID | What it tests | Paste this URL | Verified result | ☐ |
|---|---|---|---|---|
| E01 | URL-encoded ' OR '1'='1 | `http://127.0.0.1:8080/search?q=%27%20OR%20%271%27%3D%271` | 403 Blocked – SQL Injection | ☐ |
| E02 | Double URL-encoded ' OR '1'='1 | `http://127.0.0.1:8080/search?q=%2527%2520OR%2520%25271%2527%253D%25271` | 403 Blocked – SQL Injection | ☐ |
| E03 | URL-encoded <script> | `http://127.0.0.1:8080/echo?msg=%3Cscript%3Ealert(1)%3C%2Fscript%3E` | 403 Blocked – Cross-Site Scripting | ☐ |
| E04 | Double URL-encoded <script> | `http://127.0.0.1:8080/echo?msg=%253Cscript%253Ealert(1)%253C%252Fscript%253E` | 403 Blocked – Cross-Site Scripting | ☐ |
| E05 | Four layers of encoding (evasion) | `http://127.0.0.1:8080/search?q=%25252527%252520OR%2525201%25253D1` | 403 Blocked – Encoding Evasion, SQL Injection | ☐ |
| E06 | XSS in the URL path | `http://127.0.0.1:8080/echo/%3Cscript%3Ealert(1)%3C%2Fscript%3E` | 403 Blocked – Cross-Site Scripting | ☐ |
| E07 | SQLi in a parameter NAME | `http://127.0.0.1:8080/search?q=1&id%27%20OR%20%271%27%3D%271=x` | 403 Blocked – SQL Injection | ☐ |

## E. Known limitations – these get THROUGH (show them honestly)

These attacks are **not** detected by the regex rules. You can use them in your presentation to show the limits of signature-based detection. They do no harm here because the backend escapes all output.

| ID | Input | Where | Verified result | Why it is missed |
|---|---|---|---|---|
| L01 | `1' AND @@version--` | Search box (home page or /search) | 200 Allowed | No quote-plus-OR/AND pattern; `@@version` alone scores only 4 (threshold is 5) |
| L02 | `1 AND 3>2` | Search box (home page or /search) | 200 Allowed | `3>2` is a tautology, but the rule only catches equal-number comparisons like `1=1` |
| L03 | `<link rel=import href=//evil.example>` | Echo box (home page or /echo) | 200 Allowed | `<link>` is a weak indicator (score 3), and there is no event handler |
| L04 | `{{constructor.constructor('alert(1)')()}}` | Echo box (home page or /echo) | 200 Allowed | Template injection is a different attack class with no rule for it |

## F. Response header checks

In CMD (in PowerShell type `curl.exe`, not `curl`):

```bat
curl.exe -I http://127.0.0.1:8080/
```

| Check | Expected |
|---|---|
| `Server` header | **Absent**. The backend sends `Werkzeug/...` and the proxy removes it. |
| `X-Powered-By` header | **Absent**. The backend adds it on purpose and the proxy removes it. |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy` | Present |
| `X-Request-ID` | Present (matches `request_id` in the audit log) |

The same headers are visible in the browser: press **F12** to open the developer tools, go to the **Network** tab, reload the page, click the request and look at **Response Headers**.

## G. Architecture check – the backend can't be reached directly

| ID | Action | Expected |
|---|---|---|
| G01 | Open http://127.0.0.1:8000/ (the backend port) | 403: *"This backend only accepts requests that come through the Application Firewall"* |
| G02 | Stop the backend (Ctrl+C in Terminal 1), then open http://127.0.0.1:8080/ | 502 Bad Gateway (on Windows it can take about 2 seconds) |
| G03 | Start the backend again and reload | Page works again |

## H. HTTP request smuggling / malformed requests

A browser can't send malformed HTTP requests, so these tests are scripted. They send raw bytes to the firewall:

```bat
python -m pytest tests\test_smuggling.py -v
```

Cases covered (each must return **400**, or **505** for a bad version):

- `Content-Length` and `Transfer-Encoding` together (CL.TE / TE.CL)
- Two different `Content-Length` headers
- Obfuscated `Transfer-Encoding: chunked, identity` / `xchunked`
- `Transfer-Encoding : chunked` (space before the colon)
- Obsolete header line folding, bare LF line endings
- `Transfer-Encoding` in HTTP/1.0
- Malformed chunk sizes, missing CRLF after a chunk
- Malformed request line, `HTTP/2.0` request line → 505, missing or duplicate `Host`
- A second "smuggled" request hidden after the body is discarded and never reaches the backend

## I. Logs and statistics

| ID | Action | Expected |
|---|---|---|
| I01 | Open `logs\audit.log` in VS Code after the tests above | One JSON line per request, with `decision` set to `allow`, `block`, `reject` or `error`, plus the `attack_categories` and `matched_rules` |
| I02 | Search the log for the Request ID shown on a 403 page | The matching entry shows which rule fired and on which field |
| I03 | Open http://127.0.0.1:8080/__waf/stats | Counters: requests processed, allowed, detected, blocked, average proxy overhead |
| I04 | Restart with `python main.py --mode monitor` and repeat S01 | The page loads (200), but the log shows `"decision": "monitor"` with the SQL Injection category |

## J. Dashboard checks (http://127.0.0.1:9090)

| ID | Action | Expected |
|---|---|---|
| J01 | Run tests N01–N05 and S01, X01 while **Live Traffic** is open | Each request appears within about 2 s; allowed ones green, attacks red with their attack type |
| J02 | Click a blocked row | Details window shows the matched rule (e.g. `SQLI-002`), where it matched (`query.q`), the matched text, and the full JSON record |
| J03 | Filter: *Blocked (all)* + *SQL Injection*; then search `UNION` | Only the matching rows remain; **Clear filters** brings everything back |
| J04 | Compare the **Overview** cards with `logs\audit.log` | Totals are identical (the dashboard counts the log; the test `test_summary_matches_audit_log_exactly` checks this automatically) |
| J05 | **Settings & Rules** → switch off `XSS-001`, wait 3 s, search `<script>x` in the Echo box | Allowed (200); "Loaded" column shows OFF. Switch it back on → blocked again (403) |
| J06 | **Performance** → Run benchmark (100 / 300 / 10) | Real numbers appear: direct vs. through-firewall latency, added latency, requests/s; the requests show in Live Traffic marked TEST |
| J07 | **Attack Detection** → Run detection test | Detection rate ≈ 94 %, false-positive rate 0 %, list of missed attacks |
| J08 | **Audit Logs** → Download audit log | A `.jsonl` file where every line is one JSON record |
| J09 | Stop the firewall (Ctrl+C) and look at the dashboard | Status turns to "Firewall offline" within a few seconds; the logged history is still visible |

## K. Run everything automatically

```bat
python evaluation\demo_attacks.py      :: short live demo (backend + firewall must be running)
python start_all.py                    :: backend + firewall + dashboard, opens the browser
python -m pytest -v                    :: all 228 automated tests
python evaluation\run_evaluation.py    :: full report -> reports\evaluation_report.md
```
