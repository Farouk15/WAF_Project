# Evaluation Report - Application-Layer Firewall and Reverse HTTP Proxy

Generated: 2026-12-22 15:52:36  
Machine: Linux-6.18.44-fc-v4990-x86_64-with-glibc2.39, Python 3.13.18  
Firewall mode: block, active rules: 30

All figures below were measured during this run of `evaluation/run_evaluation.py`.

## 1. Detection effectiveness

Dataset: `evaluation/dataset.json` - 87 malicious payloads and 63 benign inputs, spread over query string, form body and JSON body.

| Metric | Value |
|---|---|
| Detection rate (malicious requests blocked) | **94.2%** (82/87) |
| False positive rate (benign requests blocked) | **0.0%** (0/63) |
| Precision | 100.0% |
| Accuracy | 96.7% |
| True positives / false negatives | 82 / 5 |
| False positives / true negatives | 0 / 63 |

| Category | Payloads | Blocked | Detection rate |
|---|---|---|---|
| Cross-Site Scripting | 42 | 40 | 95.2% |
| SQL Injection | 45 | 42 | 93.3% |

**Missed attacks (false negatives)** - shown honestly; these illustrate the limits of regex signatures:

- [SQL Injection, json] `1' AND @@version--`
- [SQL Injection, json] `1'-'`
- [SQL Injection, json] `1 AND 3>2`
- [Cross-Site Scripting, query] `<link rel=import href=//evil.example>`
- [Cross-Site Scripting, form] `{{constructor.constructor('alert(1)')()}}`

No benign input in the dataset was blocked.

## 2. HTTP framing / request smuggling checks

15 of 15 cases behaved as expected.

| Case | Expected | Got | Result |
|---|---|---|---|
| CL + TE together (CL.TE / TE.CL) | 400 | 400 | PASS |
| Two different Content-Length | 400 | 400 | PASS |
| Obfuscated TE 'chunked, identity' | 400 | 400 | PASS |
| TE with space before colon | 400 | 400 | PASS |
| Duplicate Transfer-Encoding | 400 | 400 | PASS |
| Invalid Content-Length '+5' | 400 | 400 | PASS |
| Obsolete line folding | 400 | 400 | PASS |
| Bare LF line ending | 400 | 400 | PASS |
| TE in HTTP/1.0 | 400 | 400 | PASS |
| Malformed chunk size | 400 | 400 | PASS |
| Malformed request line | 400 | 400 | PASS |
| Missing Host (HTTP/1.1) | 400 | 400 | PASS |
| Duplicate Host | 400 | 400 | PASS |
| Unsupported HTTP version | 505 | 505 | PASS |
| Valid chunked request (must PASS) | 200 | 200 | PASS |

## 3. Performance

Sequential requests, 200 of each kind, interleaved (`GET /search?q=mouse`).

| Path | Mean (ms) | Median (ms) | 95th pct (ms) | 99th pct (ms) | Min (ms) | Max (ms) |
|---|---|---|---|---|---|---|
| Direct to backend (baseline) | 1.474 | 1.497 | 1.699 | 1.875 | 1.124 | 1.932 |
| Through the firewall | 2.256 | 2.268 | 2.669 | 2.861 | 1.702 | 4.611 |
| Attack blocked by the firewall | 1.414 | 1.419 | 1.727 | 1.899 | 0.981 | 1.962 |

- **Proxy-added latency:** 0.782 ms mean, 0.771 ms median (through-proxy minus direct).
- **Proxy-internal overhead** (measured inside the proxy, excluding backend time): 0.754 ms average.

**Throughput** (400 requests per run, 10 concurrent clients):

| Path | Requests/s | Duration (s) | Successful | Failed |
|---|---|---|---|---|
| Direct to backend | 958.5 | 0.417 | 400 | 0 |
| Through the firewall | **683.4** | 0.585 | 400 | 0 |

Throughput reduction caused by the firewall: 28.7 %.

## 4. Firewall counters (from `/__waf/stats` after the run)

| Counter | Value |
|---|---|
| requests_processed | 986 |
| allowed | 690 |
| malicious_detected | 282 |
| malicious_blocked | 282 |
| rejected_protocol_violations | 14 |
| backend_errors | 0 |
| avg_total_handling_ms | 3.489 |
| avg_backend_time_ms | 4.063 |
| detections_by_category | {'SQL Injection': 242, 'Cross-Site Scripting': 40, 'HTTP Request Smuggling': 11, 'Protocol Violation': 3} |

Audit log `logs/evaluation_audit.log`: 986 JSON records (allow: 690, block: 282, reject: 14).

## 5. Interpretation and threats to validity

- The dataset was written by the project author with knowledge of the rules, so the detection rate is optimistic. Real attackers adapt payloads to bypass signatures (see the missed attacks above).
- Benign samples were chosen to be *tricky* (apostrophes, SQL words in English, `<` characters), but real application traffic would be needed for a trustworthy false-positive rate.
- Latency is measured on localhost with the Flask development server; absolute numbers depend on the machine. The proxy opens a new backend connection per request (no connection pooling), which is simple and safe but adds connection-setup time.
- In block mode, *detected* and *blocked* are the same number; run the firewall with `--mode monitor` to detect and log without blocking.
