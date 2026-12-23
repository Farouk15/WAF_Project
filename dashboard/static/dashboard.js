/* WAF Console - dashboard logic.
   SECURITY: the audit log contains attacker-controlled strings (XSS payloads!).
   Every value is inserted with textContent / DOM APIs - innerHTML is never used. */
(function () {
  "use strict";

  const POLL_MS = Number(document.body.dataset.poll) || 2000;
  const jsWarning = document.getElementById("js-warning");
  if (jsWarning) jsWarning.remove();                      // the script is running
  const $ = (id) => document.getElementById(id);
  const CAT_NAMES = { sqli: "SQL Injection", xss: "Cross-Site Scripting", smuggling: "Request Smuggling",
    protocol: "Malformed request", evasion: "Encoding evasion", policy: "Policy", other: "Other" };
  const CAT_COLORS = { sqli: "#fb7185", xss: "#f59e0b", smuggling: "#a78bfa", protocol: "#fdba74",
    evasion: "#f472b6", policy: "#94a3b8" };
  const NAME_TO_KEY = { "SQL Injection": "sqli", "Cross-Site Scripting": "xss", "HTTP Request Smuggling": "smuggling",
    "Protocol Violation": "protocol", "Encoding Evasion": "evasion", "Policy": "policy" };
  const toKeys = (names) => (names || []).map(c => NAME_TO_KEY[c] || "other");
  const RESULT_LABEL = { malicious: "Malicious", clean: "Clean", protocol_violation: "Protocol violation",
    policy_violation: "Policy violation", not_inspected: "Not inspected" };
  const DECISION_LABEL = { allow: "ALLOWED", block: "BLOCKED", reject: "REJECTED", monitor: "DETECTED", error: "ERROR" };
  const PAGES = {
    overview: ["Overview", "Real-time view of the firewall's decisions"],
    traffic: ["Live Traffic", "Every request handled by the firewall, newest first"],
    attacks: ["Attack Detection", "SQL injection, XSS, smuggling and malformed requests"],
    performance: ["Performance", "Measured latency and throughput"],
    logs: ["Audit Logs", "JSON audit log viewer"],
    settings: ["Settings & Rules", "Firewall status, configuration and detection rules"],
  };

  /* ------------------------------------------------------------ helpers */
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function td(content, cls) {
    const c = el("td", cls);
    if (content instanceof Node) c.appendChild(content); else c.textContent = content == null ? "" : String(content);
    return c;
  }
  async function api(path, options) {
    const opts = Object.assign({ headers: {} }, options || {});
    if (opts.json !== undefined) {
      opts.method = opts.method || "POST";
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.json);
      delete opts.json;
    }
    const r = await fetch(path, opts);
    let data = null;
    try { data = await r.json(); } catch (e) { /* non-JSON */ }
    if (!r.ok) throw new Error((data && data.error) || ("HTTP " + r.status));
    return data;
  }
  let toastTimer = null;
  function toast(msg, isErr) {
    const t = $("toast");
    t.textContent = msg;
    t.className = "toast" + (isErr ? " err" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), 4000);
  }
  function fmtTime(iso, withDate) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (isNaN(d)) return iso;
    const t = d.toTimeString().slice(0, 8) + "." + String(d.getMilliseconds()).padStart(3, "0");
    return withDate ? d.toISOString().slice(0, 10) + " " + t : t;
  }
  function fmtEpoch(sec) { return sec ? new Date(sec * 1000).toLocaleString() : "-"; }
  function fmtMs(v, digits) { return v == null ? "-" : Number(v).toFixed(digits == null ? 2 : digits) + " ms"; }
  function fmtNum(v) { return v == null ? "-" : Number(v).toLocaleString(); }
  function pct(v) { return v == null ? "-" : (v * 100).toFixed(1) + "%"; }
  function qs(params) {
    const p = new URLSearchParams();
    for (const k in params) if (params[k] !== "" && params[k] != null) p.set(k, params[k]);
    return p.toString();
  }
  function decisionBadge(d) {
    return el("span", "badge " + (d || "error"), DECISION_LABEL[d] || (d || "-").toUpperCase());
  }
  function categoryTags(keys) {
    const wrap = el("span");
    if (!keys || !keys.length) { wrap.appendChild(el("span", "tag none", "-")); return wrap; }
    keys.forEach((k, i) => {
      if (i) wrap.appendChild(document.createTextNode(" "));
      wrap.appendChild(el("span", "tag " + k, CAT_NAMES[k] || k));
    });
    return wrap;
  }
  function statusCode(s) {
    const c = el("span", "status-code s" + String(s || "").charAt(0), s == null ? "-" : s);
    return c;
  }
  function urlCell(item) {
    const c = el("td", "mono url");
    c.title = item.url || "";
    if (item.test_traffic) { const m = el("span", "test-mark", "TEST"); m.title = "Sent by the built-in benchmark / detection test"; c.appendChild(m); }
    c.appendChild(document.createTextNode(item.url || "(unparseable request)"));
    return c;
  }
  function kv(dl, pairs) {
    clear(dl);
    pairs.forEach(([k, v]) => {
      dl.appendChild(el("dt", null, k));
      const dd = el("dd");
      if (v instanceof Node) dd.appendChild(v); else dd.textContent = v == null || v === "" ? "-" : String(v);
      dl.appendChild(dd);
    });
  }
  function setDot(dot, state) { dot.className = "dot " + state; }

  /* ------------------------------------------------------------ routing */
  let page = "overview";
  function show(name) {
    if (!PAGES[name]) name = "overview";
    page = name;
    document.querySelectorAll("section[data-section]").forEach(s => s.classList.toggle("hidden", s.dataset.section !== name));
    document.querySelectorAll("#nav a").forEach(a => a.classList.toggle("active", a.dataset.page === name));
    $("page-title").textContent = PAGES[name][0];
    $("page-sub").textContent = PAGES[name][1];
    refreshPage(true);
  }
  window.addEventListener("hashchange", () => show(location.hash.slice(1)));

  /* ------------------------------------------------------------ status */
  let lastStatus = null;
  async function refreshStatus() {
    try {
      const s = await api("/api/status");
      lastStatus = s;
      const fw = s.firewall, be = s.backend;
      setDot($("pill-proxy-dot"), fw.online ? "on" : "off");
      $("pill-proxy").textContent = fw.online ? "Firewall online" : "Firewall offline";
      setDot($("pill-backend-dot"), be.online ? "on" : "off");
      $("pill-backend").textContent = be.online ? "Backend online" : "Backend offline";
      const mode = (fw.online ? fw.mode : s.config.mode) || "-";
      $("pill-mode").textContent = "Mode: " + mode.toUpperCase();
      $("foot-proxy").textContent = fw.online ? "online" : "offline";
      $("foot-backend").textContent = be.online ? "online" : "offline";
      const card = $("c-status-card");
      card.className = "card " + (fw.online ? "green" : "red");
      $("c-status").textContent = fw.online ? (mode === "block" ? "Protecting" : "Monitoring") : "Offline";
      $("c-status-hint").textContent = fw.online
        ? (fw.listen + " -> " + fw.backend + (be.online ? "" : " (backend DOWN)"))
        : "Start it with: python main.py";
      $("tr-site-link").href = s.config.proxy_url + "/";
      if (page === "settings") renderSettingsStatus(s);
    } catch (e) {
      setDot($("pill-proxy-dot"), "warn");
      $("pill-proxy").textContent = "Dashboard API error";
    }
  }

  /* ------------------------------------------------------------ overview */
  let lastSummary = null;
  async function refreshSummary() {
    const data = await api("/api/summary");
    lastSummary = data;
    const s = data.summary;
    $("c-total").textContent = fmtNum(s.total);
    $("c-allowed").textContent = fmtNum(s.allowed);
    $("c-blocked").textContent = fmtNum(s.denied);
    $("c-blocked-hint").textContent = fmtNum(s.blocked) + " attacks (403) + " + fmtNum(s.rejected) + " rejected (4xx)";
    $("c-sqli").textContent = fmtNum(s.sqli);
    $("c-xss").textContent = fmtNum(s.xss);
    $("c-other").textContent = fmtNum(s.other_suspicious);
    $("c-total-hint").textContent = s.errors ? fmtNum(s.errors) + " backend errors" : "in audit log";
    $("c-allowed-hint").textContent = s.monitored ? fmtNum(s.monitored) + " more detected in monitor mode" : "forwarded to backend";
    const t = s.test_traffic || {};
    const note = $("test-note");
    if (t.total) {
      note.textContent = "Includes " + fmtNum(t.total) + " requests sent by the built-in benchmark / detection test (" +
        fmtNum(t.sqli || 0) + " SQLi, " + fmtNum(t.xss || 0) + " XSS). Filter them out in Live Traffic with \"Real traffic only\".";
      note.classList.remove("hidden");
    } else note.classList.add("hidden");
    const attacks = s.sqli + s.xss + s.other_suspicious;
    const navc = $("nav-attacks");
    navc.textContent = fmtNum(attacks);
    navc.classList.toggle("hidden", !attacks);
    $("foot-updated").textContent = new Date().toTimeString().slice(0, 8);
    $("rps-now").textContent = data.rps_10s + " req/s (last 10 s)";

    if (page === "overview") {
      Charts.stackedBars($("chart-timeline"), data.timeline, ["allowed", "blocked", "other"], ["#22c55e", "#ef4444", "#f59e0b"]);
      const cats = ["sqli", "xss", "smuggling", "protocol", "evasion", "policy"].map(k => ({
        label: CAT_NAMES[k], value: s[k] || 0, color: CAT_COLORS[k] }));
      Charts.hbars($("ov-categories"), cats);
      if (s.invalid_lines) $("ov-categories").appendChild(el("p", "note warn", s.invalid_lines + " invalid (non-JSON) log lines found"));
    }
    if (page === "performance") {
      const b = data.timeline.map(x => ({ t: x.t, total: x.allowed + x.blocked + x.other }));
      Charts.stackedBars($("chart-rps"), b, ["total"], ["#3b82f6"]);
    }
    if (page === "logs") {
      $("lg-file").textContent = "File: " + s.log_file + "  |  " + fmtNum(s.log_size_bytes) + " bytes  |  " +
        fmtNum(s.total) + " records read  |  invalid JSON lines: " + s.invalid_lines;
    }
  }

  async function refreshOverviewRecent() {
    const a = await api("/api/attacks");
    const body = $("ov-recent");
    clear(body);
    const items = a.recent_blocked.slice(0, 6);
    if (!items.length) { const tr = el("tr"); const c = td("No attacks detected yet.", "muted"); c.colSpan = 6; tr.appendChild(c); body.appendChild(tr); return; }
    items.forEach(it => {
      const tr = el("tr", "clickable");
      tr.append(td(fmtTime(it.time), "mono"), td(it.method || "-"), urlCell(it), td(categoryTags(it.category_keys)),
        td(decisionBadge(it.decision)), td(statusCode(it.status)));
      tr.addEventListener("click", () => openRecord(it.id));
      body.appendChild(tr);
    });
  }

  /* ------------------------------------------------------------ live traffic */
  const traffic = { lastSeq: 0, paused: false, rows: 0 };
  function trafficFilters() {
    return { q: $("tr-q").value.trim(), decision: $("tr-decision").value, category: $("tr-category").value, source: $("tr-source").value };
  }
  function trafficRow(it, flash) {
    const tr = el("tr", "clickable" + (flash ? " flash" : ""));
    tr.append(td(fmtTime(it.time), "mono"), td(it.client_ip || "-", "mono"), td(it.method || "-"), urlCell(it),
      td(categoryTags(it.category_keys)), td(decisionBadge(it.decision)), td(statusCode(it.status)),
      td(it.latency_ms == null ? "-" : Number(it.latency_ms).toFixed(1) + " ms", "num mono"));
    tr.addEventListener("click", () => openRecord(it.id));
    return tr;
  }
  async function refreshTraffic(full) {
    if (traffic.paused && !full) return;
    const f = trafficFilters();
    const body = $("tr-body");
    if (full) {
      const d = await api("/api/traffic?" + qs(Object.assign({ limit: 200 }, f)));
      clear(body);
      d.items.forEach(it => body.appendChild(trafficRow(it, false)));
      traffic.lastSeq = d.last_seq;
      traffic.rows = d.items.length;
      $("tr-count").textContent = fmtNum(d.total_matching) + " matching (showing newest " + d.items.length + ")";
    } else {
      const d = await api("/api/traffic?" + qs(Object.assign({ limit: 200, after: traffic.lastSeq }, f)));
      traffic.lastSeq = d.last_seq;
      for (let i = d.items.length - 1; i >= 0; i--) body.insertBefore(trafficRow(d.items[i], true), body.firstChild);
      while (body.children.length > 300) body.removeChild(body.lastChild);
      traffic.rows = body.children.length;
      if (d.items.length) $("tr-count").textContent = "showing newest " + traffic.rows + " - live";
    }
    $("tr-empty").classList.toggle("hidden", body.children.length > 0);
  }
  let searchTimer = null;
  function onTrafficFilter() { clearTimeout(searchTimer); searchTimer = setTimeout(() => refreshTraffic(true).catch(showErr), 250); }
  ["tr-decision", "tr-category", "tr-source"].forEach(id => $(id).addEventListener("change", onTrafficFilter));
  $("tr-q").addEventListener("input", onTrafficFilter);
  $("tr-pause").addEventListener("click", () => {
    traffic.paused = !traffic.paused;
    $("tr-pause").textContent = traffic.paused ? "Resume" : "Pause";
    if (!traffic.paused) refreshTraffic(true).catch(showErr);
  });
  $("tr-clear").addEventListener("click", () => { clearTrafficFilters(); refreshTraffic(true).catch(showErr); });
  function clearTrafficFilters() { $("tr-q").value = ""; $("tr-decision").value = ""; $("tr-category").value = ""; $("tr-source").value = ""; }

  /* ------------------------------------------------------------ record modal */
  async function openRecord(id) {
    if (!id) return;
    let rec;
    try { rec = await api("/api/record/" + encodeURIComponent(id)); } catch (e) { toast("Record not found (it may have been rotated out of memory)", true); return; }
    const body = $("modal-body");
    clear(body);
    $("modal-title").textContent = "Request " + id;
    const dl = el("dl", "kv");
    const det = rec.detection || {};
    kv(dl, [
      ["Time", fmtTime(rec.timestamp, true)], ["Client", (rec.client_ip || "-") + ":" + (rec.client_port || "")],
      ["Request", (rec.method || "-") + " " + (rec.url || "(unparseable)") + " " + (rec.http_version || "")],
      ["Decision", decisionBadge(rec.decision)], ["HTTP status", statusCode(rec.status)],
      ["Detection result", RESULT_LABEL[rec.detection_result] || rec.detection_result || (rec.detected ? "Malicious" : "Clean")],
      ["Attack type", categoryTags(toKeys(rec.attack_categories))],
      ["Category scores", det.scores ? JSON.stringify(det.scores) : "-"],
      ["Reason", rec.detail || "-"],
      ["Latency", fmtMs((rec.timing_ms || {}).total) + (rec.timing_ms && rec.timing_ms.backend != null ? "  (backend " + fmtMs(rec.timing_ms.backend) + ")" : "")],
      ["User-Agent", rec.user_agent || "-"],
      ["Headers removed", (rec.response_headers_removed || []).join(", ") || "-"],
    ]);
    body.appendChild(dl);
    const rules = det.matched_rules || [];
    if (rules.length) {
      body.appendChild(el("h3", null, "Matched rules"));
      const t = el("table"), th = el("thead"), hr = el("tr");
      ["Rule", "Category", "Score", "Where", "Matched text"].forEach(h => hr.appendChild(el("th", null, h)));
      th.appendChild(hr); t.appendChild(th);
      const tb = el("tbody");
      rules.forEach(m => { const tr = el("tr"); tr.append(td(m.rule_id, "mono"), td(m.category), td(m.score, "num"), td(m.location, "mono"), td(m.matched_text || "", "mono")); tb.appendChild(tr); });
      t.appendChild(tb); body.appendChild(t);
    }
    body.appendChild(el("h3", null, "Full JSON log record"));
    body.appendChild(el("pre", "json", JSON.stringify(rec, null, 2)));
    $("modal").classList.remove("hidden");
    $("modal-close").focus();
  }
  function closeModal() { $("modal").classList.add("hidden"); }
  $("modal-close").addEventListener("click", closeModal);
  $("modal").addEventListener("click", (e) => { if (e.target === $("modal")) closeModal(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

  /* ------------------------------------------------------------ attacks */
  async function refreshAttacks() {
    const a = await api("/api/attacks");
    ["sqli", "xss", "smuggling", "protocol", "evasion", "policy"].forEach(k => { $("a-" + k).textContent = fmtNum(a.by_category[k] || 0); });
    const rules = $("a-rules");
    if (!a.top_rules.length) { clear(rules); rules.appendChild(el("div", "empty", "No rules triggered yet.")); }
    else Charts.hbars(rules, a.top_rules.map(r => ({ label: r.id, title: r.description, value: r.hits, color: CAT_COLORS[r.category] || "#3b82f6" })));
    const body = $("a-recent"); clear(body);
    if (!a.recent_blocked.length) { const tr = el("tr"); const c = td("No attacks detected yet.", "muted"); c.colSpan = 7; tr.appendChild(c); body.appendChild(tr); }
    a.recent_blocked.forEach(it => {
      const tr = el("tr", "clickable");
      tr.append(td(fmtTime(it.time), "mono"), td(it.client_ip, "mono"), td(it.method || "-"), urlCell(it), td(categoryTags(it.category_keys)),
        td(it.rules.join(", "), "mono wrap"), td(decisionBadge(it.decision)));
      tr.addEventListener("click", () => openRecord(it.id));
      body.appendChild(tr);
    });
    const pb = $("a-protocol-list"); clear(pb);
    if (!a.recent_protocol.length) { const tr = el("tr"); const c = td("No malformed or smuggling requests yet. Run: python -m pytest tests\\test_smuggling.py", "muted"); c.colSpan = 6; tr.appendChild(c); pb.appendChild(tr); }
    a.recent_protocol.forEach(it => {
      const tr = el("tr", "clickable");
      tr.append(td(fmtTime(it.time), "mono"), td(it.client_ip, "mono"), td(((it.method || "") + " " + (it.url || "(unparseable)")).trim(), "mono url"),
        td(categoryTags(it.category_keys)), td(it.detail || "-", "wrap"), td(statusCode(it.status)));
      tr.addEventListener("click", () => openRecord(it.id));
      pb.appendChild(tr);
    });
  }

  /* ------------------------------------------------------------ jobs (benchmark + detection test) */
  let jobs = null;
  async function refreshJobs() {
    jobs = await api("/api/jobs");
    const cur = jobs.current;
    const running = cur && cur.status === "running";
    // detection
    const detRunning = running && cur.kind === "detection";
    $("det-run").disabled = running;
    $("det-progress").classList.toggle("hidden", !detRunning);
    if (detRunning) $("det-progress").firstElementChild.style.width = (cur.progress * 100) + "%";
    renderDetection(jobs.latest.detection, cur && cur.kind === "detection" && cur.status === "error" ? cur : null);
    // benchmark
    const bRunning = running && cur.kind === "benchmark";
    $("b-run").disabled = running;
    $("b-progress").classList.toggle("hidden", !bRunning);
    if (bRunning) {
      $("b-progress").firstElementChild.style.width = (cur.progress * 100) + "%";
      $("b-phase").textContent = "Running " + cur.phase + " measurement... " + Math.round(cur.progress * 100) + "%";
    } else if (cur && cur.kind === "benchmark" && cur.status === "error") {
      $("b-phase").textContent = "Benchmark failed: " + cur.error;
    } else $("b-phase").textContent = "";
    renderBenchmark(jobs.latest.benchmark);
    renderBenchHistory(jobs.history.benchmark);
    return running;
  }
  function renderDetection(job, failed) {
    const box = $("det-result"); clear(box);
    if (failed) box.appendChild(el("p", "note warn", "Last run failed: " + failed.error));
    if (!job || !job.result) { box.appendChild(el("div", "empty", "No detection test run yet.")); return; }
    const o = job.result.overall;
    const grid = el("div", "grid cols-2e");
    const c1 = el("div", "card green"); c1.append(el("div", "label", "Detection rate"), el("div", "value", pct(o.detection_rate)), el("div", "hint", o.true_positives + " / " + o.malicious + " attacks blocked"));
    const c2 = el("div", "card " + (o.false_positives ? "red" : "blue")); c2.append(el("div", "label", "False-positive rate"), el("div", "value", pct(o.false_positive_rate)), el("div", "hint", o.false_positives + " / " + o.benign + " benign inputs blocked"));
    grid.append(c1, c2); box.appendChild(grid);
    const per = el("div", "mt");
    Charts.hbars(per, Object.keys(job.result.per_category).map(k => ({ label: k, value: Math.round(job.result.per_category[k].detection_rate * 1000) / 10,
      color: k.startsWith("SQL") ? CAT_COLORS.sqli : CAT_COLORS.xss })), "%");
    box.appendChild(per);
    box.appendChild(el("p", "note", "Run at " + fmtEpoch(job.finished) + " - precision " + pct(o.precision) + ", accuracy " + pct(o.accuracy)));
    if (job.result.missed_attacks.length) {
      box.appendChild(el("p", "note", "Missed attacks (limits of regex signatures):"));
      const ul = el("ul", "mono note");
      job.result.missed_attacks.forEach(m => ul.appendChild(el("li", null, "[" + m.category + "] " + m.payload)));
      box.appendChild(ul);
    }
    if (job.result.false_positives.length) {
      box.appendChild(el("p", "note warn", "Benign inputs blocked:"));
      const ul = el("ul", "mono note");
      job.result.false_positives.forEach(m => ul.appendChild(el("li", null, m.payload + "  ->  " + m.reason)));
      box.appendChild(ul);
    }
  }
  $("det-run").addEventListener("click", async () => {
    try { await api("/api/jobs/detection", { json: {} }); toast("Detection test started"); refreshJobs(); }
    catch (e) { toast(e.message, true); }
  });

  function compareRows(container, title, rows, unit) {
    container.appendChild(el("h3", null, title));
    const max = Math.max(1, ...rows.map(r => r.value || 0));
    rows.forEach(r => {
      const row = el("div", "compare");
      const t2 = el("div", "track"); const fill = el("div", "fill");
      fill.style.width = (100 * (r.value || 0) / max) + "%"; fill.style.background = r.color;
      t2.appendChild(fill);
      row.append(el("div", null, r.label), t2, el("div", "v mono", r.value == null ? "-" : Number(r.value).toFixed(r.digits == null ? 2 : r.digits) + unit));
      container.appendChild(row);
    });
  }
  let renderedBenchId = null;
  function renderBenchmark(job) {
    const box = $("b-result");
    if (!job || !job.result) return;
    if (renderedBenchId === job.id) return;
    renderedBenchId = job.id;
    clear(box);
    const lat = job.result.latency, thr = job.result.throughput;
    const d = lat.direct_backend, p = lat.through_proxy, b = lat.blocked_by_proxy;
    const cards = el("div", "grid cards");
    const mk = (cls, label, value, hint) => { const c = el("div", "card " + cls); c.append(el("div", "label", label), el("div", "value sm", value), el("div", "hint", hint)); return c; };
    cards.append(
      mk("blue", "Direct backend (mean)", fmtMs(d.mean_ms), "min " + fmtMs(d.min_ms) + " / max " + fmtMs(d.max_ms)),
      mk("amber", "Through firewall (mean)", fmtMs(p.mean_ms), "min " + fmtMs(p.min_ms) + " / max " + fmtMs(p.max_ms)),
      mk("red", "Added proxy latency", fmtMs(lat.proxy_added_latency_mean_ms), "median " + fmtMs(lat.proxy_added_latency_median_ms)),
      mk("green", "Throughput via firewall", fmtNum(thr.through_proxy.requests_per_second) + " req/s", "direct: " + fmtNum(thr.direct_backend.requests_per_second) + " req/s"),
      mk("", "Throughput reduction", (thr.throughput_reduction_percent == null ? "-" : thr.throughput_reduction_percent + " %"), thr.through_proxy.concurrent_clients + " concurrent clients"));
    box.appendChild(cards);
    const g = el("div", "grid cols-2e mt");
    const left = el("div"), right = el("div");
    ["mean_ms", "median_ms", "p95_ms", "p99_ms"].forEach(stat => {
      compareRows(left, stat.replace("_ms", "").replace("p", "P").replace("mean", "Mean").replace("median", "Median") + " latency", [
        { label: "Direct backend", value: d[stat], color: "#22c55e" },
        { label: "Through firewall", value: p[stat], color: "#3b82f6" },
        { label: "Attack blocked", value: b[stat], color: "#ef4444" }], " ms");
    });
    compareRows(right, "Throughput (" + thr.through_proxy.requests + " requests, " + thr.through_proxy.concurrent_clients + " clients)", [
      { label: "Direct backend", value: thr.direct_backend.requests_per_second, color: "#22c55e", digits: 1 },
      { label: "Through firewall", value: thr.through_proxy.requests_per_second, color: "#3b82f6", digits: 1 }], " req/s");
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 640 220"); svg.setAttribute("class", "chart");
    right.appendChild(el("h3", null, "Per-request latency samples"));
    right.appendChild(svg);
    Charts.lines(svg, [{ values: lat.samples.direct, color: "#22c55e" }, { values: lat.samples.proxied, color: "#3b82f6" }], " ms");
    const lg = el("div", "legend");
    [["#22c55e", "Direct"], ["#3b82f6", "Through firewall"]].forEach(([c, n]) => { const s = el("span"); const i = el("i"); i.style.background = c; s.append(i, document.createTextNode(n)); lg.appendChild(s); });
    right.appendChild(lg);
    g.append(left, right); box.appendChild(g);
    box.appendChild(el("p", "note mt", "Measured at " + fmtEpoch(job.finished) + " with " + lat.requests_each + " requests of each kind (" + lat.path +
      "); " + thr.through_proxy.successful + "/" + thr.through_proxy.requests + " proxied throughput requests succeeded. Failed/unexpected: " + (lat.unexpected_status_codes + thr.through_proxy.failed + thr.direct_backend.failed) + "."));
  }
  function renderBenchHistory(hist) {
    const body = $("b-history"); clear(body);
    const done = (hist || []).filter(h => h.status === "done" && h.summary).reverse();
    if (!done.length) { const tr = el("tr"); const c = td("No runs yet.", "muted"); c.colSpan = 6; tr.appendChild(c); body.appendChild(tr); return; }
    done.forEach(h => {
      const s = h.summary, tr = el("tr");
      tr.append(td(fmtEpoch(h.finished)), td(Number(s.direct_mean_ms).toFixed(2), "num mono"), td(Number(s.proxy_mean_ms).toFixed(2), "num mono"),
        td(Number(s.added_latency_ms).toFixed(2), "num mono"), td(fmtNum(s.direct_rps), "num mono"), td(fmtNum(s.proxy_rps), "num mono"));
      body.appendChild(tr);
    });
  }
  $("b-run").addEventListener("click", async () => {
    try {
      await api("/api/jobs/benchmark", { json: { latency_requests: Number($("b-lat").value), throughput_requests: Number($("b-thr").value), concurrency: Number($("b-conc").value) } });
      toast("Benchmark started - real requests are being sent");
      refreshJobs();
    } catch (e) { toast(e.message, true); }
  });

  /* ------------------------------------------------------------ performance */
  async function refreshPerformance() {
    const d = await api("/api/performance");
    const l = d.live;
    $("p-avg").textContent = fmtMs(l.avg_latency_ms);
    $("p-overhead").textContent = fmtMs(l.forwarded.avg_proxy_overhead_ms, 3);
    $("p-minmax").textContent = (l.min_latency_ms == null ? "-" : Number(l.min_latency_ms).toFixed(2)) + " / " + (l.max_latency_ms == null ? "-" : Number(l.max_latency_ms).toFixed(2)) + " ms";
    $("p-rps").textContent = l.rps_10s;
    $("p-rps-hint").textContent = "last 10 s  |  last 60 s: " + l.rps_60s;
    $("p-total").textContent = fmtNum(l.requests_processed);
    $("p-forwarded").textContent = fmtNum(l.requests_forwarded) + " forwarded to backend" + (l.forwarded.avg_backend_ms != null ? " (backend avg " + fmtMs(l.forwarded.avg_backend_ms) + ")" : "");
    Charts.lines($("chart-latency"), [{ values: l.recent_latency.map(x => x.total), color: "#3b82f6" }, { values: l.recent_latency.map(x => x.backend), color: "#22c55e" }], " ms", "No forwarded requests yet");
    const ev = d.evaluation_report, box = $("ev-report");
    clear(box);
    if (!ev) { box.appendChild(el("div", "empty", "No report yet. Run: python evaluation\\run_evaluation.py")); return; }
    const dl = el("dl", "kv");
    const lat = ev.latency || {}, thr = ev.throughput || {}, det = ev.detection || {};
    kv(dl, [
      ["Generated", ev.generated], ["Machine", (ev.environment || {}).platform],
      ["Detection rate", pct(det.detection_rate) + " (" + det.true_positives + "/" + det.malicious + ")"],
      ["False-positive rate", pct(det.false_positive_rate) + " (" + det.false_positives + "/" + det.benign + ")"],
      ["Direct mean latency", fmtMs((lat.direct_backend || {}).mean_ms)], ["Proxy mean latency", fmtMs((lat.through_proxy || {}).mean_ms)],
      ["Added latency", fmtMs(lat.proxy_added_latency_mean_ms)],
      ["Throughput (proxy)", thr.through_proxy ? thr.through_proxy.requests_per_second + " req/s" : (thr.requests_per_second ? thr.requests_per_second + " req/s" : "-")],
      ["Throughput (direct)", thr.direct_backend ? thr.direct_backend.requests_per_second + " req/s" : "-"],
    ]);
    box.appendChild(dl);
  }

  /* ------------------------------------------------------------ logs */
  const logs = { page: 1, total: 0 };
  function logFilters() { return { q: $("lg-q").value.trim(), decision: $("lg-decision").value, category: $("lg-category").value }; }
  async function refreshLogs() {
    const size = Number($("lg-size").value);
    const f = logFilters();
    const d = await api("/api/logs?" + qs(Object.assign({ page: logs.page, size: size }, f)));
    logs.total = d.total_matching;
    const pages = Math.max(1, Math.ceil(d.total_matching / size));
    if (logs.page > pages) { logs.page = pages; return refreshLogs(); }
    $("lg-page").textContent = "Page " + logs.page + " of " + pages + " (" + fmtNum(d.total_matching) + " records)";
    $("lg-prev").disabled = logs.page <= 1;
    $("lg-next").disabled = logs.page >= pages;
    $("lg-export").href = "/api/logs/export?" + qs(f);
    const body = $("lg-body"); clear(body);
    d.items.forEach(r => {
      const tr = el("tr", "clickable");
      const keys = toKeys(r.attack_categories);
      tr.append(td(fmtTime(r.timestamp, true), "mono"), td(r.request_id, "mono"), td(r.client_ip, "mono"), td(r.method || "-"),
        td(r.path || r.url || "-", "mono url"), td(RESULT_LABEL[r.detection_result] || r.detection_result || (r.detected ? "Malicious" : "Clean")), td(categoryTags(keys)),
        td(decisionBadge(r.decision)), td(statusCode(r.status)));
      tr.addEventListener("click", () => openRecord(r.request_id));
      body.appendChild(tr);
    });
    $("lg-empty").classList.toggle("hidden", d.items.length > 0);
  }
  let logTimer = null;
  function onLogFilter() { clearTimeout(logTimer); logTimer = setTimeout(() => { logs.page = 1; refreshLogs().catch(showErr); }, 250); }
  ["lg-decision", "lg-category", "lg-size"].forEach(id => $(id).addEventListener("change", onLogFilter));
  $("lg-q").addEventListener("input", onLogFilter);
  $("lg-prev").addEventListener("click", () => { logs.page = Math.max(1, logs.page - 1); refreshLogs().catch(showErr); });
  $("lg-next").addEventListener("click", () => { logs.page += 1; refreshLogs().catch(showErr); });
  $("lg-clear").addEventListener("click", () => { clearLogFilters(); refreshLogs().catch(showErr); });
  function clearLogFilters() { $("lg-q").value = ""; $("lg-decision").value = ""; $("lg-category").value = ""; logs.page = 1; }

  /* ------------------------------------------------------------ settings */
  function renderSettingsStatus(s) {
    const fw = s.firewall, be = s.backend, cfg = s.config;
    setDot($("s-proxy-dot"), fw.online ? "on" : "off");
    $("s-proxy-state").textContent = fw.online ? "Running" : "Not running";
    if (fw.online) {
      const up = Math.round(fw.uptime_seconds || 0);
      kv($("s-proxy"), [["Listening on", fw.listen], ["Mode", (fw.mode || "").toUpperCase()], ["Uptime", Math.floor(up / 3600) + "h " + Math.floor(up % 3600 / 60) + "m " + (up % 60) + "s"],
        ["Requests (since start)", fmtNum(fw.requests_processed)], ["Blocked / rejected", fmtNum(fw.malicious_blocked) + " / " + fmtNum(fw.rejected_protocol_violations)],
        ["Active rules", fw.rules.active_rules], ["Rules loaded at", fmtEpoch(fw.rules.loaded_at)], ["Proxy overhead (avg)", fmtMs(fw.avg_proxy_overhead_ms, 3)]]);
    } else kv($("s-proxy"), [["State", "Not reachable at " + cfg.proxy_url], ["Start it", "python main.py"], ["Error", fw.error]]);
    setDot($("s-backend-dot"), be.online ? "on" : "off");
    $("s-backend-state").textContent = be.online ? "Online" : "Offline";
    kv($("s-backend"), [["URL", cfg.backend_url], ["Health check", be.online ? "HTTP " + be.status_code + " in " + fmtMs(be.response_ms) : (be.error || "HTTP " + be.status_code)],
      ["Access", "only through the firewall (secret header)"]]);
    const al = fw.online ? fw.audit_log : null;
    kv($("s-log"), [["File", cfg.log_file], ["Written", al ? fmtNum(al.written) : "-"], ["Pending in queue", al ? al.pending : "-"], ["Dropped", al ? al.dropped : "-"],
      ["Invalid JSON lines", lastSummary ? lastSummary.summary.invalid_lines : "-"]]);
    kv($("s-config"), [["Allowed methods", (cfg.allowed_methods || []).join(", ")], ["Max body", fmtNum(cfg.max_body_bytes) + " bytes"],
      ["Headers removed", (cfg.response_headers_removed || []).join(", ")], ["Headers added", (cfg.response_headers_added || []).join(", ")],
      ["Smuggling checks", Object.keys(cfg.smuggling_checks || {}).filter(k => cfg.smuggling_checks[k]).join(", ")],
      ["Block reason exposed to client", cfg.expose_block_reason ? "yes (X-WAF-Block-Reason header - useful for demos)" : "no"],
      ["Rules file", cfg.rules_file]]);
  }
  async function refreshRules() {
    const d = await api("/api/rules");
    const filter = $("r-filter").value;
    $("r-meta").textContent = d.rules.filter(r => r.enabled).length + " of " + d.rules.length + " enabled" +
      (d.firewall_online ? "  |  firewall reloads every " + d.reload_seconds + " s" : "  |  firewall offline");
    const err = $("r-error");
    err.textContent = d.reload_error ? "Firewall could not reload rules.json: " + d.reload_error + " (previous rules still active)" : "";
    err.classList.toggle("hidden", !d.reload_error);
    const body = $("r-body"); clear(body);
    d.rules.filter(r => !filter || r.category === filter).forEach(r => {
      const tr = el("tr");
      const sw = el("label", "switch"); const cb = el("input"); cb.type = "checkbox"; cb.checked = r.enabled;
      cb.setAttribute("aria-label", "Enable rule " + r.id);
      sw.append(cb, el("span"));
      cb.addEventListener("change", async () => {
        cb.disabled = true;
        try {
          const res = await api("/api/rules/" + encodeURIComponent(r.id), { json: { enabled: cb.checked } });
          toast(r.id + (cb.checked ? " enabled. " : " disabled. ") + res.note);
          setTimeout(() => refreshRules().catch(showErr), (d.reload_seconds + 1) * 1000);
        } catch (e) { cb.checked = !cb.checked; toast(e.message, true); }
        cb.disabled = false;
      });
      let loaded;
      if (r.active_in_firewall === null) loaded = el("span", "muted", "firewall offline");
      else if (r.active_in_firewall === r.enabled) loaded = el("span", "badge " + (r.enabled ? "allow" : "error"), r.enabled ? "ACTIVE" : "OFF");
      else loaded = el("span", "badge monitor", "RELOADING");
      tr.append(td(sw), td(r.id, "mono"), td(el("span", "tag " + r.category, CAT_NAMES[r.category] || r.category)), td(r.description),
        td(r.score, "num mono"), td(fmtNum(r.hits), "num mono"), td(loaded));
      tr.title = "Pattern: " + r.pattern;
      body.appendChild(tr);
    });
  }
  $("r-filter").addEventListener("change", () => refreshRules().catch(showErr));
  $("r-clear-all").addEventListener("click", () => {
    clearTrafficFilters(); clearLogFilters(); $("r-filter").value = "";
    refreshRules().catch(showErr);
    toast("All dashboard filters cleared");
  });

  /* ------------------------------------------------------------ polling */
  let apiErrorShown = false;
  function showErr(e) { if (!apiErrorShown) { toast("Dashboard update failed: " + e.message, true); apiErrorShown = true; setTimeout(() => apiErrorShown = false, 10000); } }

  async function refreshPage(full) {
    try {
      if (page === "overview") await refreshOverviewRecent();
      else if (page === "traffic") await refreshTraffic(full);
      else if (page === "attacks") { await refreshAttacks(); await refreshJobs(); }
      else if (page === "performance") { await refreshPerformance(); await refreshJobs(); }
      else if (page === "logs") { if (full || logs.page === 1) await refreshLogs(); }
      else if (page === "settings") { if (lastStatus) renderSettingsStatus(lastStatus); await refreshRules(); }
    } catch (e) { showErr(e); }
  }

  let tickCount = 0;
  async function tick() {
    if (document.hidden) return;
    tickCount++;
    try {
      await refreshSummary();
      if (tickCount % 3 === 1) await refreshStatus();
      await refreshPage(false);
    } catch (e) { showErr(e); }
  }
  refreshStatus().then(() => show(location.hash.slice(1) || "overview"));
  refreshSummary().catch(showErr);
  setInterval(tick, POLL_MS);
})();
