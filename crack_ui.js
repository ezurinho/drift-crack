/* Drift Crack panel: standalone UI served by drift_autopatch.py on 127.0.0.1:18446. */
(function () {
  if (window.__driftCrack) return;
  window.__driftCrack = true;

  var VERSION = "0.1.5";
  var REPO = "https://github.com/ezurinho/drift-crack";
  var S = { status: null, open: false, busy: false, confirm: false, pollUntil: 0, timer: 0, out: [], pending: null, actionAt: 0 };

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }

  function fmtAge(sec) {
    if (sec == null) return "";
    sec = Math.max(0, Math.round(Number(sec) || 0));
    if (sec < 60) return sec + "s";
    if (sec < 3600) return Math.floor(sec / 60) + "m";
    if (sec < 86400) return Math.floor(sec / 3600) + "h";
    return Math.floor(sec / 86400) + "d";
  }

  function css() {
    if (document.getElementById("dc-style")) return;
    var rules = [
      "[hidden]{display:none !important}",
      "#dc-fab{position:fixed;right:14px;bottom:44px;z-index:2147482000;display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 12px;border-radius:999px;border:1px solid var(--color-border,#2a2a33);background:var(--color-bg-elevated,#1d1d24);color:var(--color-text-secondary,#c7c7d0);font:500 11px var(--font-sans,'Segoe UI',sans-serif);cursor:pointer;box-shadow:0 6px 18px rgba(0,0,0,.35)}",
      "#dc-fab:hover{color:var(--color-text-primary,#f5f5f7);border-color:var(--color-text-muted,#86868f)}",
      "#dc-fab .dc-dot{width:6px;height:6px;border-radius:50%;background:var(--color-warning,#e8b45a);display:none}",
      "#dc-fab.has-dot .dc-dot{display:inline-block}",
      "#dc-ov{position:fixed;inset:0;z-index:2147483000;display:flex;align-items:center;justify-content:center;background:rgba(0,0,0,.55);font-family:var(--font-sans,'Segoe UI',sans-serif)}",
      "#dc-panel{width:520px;max-width:94vw;max-height:88vh;display:flex;flex-direction:column;border-radius:16px;border:1px solid var(--color-border,#2a2a33);background:var(--color-bg-surface,#141419);color:var(--color-text-primary,#f5f5f7);overflow:hidden;font-size:13px;box-shadow:0 24px 60px rgba(0,0,0,.55)}",
      ".dc-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 18px 12px;border-bottom:1px solid var(--color-border,#2a2a33)}",
      ".dc-title{font-size:15px;font-weight:600}",
      ".dc-sub{font-size:11px;color:var(--color-text-muted,#86868f);margin-top:2px}",
      ".dc-x{display:grid;place-items:center;width:26px;height:26px;border-radius:7px;border:0;background:transparent;color:var(--color-text-muted,#86868f);cursor:pointer;font-size:13px}",
      ".dc-x:hover{background:var(--color-bg-elevated,#1d1d24);color:var(--color-text-primary,#f5f5f7)}",
      ".dc-body{padding:14px 18px 18px;overflow:auto;display:flex;flex-direction:column;gap:12px}",
      ".dc-grid{display:grid;grid-template-columns:88px 1fr;gap:6px 12px;font-size:12px}",
      ".dc-k{color:var(--color-text-muted,#86868f)}",
      ".dc-v{color:var(--color-text-primary,#f5f5f7);word-break:break-word}",
      ".dc-v.ok{color:var(--color-success,#6ee7a0)}",
      ".dc-v.warn{color:var(--color-warning,#e8b45a)}",
      ".dc-v.bad{color:var(--color-danger,#e86464)}",
      ".dc-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}",
      ".dc-b{border-radius:8px;border:1px solid var(--color-border,#2a2a33);background:var(--color-bg-elevated,#1d1d24);color:var(--color-text-primary,#f5f5f7);font:500 12px var(--font-sans,'Segoe UI',sans-serif);cursor:pointer;height:30px;padding:0 12px}",
      ".dc-b:hover{border-color:var(--color-text-muted,#86868f)}",
      ".dc-b:disabled{opacity:.5;cursor:default}",
      ".dc-primary{background:var(--color-text-primary,#f5f5f7);color:var(--color-bg-base,#0c0c0f);border-color:transparent}",
      ".dc-primary:hover{filter:brightness(.92)}",
      ".dc-danger{color:var(--color-danger,#e86464)}",
      ".dc-out{display:flex;flex-direction:column;gap:4px;font-size:12px;line-height:1.45;max-height:230px;overflow:auto}",
      ".dc-line{display:flex;gap:8px;align-items:flex-start;padding:5px 8px;border-radius:7px;background:var(--color-bg-base,#0c0c0f);border:1px solid var(--color-border,#2a2a33)}",
      ".dc-line .dc-ic{flex:0 0 12px;font-weight:700}",
      ".dc-line.ok .dc-ic{color:var(--color-success,#6ee7a0)}",
      ".dc-line.warn .dc-ic{color:var(--color-warning,#e8b45a)}",
      ".dc-line.bad .dc-ic{color:var(--color-danger,#e86464)}",
      ".dc-line span:last-child{color:var(--color-text-primary,#f5f5f7);word-break:break-word}",
      ".dc-sec{font-size:10.5px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--color-text-muted,#86868f);margin-top:2px}",
      ".dc-note{font-size:11px;color:var(--color-text-muted,#86868f)}",
      ".dc-foot{display:flex;justify-content:space-between;align-items:center;gap:8px;padding-top:2px;border-top:1px solid var(--color-border,#2a2a33);margin-top:2px;padding-top:10px}",
      ".dc-foot a{color:var(--color-text-muted,#86868f);font-size:11px;text-decoration:none}",
      ".dc-foot a:hover{color:var(--color-text-primary,#f5f5f7)}"
    ];
    var st = document.createElement("style");
    st.id = "dc-style";
    st.textContent = rules.join("\n");
    (document.head || document.documentElement).appendChild(st);
  }

  function panelHTML() {
    return '<div class="dc-head"><div><div class="dc-title">Drift Crack</div><div class="dc-sub">v' + esc(VERSION) + ' \u00b7 clean loader \u00b7 no ads \u00b7 no key</div></div><button class="dc-x" data-dc="close" aria-label="Close">\u2715</button></div>' +
      '<div class="dc-body">' +
      '<div class="dc-grid">' +
      '<div class="dc-k">Drift</div><div class="dc-v" data-dc="v-drift">\u2026</div>' +
      '<div class="dc-k">Release</div><div class="dc-v" data-dc="v-release">\u2026</div>' +
      '<div class="dc-k">Watcher</div><div class="dc-v" data-dc="v-watch">\u2026</div>' +
      '<div class="dc-k">Agent</div><div class="dc-v" data-dc="v-agent">\u2026</div>' +
      '<div class="dc-k">Update</div><div class="dc-v" data-dc="v-update">\u2026</div>' +
      '<div class="dc-k">Task</div><div class="dc-v" data-dc="v-task">\u2026</div>' +
      '<div class="dc-k">Repair</div><div class="dc-v" data-dc="v-repair">\u2026</div>' +
      '</div>' +
      '<div class="dc-row" data-dc="row-main">' +
      '<button class="dc-b dc-primary" data-dc="diagnose">Diagnose</button>' +
      '<button class="dc-b" data-dc="agent">Run agent now</button>' +
      '<button class="dc-b" data-dc="update_check">Check for update</button>' +
      '<button class="dc-b dc-primary" data-dc="update" hidden>Update now</button>' +
      '<button class="dc-b dc-primary" data-dc="repair">Repair everything</button>' +
      '<button class="dc-b dc-primary" data-dc="start_watcher" hidden>Start watcher</button>' +
      '<button class="dc-b dc-danger" data-dc="uninstall">Uninstall</button>' +
      '</div>' +
      '<div class="dc-row" data-dc="row-confirm" hidden>' +
      '<span class="dc-note">Uninstall Drift Crack. Keep the Drift files?</span>' +
      '<button class="dc-b" data-dc="uninstall_keep">Keep Drift files</button>' +
      '<button class="dc-b dc-danger" data-dc="uninstall_all">Remove everything</button>' +
      '<button class="dc-b" data-dc="cancel">Cancel</button>' +
      '</div>' +
      '<div class="dc-sec">Output</div>' +
      '<div class="dc-out" data-dc="out"></div>' +
      '<div class="dc-foot"><span class="dc-note" data-dc="foot">Drift.exe is never modified.</span><a href="' + REPO + '" target="_blank" rel="noreferrer">GitHub</a></div>' +
      '</div>';
  }

  function $(sel) { return document.querySelector(sel); }

  function statusClass(el, cls, text) {
    if (!el) return;
    el.className = "dc-v" + (cls ? " " + cls : "");
    el.textContent = text;
  }

  function driftText(st) {
    var d = st.drift || {}, r = st.release || {};
    var txt, cls;
    if (d.installed) {
      txt = "installed \u00b7 v" + (d.version || "?");
      cls = "ok";
    } else if (d.exists) {
      txt = "hash not accepted \u00b7 " + (d.reason || "unknown");
      cls = "bad";
    } else {
      txt = "missing";
      cls = "bad";
    }
    if (st.running) txt += " \u00b7 open";
    if (r.pending) txt += " \u00b7 update v" + (r.pending.version || "?") + " waits for Drift to close";
    if (r.install_error) { txt += " \u00b7 last error: " + r.install_error; cls = "bad"; }
    return { text: txt, cls: cls };
  }

  function releaseText(st) {
    var r = st.release || {};
    if (!r.version) return { text: "not checked yet" + (r.error ? " \u00b7 " + r.error : ""), cls: r.error ? "warn" : "" };
    var txt = "v" + r.version + " \u00b7 " + (r.source || "?");
    if (r.error) txt += " \u00b7 " + r.error;
    return { text: txt, cls: r.error ? "warn" : "" };
  }

  function watchText(st) {
    var w = st.watcher || {}, age = w.heartbeat_age;
    if (w.running) return { text: "running \u00b7 checked " + fmtAge(age) + " ago \u00b7 v" + (w.version || st.version || "?"), cls: "ok" };
    if (age != null) return { text: "not running \u00b7 last check " + fmtAge(age) + " ago", cls: "bad" };
    return { text: "not running", cls: "bad" };
  }

  function agentText(st) {
    var a = st.agent || {};
    if (!a.ts) return { text: "no report yet", cls: "" };
    var age = st.ts ? st.ts - a.ts : 0;
    if (a.status === "fixed") return { text: "fixed: " + (a.summary || "") + (a.case_no ? " (case #" + a.case_no + ")" : "") + " \u00b7 checked " + fmtAge(age) + " ago", cls: "ok" };
    if (a.status === "manual") return { text: "needs manual: " + (a.summary || ""), cls: "bad" };
    if (a.status === "warn") return { text: (a.summary || "warning") + " \u00b7 checked " + fmtAge(age) + " ago", cls: "warn" };
    return { text: "checked " + fmtAge(age) + " ago \u00b7 all good", cls: "ok" };
  }

  function updateText(st) {
    var u = st.update || {};
    if (u.newer) return { text: "v" + (u.latest || "?") + " is out" + (u.pending ? " (retrying)" : ""), cls: "warn" };
    if (u.ok === false) return { text: "Update failed: " + (u.error || "unknown error"), cls: "bad" };
    if (u.ok === true && (u.files || []).length) return { text: "Update done: files for v" + (u.latest || u.local || "?") + " are ready.", cls: "ok" };
    return { text: "up to date \u00b7 v" + (u.local || st.version || "?"), cls: "ok" };
  }

  function taskText(st) {
    var t = st.task || {}, rk = st.run_key || "";
    if (t.unknown) return { text: "unknown (schtasks did not answer)", cls: "warn" };
    if (t.exists && t.enabled && t.repeat_missing) return { text: "no 2-minute repeat (DriftAutoPatch)", cls: "bad" };
    if (t.exists && t.enabled) return { text: "registered (DriftAutoPatch)", cls: "ok" };
    if (t.exists) return { text: "disabled (DriftAutoPatch)", cls: "bad" };
    if (rk) return { text: "Run key only", cls: "warn" };
    return { text: "missing", cls: "bad" };
  }

  function repairText(st) {
    var r = st.repair || {};
    if (!r.summary) return { text: r.state === "running" ? "running..." : "not run yet", cls: "" };
    return { text: (r.state === "running" ? "running: " : "") + r.summary, cls: r.ok ? "ok" : "bad" };
  }

  function renderStatus(st) {
    S.status = st;
    var fab = document.getElementById("dc-fab");
    if (fab) {
      var dot = st.update && st.update.newer;
      var ag = st.agent || {};
      if (ag.status === "warn" || ag.status === "manual") dot = true;
      if (!st.watcher || !st.watcher.running) dot = true;
      fab.classList.toggle("has-dot", !!dot);
    }
    if (!S.open) return;
    var d = driftText(st), r = releaseText(st), w = watchText(st), a = agentText(st), u = updateText(st), t = taskText(st), rp = repairText(st);
    statusClass($('[data-dc="v-drift"]'), d.cls, d.text);
    statusClass($('[data-dc="v-release"]'), r.cls, r.text);
    statusClass($('[data-dc="v-watch"]'), w.cls, w.text);
    statusClass($('[data-dc="v-agent"]'), a.cls, a.text);
    statusClass($('[data-dc="v-update"]'), u.cls, u.text);
    statusClass($('[data-dc="v-task"]'), t.cls, t.text);
    statusClass($('[data-dc="v-repair"]'), rp.cls, rp.text);
    var updBtn = $('[data-dc="update"]');
    if (updBtn) updBtn.hidden = !(st.update && st.update.newer);
    var startBtn = $('[data-dc="start_watcher"]');
    if (startBtn) startBtn.hidden = !!(st.watcher && st.watcher.running);
    renderOut(st);
  }

  function line(cls, icon, text) {
    S.out.push({ cls: cls, icon: icon, text: text });
    if (S.out.length > 60) S.out = S.out.slice(-60);
  }

  function renderOut(st) {
    var box = $('[data-dc="out"]');
    if (!box) return;
    if (!S.out.length) {
      box.innerHTML = '<div class="dc-note">Press Diagnose to check everything, or Repair everything to fix it.</div>';
      return;
    }
    var html = "";
    for (var i = 0; i < S.out.length; i++) {
      var o = S.out[i];
      html += '<div class="dc-line ' + o.cls + '"><span class="dc-ic">' + esc(o.icon) + '</span><span>' + esc(o.text) + '</span></div>';
    }
    box.innerHTML = html;
    box.scrollTop = box.scrollHeight;
  }

  function getStatus() {
    return fetch("/status", { credentials: "same-origin", cache: "no-store" }).then(function (r) { return r.json(); });
  }

  function postAction(name) {
    return fetch("/action?name=" + encodeURIComponent(name), {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-Requested-With": "DriftCrack" }
    }).then(function (r) { return r.json(); });
  }

  function refresh() {
    return getStatus().then(function (st) {
      if (st && st.version) {
        renderStatus(st);
        if (S.pending) {
          checkPending(st);
          renderOut(st);
        }
      }
      return st;
    }).catch(function () {});
  }

  function tick() {
    if (!S.open) return;
    refresh();
    var delay = S.pending || Date.now() < S.pollUntil ? 1200 : 3000;
    S.timer = setTimeout(tick, delay);
  }

  function showAgent(st) {
    var a = st.agent || {};
    line(a.status === "ok" ? "ok" : (a.status === "manual" ? "bad" : "warn"), a.status === "ok" ? "\u2713" : "!", "Agent: " + (a.summary || "no report") + (a.case_no ? " (case #" + a.case_no + ")" : ""));
    var cases = a.cases || [];
    for (var i = 0; i < cases.length; i++) {
      var c = cases[i];
      var cls = c.state === "fixed" ? "ok" : (c.state === "manual" ? "bad" : "warn");
      var icon = c.state === "fixed" ? "\u2713" : (c.state === "manual" ? "\u2715" : "!");
      line(cls, icon, (c.title || c.id) + ": " + (c.detail || c.state) + (c.fix && c.state !== "fixed" ? " [" + c.fix + "]" : ""));
      var steps = c.steps || [];
      for (var j = 0; j < steps.length; j++) line(cls, "\u203a", steps[j]);
    }
  }

  function showDiagnose(st) {
    var d = st.diagnose || {};
    var lines = d.lines || [];
    for (var i = 0; i < lines.length; i++) {
      var x = lines[i];
      var cls = x.ok ? (x.warn ? "warn" : "ok") : "bad";
      var icon = x.ok ? (x.warn ? "!" : "\u2713") : "\u2715";
      line(cls, icon, x.label + ": " + x.value);
    }
    if (!lines.length) line("warn", "!", "Diagnose is running...");
  }

  function showRepair(st) {
    var r = st.repair || {};
    var steps = r.steps || [];
    for (var i = 0; i < steps.length; i++) {
      var x = steps[i];
      var cls = x.ok ? (x.warn ? "warn" : "ok") : "bad";
      var icon = x.ok ? (x.warn ? "!" : "\u2713") : "\u2715";
      line(cls, icon, x.name + ": " + x.detail);
    }
    if (r.state === "done") line(r.ok ? "ok" : "bad", r.ok ? "\u2713" : "\u2715", "Repair done: " + (r.summary || ""));
  }

  function checkPending(st) {
    var p = S.pending;
    if (!p) return;
    var u = st.update || {};
    var done = false;
    if (p.name === "diagnose") {
      done = !!(st.diagnose && st.diagnose.ts >= p.at - 1);
      if (done) showDiagnose(st);
    } else if (p.name === "repair") {
      done = !!(st.repair && st.repair.state === "done" && st.repair.ts >= p.at - 1);
      if (done) showRepair(st);
    } else if (p.name === "agent") {
      done = !!(st.agent && st.agent.ts >= p.at - 1);
      if (done) showAgent(st);
    } else if (p.name === "update_check") {
      done = !!((u.latest_ts && u.latest_ts >= p.at - 1) || (u.error && u.ts && u.ts >= p.at - 1));
      if (done) {
        if (u.newer) line("warn", "!", "Crack v" + u.latest + " is out. Press Update now.");
        else line("ok", "\u2713", "Up to date: v" + (u.local || st.version));
      }
    } else if (p.name === "update") {
      done = !!(u.ts && u.ts >= p.at - 1);
      if (done) {
        if (u.ok) line("ok", "\u2713", "Update done: files for v" + (u.latest || "?") + " are ready.");
        else line("bad", "\u2715", "Update failed: " + (u.error || "unknown error"));
      }
    } else if (p.name === "start_watcher") {
      done = !!(st.watcher && st.watcher.running && st.watcher.heartbeat_age != null && st.watcher.heartbeat_age < 15);
      if (done) line("ok", "\u2713", "Watcher is running.");
    } else {
      done = true;
    }
    if (done) {
      S.pending = null;
    } else if (Date.now() - p.at * 1000 > (p.name === "repair" ? 60000 : 20000)) {
      line("warn", "!", "Still working... press Diagnose again in a few seconds.");
      S.pending = null;
    }
  }

  function act(name, label) {
    if (S.busy) return;
    S.busy = true;
    var btns = document.querySelectorAll("#dc-panel button");
    for (var i = 0; i < btns.length; i++) btns[i].disabled = true;
    S.out = [];
    line("warn", "\u2026", (label || name) + "...");
    renderOut(S.status);
    var at = Date.now() / 1000;
    postAction(name).then(function (res) {
      if (!res || !res.ok) {
        S.out = [];
        line("bad", "\u2715", (res && res.error) ? res.error : ((label || name) + " failed"));
        renderOut(S.status);
        S.pending = null;
        return;
      }
      if (res.status) renderStatus(res.status);
      if (name === "uninstall" || name === "uninstall_keep") {
        S.out = [];
        line("ok", "\u2713", name === "uninstall_keep" ? "Uninstalled. Drift files were kept." : "Uninstalled. Drift Crack files were removed.");
        renderOut(S.status);
        S.pending = null;
        return;
      }
      if (name === "diagnose" || name === "repair" || name === "agent" || name === "update_check" || name === "update" || name === "start_watcher") {
        S.pending = { name: name, at: at };
        S.pollUntil = Date.now() + (name === "repair" ? 60000 : 20000);
      } else {
        S.pending = null;
      }
    }).catch(function (e) {
      S.out = [];
      line("bad", "\u2715", "Request failed: " + e);
      renderOut(S.status);
    }).then(function () {
      S.busy = false;
      var bs = document.querySelectorAll("#dc-panel button");
      for (var i = 0; i < bs.length; i++) bs[i].disabled = false;
      refresh();
    });
  }

  function toggleConfirm(show) {
    S.confirm = !!show;
    var c = $('[data-dc="row-confirm"]');
    var m = $('[data-dc="row-main"]');
    if (c) c.hidden = !S.confirm;
    if (m) m.hidden = S.confirm;
  }

  function onClick(ev) {
    var t = ev.target.closest ? ev.target.closest("[data-dc]") : null;
    if (!t) return;
    var a = t.getAttribute("data-dc");
    if (a === "close") { closePanel(); return; }
    if (a === "uninstall") { toggleConfirm(true); return; }
    if (a === "cancel") { toggleConfirm(false); return; }
    if (a === "uninstall_keep") { toggleConfirm(false); act("uninstall_keep", "Uninstall (keep Drift files)"); return; }
    if (a === "uninstall_all") { toggleConfirm(false); act("uninstall", "Uninstall (remove everything)"); return; }
    if (a === "diagnose") { act("diagnose", "Diagnose"); return; }
    if (a === "agent") { act("agent", "Run agent now"); return; }
    if (a === "update_check") { act("update_check", "Check for update"); return; }
    if (a === "update") { act("update", "Update now"); return; }
    if (a === "repair") { act("repair", "Repair everything"); return; }
    if (a === "start_watcher") { act("start_watcher", "Start watcher"); return; }
  }

  function openPanel() {
    if (S.open) return;
    css();
    S.open = true;
    S.out = [];
    var ov = document.createElement("div");
    ov.id = "dc-ov";
    var p = document.createElement("div");
    p.id = "dc-panel";
    p.innerHTML = panelHTML();
    ov.appendChild(p);
    document.body.appendChild(ov);
    ov.addEventListener("click", function (ev) { if (ev.target === ov) closePanel(); });
    p.addEventListener("click", onClick);
    toggleConfirm(false);
    renderOut(null);
    refresh();
    clearTimeout(S.timer);
    S.timer = setTimeout(tick, 800);
  }

  function closePanel() {
    S.open = false;
    clearTimeout(S.timer);
    var ov = document.getElementById("dc-ov");
    if (ov) ov.remove();
  }

  function mount() {
    css();
    if (document.getElementById("dc-fab")) return;
    var fab = document.createElement("button");
    fab.id = "dc-fab";
    fab.type = "button";
    fab.innerHTML = '<span class="dc-dot"></span><span>Drift Crack</span>';
    fab.addEventListener("click", openPanel);
    document.body.appendChild(fab);
    getStatus().then(function (st) {
      if (st && st.version) {
        renderStatus(st);
        if (st.watcher && !st.watcher.running) openPanel();
      }
    }).catch(function () {});
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount);
  } else {
    mount();
  }
})();
