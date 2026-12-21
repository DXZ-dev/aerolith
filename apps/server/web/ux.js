// Interaction layer. It improves every screen at once, after app.js has drawn it:
// collapsible cards, tap-to-open details for table rows, phone card layout for wide tables,
// swipe actions, pull to refresh, swipe between the main screens, chart read-outs, number
// count-ups and a thin loading bar. Nothing here invents data: it only re-presents what the screen drew.
(() => {
  "use strict";
  const main = document.getElementById("main");
  if (!main) return;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  const phone = matchMedia("(max-width: 860px)");
  const T = (s) => (typeof tr === "function" ? tr(s) : s);
  const screenId = () => location.hash.replace(/^#\/?/, "").split(/[/?]/)[0] || "overview";
  const store = {
    get(k, d) { try { return JSON.parse(localStorage.getItem("aerolith." + k)) ?? d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem("aerolith." + k, JSON.stringify(v)); } catch { /* storage unavailable */ } },
  };

  // ---------- thin loading bar ----------
  const loadbar = document.createElement("div"); loadbar.className = "loadbar"; loadbar.setAttribute("aria-hidden", "true"); document.body.append(loadbar);
  let inflight = 0;
  const nativeFetch = window.fetch.bind(window);
  window.fetch = (...a) => {
    inflight++; document.body.classList.add("busy");
    return nativeFetch(...a).finally(() => { if (--inflight <= 0) { inflight = 0; document.body.classList.remove("busy"); } });
  };

  // ---------- keep live refresh from tearing down what the user is touching ----------
  let holdFn = () => false;
  const nativeRender = window.render;
  if (typeof nativeRender === "function") {
    window.render = function (first) {
      if (first === true && holdFn()) { setTimeout(() => window.render(true), 1500); return undefined; }
      return nativeRender.apply(this, arguments);
    };
  }

  // ---------- details sheet ----------
  const sheet = document.createElement("aside");
  sheet.id = "sheet"; sheet.setAttribute("role", "dialog"); sheet.setAttribute("aria-modal", "true"); sheet.setAttribute("aria-hidden", "true");
  const scrim = document.createElement("div"); scrim.className = "sheet-scrim";
  const panel = document.createElement("div"); panel.className = "sheet-panel";
  const grab = document.createElement("div"); grab.className = "sheet-grab"; grab.setAttribute("aria-hidden", "true");
  const sheetTitle = document.createElement("h2"); sheetTitle.id = "sheet-title";
  const closeBtn = document.createElement("button"); closeBtn.type = "button"; closeBtn.className = "quiet sheet-x"; closeBtn.setAttribute("aria-label", T("Close"));
  closeBtn.textContent = "✕";
  const sheetBody = document.createElement("div"); sheetBody.className = "sheet-body";
  const top = document.createElement("div"); top.className = "sheet-top"; top.append(sheetTitle, closeBtn);
  panel.append(grab, top, sheetBody); sheet.append(scrim, panel); sheet.setAttribute("aria-labelledby", "sheet-title");
  document.body.append(sheet);
  let restore = [];       // [{from: Element, nodes: Node[]}] moved out of the table row
  let opener = null;
  const isOpen = () => sheet.classList.contains("open");
  function closeSheet() {
    if (!isOpen()) return;
    sheet.classList.remove("open"); sheet.setAttribute("aria-hidden", "true"); document.body.classList.remove("sheet-open");
    for (const r of restore) if (r.from.isConnected) r.from.append(...r.nodes);
    restore = []; sheetBody.replaceChildren();
    if (opener && opener.isConnected) opener.focus({ preventScroll: true });
    opener = null;
  }
  function openSheet(title, rows, from) {
    opener = from || document.activeElement;
    sheetTitle.textContent = title;
    sheetBody.replaceChildren(); restore = [];
    const dl = document.createElement("dl"); dl.className = "sheet-kv";
    const acts = document.createElement("div"); acts.className = "sheet-actions";
    for (const { label, cell } of rows) {
      const interactive = cell.querySelector("button, select, input, a");
      if (interactive && !label) {
        // the actions column: move the real controls here so their handlers keep working
        const nodes = [...cell.childNodes]; restore.push({ from: cell, nodes }); acts.append(...nodes);
        continue;
      }
      if (!cell.textContent.trim() && !interactive) continue;
      const dt = document.createElement("dt"); dt.textContent = label || T("Details");
      const dd = document.createElement("dd");
      if (interactive) { const nodes = [...cell.childNodes]; restore.push({ from: cell, nodes }); dd.append(...nodes); }
      else dd.append(...[...cell.childNodes].map((n) => n.cloneNode(true)));
      dl.append(dt, dd);
    }
    sheetBody.append(dl);
    if (acts.childNodes.length) sheetBody.append(acts);
    sheet.classList.add("open"); sheet.setAttribute("aria-hidden", "false"); document.body.classList.add("sheet-open");
    closeBtn.focus({ preventScroll: true });
  }
  scrim.addEventListener("click", closeSheet);
  closeBtn.addEventListener("click", closeSheet);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && isOpen()) { e.stopPropagation(); closeSheet(); } }, true);
  window.addEventListener("hashchange", closeSheet);
  // drag the sheet down to close it (phone)
  (() => {
    let y0 = null, dy = 0;
    const start = (e) => { if (!phone.matches || sheetBody.scrollTop > 0 && !grab.contains(e.target)) return; y0 = e.touches[0].clientY; dy = 0; };
    panel.addEventListener("touchstart", start, { passive: true });
    panel.addEventListener("touchmove", (e) => {
      if (y0 == null) return;
      dy = e.touches[0].clientY - y0;
      if (dy > 0) panel.style.transform = `translateY(${dy}px)`;
    }, { passive: true });
    panel.addEventListener("touchend", () => {
      if (y0 == null) return;
      panel.style.transform = "";
      if (dy > 90) closeSheet();
      y0 = null; dy = 0;
    });
  })();

  // ---------- tables: phone cards + tap to open ----------
  const INTERACTIVE = "button, a, select, input, label, textarea, summary";
  function enhanceTables(root) {
    for (const table of root.querySelectorAll(".table-wrap table, table.wide")) {
      if (table.dataset.ux) continue;
      const heads = [...table.querySelectorAll("thead th")].map((t) => t.textContent.trim());
      const rows = [...table.querySelectorAll("tbody tr")];
      if (heads.length < 4 || !rows.length || table.classList.contains("no-sheet")) continue;
      table.dataset.ux = "1"; table.classList.add("stack");
      for (const tr_ of rows) {
        const cells = [...tr_.children];
        if (cells.length !== heads.length) continue;
        cells.forEach((td, i) => {
          td.dataset.label = heads[i];
          const isAction = !heads[i] && td.querySelector("button, select");
          if (isAction) td.classList.add("cell-actions");
          else if (i > 3 && !td.querySelector(".tag")) td.classList.add("cell-extra");
        });
        tr_.classList.add("tap");
        tr_.tabIndex = 0;
        tr_.setAttribute("role", "button");
        const name = () => (cells[0].querySelector("b") || cells[0]).textContent.trim() || T("Details");
        const open = () => openSheet(name(), cells.map((td, i) => ({ label: heads[i], cell: td })), tr_);
        tr_.addEventListener("click", (e) => { if (!e.target.closest(INTERACTIVE) && !swiped) open(); });
        tr_.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && e.target === tr_) { e.preventDefault(); open(); } });
        attachSwipe(tr_, cells, open);
      }
    }
  }

  // ---------- swipe a row to reveal quick actions (phone) ----------
  let swiped = false, openRow = null;
  function closeRow() { if (openRow) { openRow.classList.remove("swiped"); const t = openRow.querySelector(".tray"); if (t) t.remove(); openRow = null; } }
  function attachSwipe(row, cells, openDetails) {
    let x0 = null, y0 = null, moved = false;
    row.addEventListener("touchstart", (e) => { x0 = e.touches[0].clientX; y0 = e.touches[0].clientY; moved = false; }, { passive: true });
    row.addEventListener("touchmove", (e) => {
      if (x0 == null) return;
      const dx = e.touches[0].clientX - x0, dy = e.touches[0].clientY - y0;
      if (Math.abs(dx) > 14 && Math.abs(dx) > Math.abs(dy) * 1.6) moved = true;
    }, { passive: true });
    row.addEventListener("touchend", (e) => {
      if (x0 == null) return;
      const dx = (e.changedTouches[0] || {}).clientX - x0; x0 = null;
      if (!moved || !phone.matches) return;
      swiped = true; setTimeout(() => { swiped = false; }, 350);
      if (dx < -60) {
        closeRow();
        const tray = document.createElement("div"); tray.className = "tray";
        const mk = (text, fn, cls) => { const b = document.createElement("button"); b.type = "button"; b.className = cls || ""; b.textContent = T(text); b.addEventListener("click", (ev) => { ev.stopPropagation(); closeRow(); fn(); }); return b; };
        tray.append(mk("Details", openDetails, "quiet"));
        const act = cells.find((c) => c.classList.contains("cell-actions"));
        const resume = act && [...act.querySelectorAll("button")].find((b) => /^resume$/i.test(b.textContent.trim()));
        const pause = act && act.querySelector("select[aria-label^='Pause internet for']");
        if (resume) tray.append(mk("Resume", () => resume.click()));
        else if (pause && [...pause.options].some((o) => o.value === "60")) tray.append(mk("Pause 1 hour", () => { pause.value = "60"; pause.dispatchEvent(new Event("change", { bubbles: true })); }));
        row.append(tray); row.classList.add("swiped"); openRow = row;
      } else if (dx > 40) closeRow();
    });
  }
  document.addEventListener("click", (e) => { if (openRow && !e.target.closest(".tray")) closeRow(); }, true);

  // ---------- collapsible cards ----------
  const folded = new Set(store.get("fold", []));
  const saveFold = () => store.set("fold", [...folded].slice(-400));
  function enhanceCards(root) {
    const sid = screenId();
    const cards = [...root.querySelectorAll("section.card")].filter((c) => {
      if (c.dataset.fold || c.closest(".sheet-panel, .modal, .editing")) return false;
      if (c.classList.contains("hero") || c.querySelector(":scope > .stat")) return false;
      const first = c.firstElementChild;
      return first && (first.classList.contains("eyebrow") || first.tagName === "H2");
    });
    for (const c of cards) {
      const hdNodes = [];
      while (c.firstElementChild && (c.firstElementChild.classList.contains("eyebrow") || c.firstElementChild.tagName === "H2") && hdNodes.length < 2) hdNodes.push(c.firstElementChild), c.firstElementChild.remove();
      if (!hdNodes.length || !c.firstChild) { c.prepend(...hdNodes); continue; }
      const keyNode = hdNodes.find((n) => n.classList.contains("eyebrow")) || hdNodes[0];
      const key = `${sid}|${keyNode.textContent.trim()}`;
      c.dataset.fold = key;
      const btn = document.createElement("button");
      btn.type = "button"; btn.className = "card-hd";
      const txt = document.createElement("span"); txt.className = "card-hd-t"; txt.append(...hdNodes);
      const chev = document.createElement("span"); chev.className = "chev"; chev.setAttribute("aria-hidden", "true");
      btn.append(txt, chev);
      const inner = document.createElement("div"); inner.className = "card-in";
      inner.append(...c.childNodes);
      const body = document.createElement("div"); body.className = "card-body"; body.append(inner);
      c.append(btn, body);
      const apply = (fold, animate) => {
        c.classList.toggle("folded", fold); btn.setAttribute("aria-expanded", String(!fold));
        if (fold) inner.setAttribute("inert", ""); else inner.removeAttribute("inert");
        if (!animate) c.classList.add("still"), requestAnimationFrame(() => requestAnimationFrame(() => c.classList.remove("still")));
      };
      apply(folded.has(key), false);
      btn.addEventListener("click", () => {
        const f = !c.classList.contains("folded");
        if (f) folded.add(key); else folded.delete(key);
        saveFold(); apply(f, true); syncFoldAll();
      });
    }
    syncFoldAll();
  }
  let foldAll = null;
  function syncFoldAll() {
    const cards = [...main.querySelectorAll("section.card[data-fold]")];
    const head = main.querySelector(".head");
    if (!head || cards.length < 3 || phone.matches === undefined) { if (foldAll) foldAll.remove(); foldAll = null; return; }
    if (!foldAll || !foldAll.isConnected) {
      foldAll = document.createElement("button"); foldAll.type = "button"; foldAll.className = "quiet fold-all";
      foldAll.addEventListener("click", () => {
        const some = cards.some((c) => !c.classList.contains("folded"));
        for (const c of main.querySelectorAll("section.card[data-fold]")) {
          const f = some; c.classList.toggle("folded", f);
          c.querySelector(".card-hd").setAttribute("aria-expanded", String(!f));
          const inner = c.querySelector(".card-in"); if (f) inner.setAttribute("inert", ""); else inner.removeAttribute("inert");
          if (f) folded.add(c.dataset.fold); else folded.delete(c.dataset.fold);
        }
        saveFold(); syncFoldAll();
      });
      head.append(foldAll);
    }
    foldAll.textContent = T(cards.some((c) => !c.classList.contains("folded")) ? "Collapse all" : "Expand all");
  }

  // ---------- findings: tap to read the evidence ----------
  function enhanceFindings(root) {
    for (const li of root.querySelectorAll("li.finding:not([data-ux])")) {
      li.dataset.ux = "1";
      const isProblem = li.classList.contains("bad") || li.classList.contains("warn");
      li.classList.add("fold"); if (isProblem) li.classList.add("open");
      li.tabIndex = 0; li.setAttribute("role", "button"); li.setAttribute("aria-expanded", String(isProblem));
      const flip = () => { const o = li.classList.toggle("open"); li.setAttribute("aria-expanded", String(o)); };
      li.addEventListener("click", (e) => { if (!e.target.closest("a, button")) flip(); });
      li.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && e.target === li) { e.preventDefault(); flip(); } });
    }
  }

  // ---------- chart read-out for bar charts ----------
  const tipEl = document.createElement("div"); tipEl.className = "bar-tip"; tipEl.setAttribute("role", "status"); document.body.append(tipEl);
  function enhanceBars(root) {
    for (const b of root.querySelectorAll(".bars .bar[title]:not([data-ux])")) {
      b.dataset.ux = "1"; b.dataset.tip = b.getAttribute("title"); b.removeAttribute("title");
    }
  }
  const showTip = (el, x) => { tipEl.textContent = el.dataset.tip; tipEl.classList.add("on"); tipEl.style.left = `${Math.max(6, Math.min(innerWidth - tipEl.offsetWidth - 6, x - tipEl.offsetWidth / 2))}px`; tipEl.style.top = `${el.getBoundingClientRect().top - 36}px`; };
  main.addEventListener("pointerover", (e) => { const b = e.target.closest(".bar[data-tip]"); if (b) showTip(b, e.clientX); });
  main.addEventListener("pointerdown", (e) => { const b = e.target.closest(".bar[data-tip]"); if (b) showTip(b, e.clientX); });
  main.addEventListener("pointerout", (e) => { if (e.target.closest(".bar[data-tip]")) tipEl.classList.remove("on"); });
  document.addEventListener("scroll", () => tipEl.classList.remove("on"), { passive: true });

  // ---------- numbers count up ----------
  const lastStat = new Map();
  const NUM = /^\d{1,3}(?:,\d{3})*(?:\.\d+)?$|^\d+(?:\.\d+)?$/;
  function enhanceNumbers(root, fresh) {
    const sid = screenId();
    root.querySelectorAll(".stat").forEach((el, idx) => {
      const node = [...el.childNodes].find((n) => n.nodeType === 3 && n.textContent.trim());
      if (!node || !NUM.test(node.textContent.trim())) return;
      const raw = node.textContent.trim(), to = Number(raw.replace(/,/g, "")), dec = (raw.split(".")[1] || "").length;
      const k = `${sid}#${idx}`, from = lastStat.has(k) ? lastStat.get(k) : (fresh ? 0 : to);
      lastStat.set(k, to);
      if (reduce.matches || from === to || Math.abs(to - from) < 1 && dec === 0) return;
      const fmtn = (v) => v.toLocaleString("en-US", { minimumFractionDigits: dec, maximumFractionDigits: dec });
      const t0 = performance.now(), dur = 650;
      const step = (t) => {
        const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
        node.textContent = fmtn(from + (to - from) * e);
        if (p < 1 && node.isConnected) requestAnimationFrame(step); else if (node.isConnected) node.textContent = raw;
      };
      node.textContent = fmtn(from); requestAnimationFrame(step);
    });
  }

  // ---------- after every draw ----------
  let nav = true, pending = false;
  window.addEventListener("hashchange", () => { nav = true; closeRow(); });
  function run() {
    pending = false;
    const fresh = nav; nav = false;
    obs.disconnect();
    try {
      enhanceCards(main); enhanceTables(main); enhanceFindings(main); enhanceBars(main); enhanceNumbers(main, fresh);
      if (fresh && !reduce.matches) { main.classList.remove("enter"); void main.offsetWidth; main.classList.add("enter"); }
    } finally { obs.observe(main, { childList: true }); }
  }
  const obs = new MutationObserver(() => { if (!pending) { pending = true; requestAnimationFrame(run); } });
  obs.observe(main, { childList: true });
  if (main.children.length) run();

  holdFn = () => isOpen() || !!openRow || (main.contains(document.activeElement) && /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName));

  // ---------- pull to refresh + swipe between main screens (phone) ----------
  const ptr = document.createElement("div"); ptr.className = "ptr"; ptr.setAttribute("aria-hidden", "true");
  document.body.append(ptr);
  const TABS = ["overview", "devices", "protection", "doctor"];
  (() => {
    let x0 = null, y0 = null, t0 = 0, mode = null, pull = 0, startedAtTop = false, blocked = false;
    document.addEventListener("touchstart", (e) => {
      if (!phone.matches || e.touches.length !== 1 || isOpen() || document.body.classList.contains("menu-open") || document.body.classList.contains("locked")) { x0 = null; return; }
      const t = e.touches[0]; x0 = t.clientX; y0 = t.clientY; t0 = Date.now(); mode = null; pull = 0;
      startedAtTop = window.scrollY <= 0;
      blocked = !!e.target.closest(".table-wrap, .chart, input, select, textarea, .tray, .sheet-panel, pre, .bars");
    }, { passive: true });
    document.addEventListener("touchmove", (e) => {
      if (x0 == null) return;
      const t = e.touches[0], dx = t.clientX - x0, dy = t.clientY - y0;
      if (!mode) {
        if (Math.abs(dy) > 12 && Math.abs(dy) > Math.abs(dx)) mode = "v"; else if (Math.abs(dx) > 18 && Math.abs(dx) > Math.abs(dy) * 1.8) mode = "h"; else return;
      }
      if (mode === "v" && startedAtTop && dy > 0 && window.scrollY <= 0) {
        pull = Math.min(110, dy * 0.5); ptr.classList.add("show"); ptr.classList.toggle("ready", pull > 52);
        ptr.style.transform = `translate(-50%, ${pull - 44}px)`;
        ptr.textContent = pull > 52 ? T("Release to refresh") : T("Pull to refresh");
      }
    }, { passive: true });
    document.addEventListener("touchend", (e) => {
      if (x0 == null) return;
      const t = e.changedTouches[0], dx = t.clientX - x0, dy = t.clientY - y0, quick = Date.now() - t0 < 600;
      const m = mode; x0 = null; mode = null;
      if (m === "v" && pull > 52) {
        ptr.textContent = T("Refreshing…"); ptr.classList.add("busy");
        Promise.resolve(window.render(true)).finally(() => setTimeout(() => { ptr.classList.remove("show", "ready", "busy"); ptr.style.transform = ""; }, 350));
        return;
      }
      ptr.classList.remove("show", "ready"); ptr.style.transform = "";
      if (m === "h" && !blocked && quick && Math.abs(dx) > 90 && Math.abs(dy) < 60) {
        const i = TABS.indexOf(screenId());
        if (i >= 0) { const n = i + (dx < 0 ? 1 : -1); if (n >= 0 && n < TABS.length) location.hash = "#" + TABS[n]; }
      }
    }, { passive: true });
  })();
})();
