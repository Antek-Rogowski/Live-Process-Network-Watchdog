/* Watchdog dashboard – czysty JavaScript, bez bibliotek i bez innerHTML (dane zawsze jako tekst). */
(() => {
  'use strict';

  const SLO_MS = 2000;
  const POLL_MS = 2000;
  const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];
  const SEV_COLOR = { Critical: '#ef4444', High: '#f97316', Medium: '#eab308', Low: '#38bdf8' };
  const SEV_LABEL = { Critical: 'Krytyczna', High: 'Wysoka', Medium: 'Średnia', Low: 'Niska' };
  const DECISION_LABEL = { Pending: 'oczekuje', Allowed: 'zezwolono', Terminated: 'zamknięto', Released: 'zwolniono', NotRequired: 'bez akcji' };
  const DECISION_CLASS = { Pending: 'warn', Allowed: 'ok', Terminated: 'bad', Released: 'mute', NotRequired: 'mute' };
  const RESULT_LABEL = {
    'Suspended': 'wstrzymany', 'Skipped:Audit': 'audit (bez akcji)', 'Skipped:Alert': 'alert',
    'Skipped:Log': 'log', 'Skipped:Protected': 'proces chroniony', 'Skipped:StormLimit': 'limiter burzy',
    'AccessDenied': 'brak dostępu', 'NotFound': 'proces zniknął', 'PidReused': 'PID użyty ponownie',
  };

  const state = {
    items: [], status: null, demo: false, paused: false, loaded: false,
    seen: new Set(), demoReports: new Map(), lastFocus: null,
    filters: { severities: new Set(), rule: '', decision: '', q: '' },
  };

  // ---------- pomocnicze: DOM ----------
  const $ = (selector, root = document) => root.querySelector(selector);
  const SVG_NS = 'http://www.w3.org/2000/svg';

  function build(create, tag, props, children) {
    const node = create(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.setAttribute('class', value);
      else if (key === 'text') node.textContent = value;
      else if (key === 'style') {                                             // CSSOM (nie atrybut style) – zgodne z CSP
        for (const [prop, val] of Object.entries(value)) {
          if (prop.startsWith('--')) node.style.setProperty(prop, val); else node.style[prop] = val;
        }
      }
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? '' : String(value));
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  }
  const el = (tag, props, ...children) => build((t) => document.createElement(t), tag, props, children);
  const svg = (tag, props, ...children) => build((t) => document.createElementNS(SVG_NS, t), tag, props, children);
  const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); };

  // ---------- pomocnicze: formatowanie ----------
  const pad = (n) => String(n).padStart(2, '0');
  const fmtClock = (iso) => { const d = new Date(iso); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
  const fmtDateTime = (iso) => { const d = new Date(iso); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${fmtClock(iso)}`; };
  const fmtMs = (ms) => (ms === null || ms === undefined ? '–' : `${Math.round(ms)} ms`);
  const sevColor = (severity) => SEV_COLOR[severity] || '#8a9bb8';

  function relTime(iso) {
    const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
    if (s < 5) return 'przed chwilą';
    if (s < 60) return `${s} s temu`;
    if (s < 3600) return `${Math.floor(s / 60)} min temu`;
    if (s < 86400) return `${Math.floor(s / 3600)} godz. temu`;
    return `${Math.floor(s / 86400)} d temu`;
  }

  function fmtUptime(iso) {
    const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min ${s % 60} s`;
  }

  // ---------- dane ----------
  async function getJson(url) {
    const response = await fetch(url, { cache: 'no-store' });
    if (!response.ok) { const error = new Error(`HTTP ${response.status}`); error.status = response.status; throw error; }
    return response.json();
  }

  const safeFile = (name) => typeof name === 'string' && /^[\w.-]+\.json$/.test(name);

  async function loadReport(item) {
    if (state.demo) return state.demoReports.get(item.id);
    if (!safeFile(item.file)) throw new Error('niedozwolona nazwa pliku');
    return getJson(`reports/${item.file}`);
  }

  async function refresh() {
    if (state.demo || state.paused) return;
    try {
      const index = await getJson('reports/index.json');
      state.items = Array.isArray(index.items) ? index.items : [];
      setLive('on', state.items.length ? 'na żywo' : 'na żywo · brak alertów');
    } catch (error) {
      state.items = [];
      if (error.status === 404) setLive('on', 'na żywo · czeka na pierwszy raport');
      else setLive('off', 'brak połączenia z danymi');
    }
    try { state.status = await getJson('state/status.json'); } catch { state.status = null; }
    const firstLoad = !state.loaded;
    state.loaded = true;
    render();
    if (firstLoad) openFromHash();
  }

  function setLive(mode, text) {
    const chip = $('#live');
    chip.className = `chip live ${mode}`;
    $('span', chip).textContent = text;
  }

  // ---------- render: całość ----------
  function render() {
    const filtered = applyFilters(state.items);
    renderKpis(state.items);
    renderChart(state.items);
    renderStatus(state.status);
    renderRuleOptions(state.items);
    renderRows(filtered);
    $('#count').textContent = String(filtered.length);
    $('#empty').hidden = filtered.length > 0 || !state.loaded;
    $('#foot-updated').textContent = `ostatnie odświeżenie ${fmtClock(new Date().toISOString())}`;
  }

  function applyFilters(items) {
    const { severities, rule, decision, q } = state.filters;
    const needle = q.trim().toLowerCase();
    return items.filter((i) =>
      (!severities.size || severities.has(i.severity)) &&
      (!rule || i.ruleId === rule) &&
      (!decision || i.decisionState === decision) &&
      (!needle || [i.subjectName, i.ruleName, i.ruleId, i.parentName, i.reason, String(i.subjectPid)].join(' ').toLowerCase().includes(needle)));
  }

  // ---------- KPI ----------
  function renderKpis(items) {
    $('#kpi-total').textContent = String(items.length);
    $('#kpi-total-sub').textContent = items.length ? `ostatni: ${relTime(items[0].detectedAt)}` : 'brak zdarzeń';
    $('#kpi-pending').textContent = String(items.filter((i) => i.decisionState === 'Pending').length);

    const timed = items.filter((i) => typeof i.reactionMs === 'number');
    const avg = timed.length ? timed.reduce((sum, i) => sum + i.reactionMs, 0) / timed.length : null;
    const within = timed.filter((i) => i.sloMet).length;
    $('#kpi-slo').textContent = timed.length ? `${Math.round((within / timed.length) * 100)}%` : '–';
    $('#kpi-reaction-sub').textContent = timed.length ? `cel < ${SLO_MS} ms · ${timed.length} pomiarów` : `cel < ${SLO_MS} ms`;

    const count = (decision) => items.filter((i) => i.decisionState === decision).length;
    $('#kpi-allowed').textContent = `${count('Allowed')} zezwolono`;
    $('#kpi-term').textContent = `${count('Terminated')} zamknięto`;
    $('#kpi-released').textContent = `${count('Released')} zwolniono`;
    renderGauge(avg);
  }

  function polar(cx, cy, r, deg) {
    const rad = (deg * Math.PI) / 180;
    return [cx + r * Math.cos(rad), cy - r * Math.sin(rad)];
  }

  function arc(cx, cy, r, fromDeg, toDeg) {
    const [x1, y1] = polar(cx, cy, r, fromDeg);
    const [x2, y2] = polar(cx, cy, r, toDeg);
    const large = Math.abs(fromDeg - toDeg) > 180 ? 1 : 0;
    return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${r} ${r} 0 ${large} 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
  }

  function renderGauge(avg) {
    const root = $('#gauge');
    clear(root);
    const ratio = avg === null ? 0 : Math.min(1, avg / SLO_MS);
    const color = ratio < 0.5 ? '#34d399' : ratio < 0.85 ? '#eab308' : '#ef4444';
    root.append(svg('path', { d: arc(60, 60, 48, 180, 0), fill: 'none', stroke: '#22304d', 'stroke-width': 9, 'stroke-linecap': 'round' }));
    if (ratio > 0) root.append(svg('path', { d: arc(60, 60, 48, 180, 180 - ratio * 180), fill: 'none', stroke: color, 'stroke-width': 9, 'stroke-linecap': 'round' }));
    root.append(svg('text', { x: 60, y: 54, 'text-anchor': 'middle', fill: '#e6edf7', 'font-size': 17, 'font-weight': 700 }, avg === null ? '–' : String(Math.round(avg))));
    root.append(svg('text', { x: 60, y: 67, 'text-anchor': 'middle', fill: '#8a9bb8', 'font-size': 8 }, 'ms'));
  }

  // ---------- wykres ----------
  function renderChart(items) {
    const root = $('#chart');
    clear(root);
    const W = 720, H = 170, BUCKETS = 24, TOP = 10, BOTTOM = 8;
    const times = items.map((i) => new Date(i.detectedAt).getTime());
    const end = Math.max(Date.now(), ...times, 0);
    const oldest = times.length ? Math.min(...times) : end - 3600e3;
    const span = Math.min(7 * 86400e3, Math.max(10 * 60e3, end - oldest + 1000));
    const start = end - span;
    const width = span / BUCKETS;

    const bins = Array.from({ length: BUCKETS }, () => ({ Critical: 0, High: 0, Medium: 0, Low: 0, total: 0 }));
    for (const item of items) {
      const index = Math.min(BUCKETS - 1, Math.floor((new Date(item.detectedAt).getTime() - start) / width));
      if (index >= 0 && bins[index][item.severity] !== undefined) { bins[index][item.severity]++; bins[index].total++; }
    }
    const max = Math.max(1, ...bins.map((b) => b.total));
    const plot = H - TOP - BOTTOM;

    for (let g = 0; g <= 3; g++) root.append(svg('line', { class: 'grid', x1: 0, x2: W, y1: TOP + (plot * g) / 3, y2: TOP + (plot * g) / 3 }));

    const slot = W / BUCKETS;
    bins.forEach((bin, i) => {
      let y = H - BOTTOM;
      const group = svg('g', { class: 'bar' }, svg('title', {}, `${fmtClock(new Date(start + i * width).toISOString())} – ${bin.total} alert(ów)`));
      for (const severity of ['Low', 'Medium', 'High', 'Critical']) {
        const h = (bin[severity] / max) * plot;
        if (!h) continue;
        y -= h;
        group.append(svg('rect', { x: i * slot + 3, y: y.toFixed(1), width: slot - 6, height: h.toFixed(1), rx: 3, fill: sevColor(severity) }));
      }
      root.append(group);
    });

    const fmt = span > 86400e3 ? fmtDateTime : fmtClock;
    $('#axis-from').textContent = fmt(new Date(start).toISOString());
    $('#axis-to').textContent = fmt(new Date(end).toISOString());

    const legend = $('#legend');
    clear(legend);
    for (const severity of SEVERITIES) {
      const n = items.filter((i) => i.severity === severity).length;
      legend.append(el('span', { style: { '--c': sevColor(severity) } }, `${SEV_LABEL[severity]} ${n}`));
    }
  }

  // ---------- status demona ----------
  function renderStatus(status) {
    const root = $('#status');
    clear(root);
    if (!status) {
      root.append(el('p', { class: 'muted' }, 'Brak pliku state/status.json – demon nie był jeszcze uruchomiony albo katalog state/ nie jest zamontowany.'));
      return;
    }
    const age = (Date.now() - new Date(status.updatedAt).getTime()) / 1000;
    const alive = status.state === 'running' && age < 20;
    const line = (label, value) => el('div', { class: 'status-line' }, el('span', {}, label), value);
    const pill = (text, cls) => el('span', { class: `pill ${cls || ''}` }, text);

    root.append(
      line('Stan', pill(alive ? 'działa' : status.state === 'running' ? 'brak sygnału' : 'zatrzymany', alive ? 'ok' : 'bad')),
      line('Tryb', pill(String(status.effectiveMode).toUpperCase(), status.effectiveMode === 'Enforce' ? 'bad' : 'warn')),
    );
    if (status.mode !== status.effectiveMode) root.append(el('p', { class: 'muted' }, `⚠ tryb skonfigurowany: ${status.mode} (przełączony przez limiter burzy)`));
    root.append(
      line('PID', el('span', { class: 'mono' }, String(status.pid))),
      line('Działa od', el('span', {}, alive ? fmtUptime(status.startedAt) : '–')),
      line('Reguły · kolejka', el('span', {}, `${status.ruleCount} · ${status.queueDepth}`)),
    );

    const workers = el('div', { class: 'workers' });
    for (const worker of status.workers || []) {
      const stale = worker.heartbeatAgeMs !== null && worker.heartbeatAgeMs > 15000;
      const dead = worker.state !== 'Running';
      workers.append(el('div', { class: `worker ${dead ? 'dead' : stale ? 'stale' : ''}` }, el('i'), worker.name,
        el('em', {}, worker.restarts ? `restarty: ${worker.restarts}` : `${worker.heartbeatAgeMs ?? '–'} ms`)));
    }
    root.append(workers);
  }

  // ---------- filtry i tabela ----------
  function renderRuleOptions(items) {
    const select = $('#f-rule');
    const known = new Map(items.map((i) => [i.ruleId, i.ruleName]));
    const current = select.value;
    const existing = new Set([...select.options].map((o) => o.value));
    for (const [id, name] of known) {
      if (!existing.has(id)) select.append(el('option', { value: id }, `${id} · ${name}`));
    }
    select.value = current;
  }

  function renderRows(items) {
    const body = $('#rows');
    clear(body);
    const firstLoad = state.seen.size === 0;
    for (const item of items) {
      const isNew = !firstLoad && !state.seen.has(item.id);
      body.append(buildRow(item, isNew));
    }
    state.items.forEach((i) => state.seen.add(i.id));
  }

  function buildRow(item, isNew) {
    const reaction = typeof item.reactionMs === 'number'
      ? el('div', { class: 'reaction' }, el('span', {}, fmtMs(item.reactionMs)),
        el('span', { class: `meter ${item.reactionMs > SLO_MS ? 'over' : ''}` }, el('i', { style: { width: `${Math.max(3, Math.min(100, (item.reactionMs / SLO_MS) * 100))}%` } })))
      : '–';

    const open = () => openIncident(item);
    return el('tr', {
      class: isNew ? 'is-new' : '', tabindex: 0, 'data-id': item.id,
      'aria-label': `${item.ruleId}: ${item.subjectName}, ${item.severity}`,
      onclick: open, onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } },
    },
    el('td', {}, fmtClock(item.detectedAt), el('span', { class: 'sub' }, relTime(item.detectedAt))),
    el('td', {}, el('span', { class: `badge sev-${item.severity}` }, SEV_LABEL[item.severity] || item.severity)),
    el('td', {}, el('b', {}, item.ruleId), el('span', { class: 'sub' }, item.ruleName)),
    el('td', { class: 'proc' }, el('b', {}, item.subjectName), ` (${item.subjectPid})`,
      item.parentName ? el('span', { class: 'sub' }, `← ${item.parentName}`) : null),
    el('td', {}, reaction),
    el('td', {}, el('span', { class: 'pill' }, RESULT_LABEL[item.result] || item.result)),
    el('td', {}, el('span', { class: `pill ${DECISION_CLASS[item.decisionState] || ''}` }, DECISION_LABEL[item.decisionState] || item.decisionState)));
  }

  function setupFilters() {
    const group = $('#sev-filter');
    for (const severity of SEVERITIES) {
      group.append(el('button', {
        class: 'sev-btn', type: 'button', 'aria-pressed': 'false', style: { '--c': sevColor(severity) },
        onclick: (e) => {
          const on = state.filters.severities.has(severity);
          state.filters.severities[on ? 'delete' : 'add'](severity);
          e.currentTarget.setAttribute('aria-pressed', String(!on));
          render();
        },
      }, SEV_LABEL[severity]));
    }
    $('#f-rule').addEventListener('change', (e) => { state.filters.rule = e.target.value; render(); });
    $('#f-decision').addEventListener('change', (e) => { state.filters.decision = e.target.value; render(); });
    $('#f-q').addEventListener('input', (e) => { state.filters.q = e.target.value; render(); });
  }

  // ---------- panel szczegółów ----------
  async function openIncident(item) {
    state.lastFocus = document.activeElement;
    const drawer = $('#drawer'), body = $('#drawer-body');
    $('#drawer-title').textContent = item.ruleName;
    $('#drawer-sub').textContent = `${item.id} · ${fmtDateTime(item.detectedAt)}`;
    clear(body);
    body.append(el('p', { class: 'muted' }, 'Ładowanie raportu…'));
    drawer.hidden = false;
    $('#scrim').hidden = false;
    $('#drawer-close').focus();
    history.replaceState(null, '', `#${item.id}`);   // link do incydentu można skopiować z paska adresu

    try {
      const report = await loadReport(item);
      if (!report) throw new Error('brak raportu');
      clear(body);
      renderReport(body, report);
    } catch (error) {
      clear(body);
      body.append(el('p', { class: 'muted' }, `Nie udało się wczytać raportu (${error.message}).`));
    }
  }

  function closeDrawer() {
    $('#drawer').hidden = true;
    $('#scrim').hidden = true;
    history.replaceState(null, '', location.pathname + location.search);
    if (state.lastFocus && state.lastFocus.focus) state.lastFocus.focus();
  }

  const section = (title, ...content) => el('section', { class: 'sec' }, el('h3', {}, title), ...content);
  function kv(rows) {
    const list = el('dl', { class: 'kv' });
    for (const [key, value, mono] of rows) {
      if (value === null || value === undefined || value === '') continue;
      list.append(el('dt', {}, key), el('dd', { class: mono ? 'mono' : '' }, String(value)));
    }
    return list;
  }

  function renderReport(root, report) {
    const d = report.detection, r = report.response, s = report.subject;

    root.append(el('div', { class: 'reason', style: { '--c': sevColor(d.severity) } },
      el('span', { class: `badge sev-${d.severity}` }, SEV_LABEL[d.severity] || d.severity), ' ', d.reason));

    if (d.mitre && d.mitre.length) {
      root.append(section('MITRE ATT&CK', el('div', { class: 'tags' }, d.mitre.map((t) =>
        el('a', { class: 'tag', href: `https://attack.mitre.org/techniques/${t.replace('.', '/')}/`, target: '_blank', rel: 'noopener noreferrer' }, t)))));
    }

    root.append(section('Reakcja', renderTimeline(r), kv([
      ['Zażądano', r.requested], ['Wynik', RESULT_LABEL[r.result] || r.result], ['Kod', r.status],
      ['Czas reakcji', fmtMs(r.reactionMs)], ['Cel (SLO)', `< ${r.sloMs} ms`], ['Tryb demona', report.host && report.host.mode],
    ])));

    root.append(section('Proces-sprawca', kv([
      ['Nazwa', `${s.name} (PID ${s.pid})`], ['Ścieżka', s.path, true], ['Wiersz poleceń', s.commandLine, true],
      ['Użytkownik', s.user], ['Start', s.startTime && fmtDateTime(s.startTime)], ['SHA-256', s.sha256, true],
    ])));

    const evidence = Object.entries(d.evidence || {});
    if (evidence.length) root.append(section('Dowody', kv(evidence.map(([k, v]) => [k, v, true]))));

    root.append(section(`Drzewo procesów (${report.processTree.nodeCount})`, renderTree(report.processTree),
      report.processTree.truncated ? el('p', { class: 'muted' }, 'Drzewo zostało skrócone (limit węzłów/głębokości).') : null));

    root.append(section('Decyzja użytkownika', kv([
      ['Stan', DECISION_LABEL[report.decision.state] || report.decision.state],
      ['Kiedy', report.decision.decidedAt && fmtDateTime(report.decision.decidedAt)], ['Przez', report.decision.by],
    ])));

    root.append(renderRawJson(report));
  }

  function renderTimeline(response) {
    if (typeof response.reactionMs !== 'number') return el('p', { class: 'muted' }, 'Proces nie został wstrzymany – brak pomiaru czasu reakcji.');
    const scale = Math.max(response.sloMs * 1.25, response.reactionMs * 1.1);
    return el('div', { class: 'timeline' },
      el('div', { class: 'tl-bar' }, el('i', { style: { width: `${(response.reactionMs / scale) * 100}%` } }),
        el('b', { style: { left: `${(response.sloMs / scale) * 100}%` }, title: 'granica SLO' })),
      el('div', { class: 'tl-label' }, el('span', {}, 'wykrycie 0 ms'), el('span', {}, `wstrzymanie ${fmtMs(response.reactionMs)}`), el('span', {}, `SLO ${response.sloMs} ms`)));
  }

  function containsSubject(node) { return node.isSubject || (node.children || []).some(containsSubject); }

  function renderTree(tree) {
    const big = tree.nodeCount > 25;
    const list = el('ul', { class: 'tree', role: 'tree' });
    for (const root of tree.roots) list.append(renderNode(root, 0, big));
    return list;
  }

  function renderNode(node, depth, big) {
    const hasKids = node.children && node.children.length > 0;
    const collapsed = hasKids && big && depth >= 1 && !containsSubject(node);
    const li = el('li', { class: collapsed ? 'collapsed' : '', role: 'treeitem' });
    const toggle = el('button', {
      class: `tog ${hasKids ? '' : 'leaf'}`, type: 'button', 'aria-label': 'Zwiń lub rozwiń', 'aria-expanded': String(!collapsed),
      onclick: () => { const c = li.classList.toggle('collapsed'); toggle.setAttribute('aria-expanded', String(!c)); toggle.textContent = c ? '▸' : '▾'; },
    }, hasKids ? (collapsed ? '▸' : '▾') : '');
    li.append(el('div', { class: `node ${node.isSubject ? 'subject' : ''}` }, toggle,
      el('span', { class: 'nm', title: node.path || node.name }, node.name), el('span', { class: 'pid' }, `PID ${node.pid}`),
      el('span', { class: `st ${node.state}` }, node.isSubject && node.state === 'suspended' ? 'wstrzymany' : node.state)));
    if (node.isSubject && node.commandLine) li.append(el('div', { class: 'cmd' }, node.commandLine));
    if (hasKids) li.append(el('ul', {}, node.children.map((c) => renderNode(c, depth + 1, big))));
    return li;
  }

  function renderRawJson(report) {
    const text = JSON.stringify(report, null, 2);
    const pre = el('pre', { class: 'json', hidden: true }, text);
    const toggle = el('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', onclick: () => { pre.hidden = !pre.hidden; toggle.setAttribute('aria-pressed', String(!pre.hidden)); } }, 'Pokaż JSON');
    const copy = el('button', { class: 'btn', type: 'button', onclick: async () => {
      try { await navigator.clipboard.writeText(text); copy.textContent = 'Skopiowano ✓'; } catch { copy.textContent = 'Nie udało się'; }
      setTimeout(() => { copy.textContent = 'Kopiuj JSON'; }, 1500);
    } }, 'Kopiuj JSON');
    const download = el('button', { class: 'btn', type: 'button', onclick: () => {
      const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
      const a = el('a', { href: url, download: `${report.id}.json` });
      document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    } }, 'Pobierz JSON');
    return section('Surowy raport', el('div', { class: 'actions' }, toggle, copy, download), pre);
  }

  // ---------- tryb demo ----------
  function mulberry32(seed) {
    return () => { seed |= 0; seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  }

  const DEMO_RULES = [
    { id: 'R001', name: 'Powłoka uruchomiona przez przeglądarkę', type: 'ProcessLineage', severity: 'High', mitre: ['T1059'], pairs: [['chrome.exe', 'powershell.exe'], ['msedge.exe', 'cmd.exe'], ['firefox.exe', 'cmd.exe']] },
    { id: 'R002', name: 'Powłoka uruchomiona przez pakiet Office', type: 'ProcessLineage', severity: 'Critical', mitre: ['T1204.002', 'T1059'], pairs: [['winword.exe', 'powershell.exe'], ['excel.exe', 'cmd.exe'], ['outlook.exe', 'powershell.exe']] },
    { id: 'R003', name: 'Połączenie z publicznym IP bez zapytania DNS', type: 'UnresolvedConnection', severity: 'Medium', mitre: ['T1071'], procs: ['updater.exe', 'svc_helper.exe', 'invoice_viewer.exe', 'pdfconv.exe'] },
    { id: 'R004', name: 'Nagły skok operacji zapisu I/O', type: 'IoWriteSpike', severity: 'Critical', mitre: ['T1486'], procs: ['locker.exe', 'cryptsvc32.exe', 'filesync_tool.exe'] },
  ];

  function demoTree(rule, subject, parent, rand, pid) {
    const node = (name, id, ppid, extra = {}) => ({ pid: id, ppid, name, path: `C:\\Windows\\System32\\${name}`, commandLine: null, startTime: null, state: 'running', isSubject: false, children: [], ...extra });
    const subjectNode = node(subject, pid, pid - 40, { isSubject: true, state: 'suspended', commandLine: `${subject} -NoProfile -EncodedCommand SQBFAFgAIAAo…` });
    subjectNode.children = ['whoami.exe', 'curl.exe'].slice(0, 1 + Math.floor(rand() * 2)).map((n, i) => node(n, pid + 3 + i, pid, { state: 'exited' }));
    if (!parent) return { nodeCount: 1 + subjectNode.children.length, truncated: false, roots: [subjectNode] };
    const parentNode = node(parent, pid - 40, 1000, { path: `C:\\Program Files\\${parent}`, children: [subjectNode] });
    parentNode.children.push(node('splwow64.exe', pid - 12, pid - 40));
    return { nodeCount: 3 + subjectNode.children.length, truncated: false, roots: [parentNode] };
  }

  function makeDemo() {
    const rand = mulberry32(2026);
    const now = Date.now();
    const items = [], reports = new Map();
    for (let n = 0; n < 44; n++) {
      const rule = DEMO_RULES[Math.floor(rand() * DEMO_RULES.length)];
      const age = n < 2 ? n * 11e3 + 6e3 : (n * 3.9 + rand() * 3) * 60e3;
      const detected = new Date(now - age).toISOString();
      const pair = rule.pairs ? rule.pairs[Math.floor(rand() * rule.pairs.length)] : null;
      const subject = pair ? pair[1] : rule.procs[Math.floor(rand() * rule.procs.length)];
      const parent = pair ? pair[0] : null;
      const pid = 1200 + Math.floor(rand() * 18000);
      const reactionMs = rand() < 0.07 ? 2150 + Math.floor(rand() * 400) : rand() < 0.18 ? 900 + Math.floor(rand() * 900) : 12 + Math.floor(rand() * 160);
      const audit = rand() < 0.12;
      const decision = audit ? 'NotRequired' : n < 2 ? 'Pending' : ['Allowed', 'Terminated', 'Terminated', 'Released'][Math.floor(rand() * 4)];
      const id = `${detected.replace(/[-:]/g, '').slice(0, 15)}Z-${Math.floor(rand() * 65535).toString(16).padStart(4, '0')}`;
      const reason = pair ? `${parent} uruchomił ${subject}` : rule.type === 'IoWriteSpike' ? `${subject} wykonuje ${(18000 + Math.floor(rand() * 90000)).toLocaleString('pl-PL')} zapisów/s (próg 1 500)` : `${subject} łączy się z 45.${Math.floor(rand() * 200)}.${Math.floor(rand() * 250)}.${Math.floor(rand() * 250)}:443 bez wcześniejszego zapytania DNS`;
      const result = audit ? 'Skipped:Audit' : 'Suspended';
      const evidence = pair ? { parentName: parent, parentPid: pid - 40, parentPath: `C:\\Program Files\\${parent}`, childName: subject }
        : rule.type === 'IoWriteSpike' ? { writeOpsPerSec: 42000, writeBytesPerSec: 21504000, baselineOps: 0 } : { remoteAddress: '45.33.32.156', remotePort: 443 };
      const report = {
        schemaVersion: 1, id, generatedAt: detected,
        host: { name: 'DEMO-PC', user: 'DEMO-PC\\student', os: 'Microsoft Windows 11 Pro', psVersion: '5.1.26100', mode: audit ? 'Audit' : 'Enforce' },
        detection: { ruleId: rule.id, ruleName: rule.name, ruleType: rule.type, severity: rule.severity, mitre: rule.mitre, reason, detectedAt: detected, evidence },
        response: { requested: 'Suspend', result, status: 0, suspendedAt: audit ? null : detected, reactionMs: audit ? null : reactionMs, sloMs: SLO_MS, sloMet: audit ? null : reactionMs < SLO_MS },
        decision: { state: decision, decidedAt: decision === 'Pending' || decision === 'NotRequired' ? null : detected, by: decision === 'Released' ? 'daemon-shutdown' : decision === 'Pending' || decision === 'NotRequired' ? null : 'toast' },
        subject: { pid, name: subject, path: `C:\\Users\\student\\AppData\\Local\\Temp\\${subject}`, commandLine: `"${subject}" -NoProfile -EncodedCommand SQBFAFgA…`, user: 'DEMO-PC\\student', startTime: detected, sha256: 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855' },
        processTree: demoTree(rule, subject, parent, rand, pid),
      };
      reports.set(id, report);
      items.push({ id, file: `${id}.json`, detectedAt: detected, ruleId: rule.id, ruleName: rule.name, severity: rule.severity, subjectName: subject, subjectPid: pid, parentName: parent, reason, reactionMs: report.response.reactionMs, sloMet: report.response.sloMet, result, decisionState: decision });
    }
    items.sort((a, b) => b.detectedAt.localeCompare(a.detectedAt));
    const status = {
      state: 'running', pid: 4242, startedAt: new Date(now - 5.5 * 3600e3).toISOString(), updatedAt: new Date(now).toISOString(), mode: 'Enforce', effectiveMode: 'Enforce',
      ruleCount: 4, pendingIncidents: 2, queueDepth: 0,
      workers: ['ProcessMonitor', 'Sampler', 'Analyzer', 'Reporter', 'ActionServer'].map((name) => ({ name, state: 'Running', restarts: 0, heartbeatAgeMs: 40 + Math.floor(rand() * 400) })),
    };
    return { items, reports, status };
  }

  function setDemo(on) {
    state.demo = on;
    $('#demo').setAttribute('aria-pressed', String(on));
    $('#demo').textContent = on ? 'Wyjdź z trybu demo' : 'Dane demo';
    state.seen.clear();
    if (on) {
      const demo = makeDemo();
      state.items = demo.items; state.demoReports = demo.reports; state.status = demo.status; state.loaded = true;
      setLive('demo', 'tryb demo (dane przykładowe)');
      render();
      openFromHash();
    } else { setLive('off', 'łączenie…'); refresh(); }
  }

  // Deep-link: #<id incydentu> albo #latest otwiera panel szczegółów.
  function openFromHash() {
    const wanted = decodeURIComponent(location.hash.slice(1));
    if (!wanted || !state.items.length) return;
    const item = wanted === 'latest' ? state.items[0] : state.items.find((i) => i.id === wanted);
    if (item && $('#drawer').hidden) openIncident(item);
  }

  // ---------- start ----------
  function init() {
    setupFilters();
    $('#drawer-close').addEventListener('click', closeDrawer);
    $('#scrim').addEventListener('click', closeDrawer);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('#drawer').hidden) closeDrawer(); });
    window.addEventListener('hashchange', openFromHash);
    $('#demo').addEventListener('click', () => setDemo(!state.demo));
    $('#empty-demo').addEventListener('click', () => setDemo(true));
    $('#pause').addEventListener('click', (e) => {
      state.paused = !state.paused;
      e.currentTarget.setAttribute('aria-pressed', String(state.paused));
      e.currentTarget.textContent = state.paused ? 'Wznów odświeżanie' : 'Wstrzymaj odświeżanie';
      if (!state.paused) refresh();
    });

    renderGauge(null);
    if (new URLSearchParams(location.search).has('demo')) setDemo(true);
    else refresh();
    setInterval(refresh, POLL_MS);
    setInterval(() => { if (state.loaded && !state.demo) render(); }, 15000);   // odśwież "x min temu"
  }

  init();
})();
