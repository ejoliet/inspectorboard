// inspectorboard viewer. No network, no deps. All ordering and text comes from report.json.
(async () => {
  const $ = (id) => document.getElementById(id);

  const raw = Uint8Array.from(atob($('data').textContent.trim()), (c) => c.charCodeAt(0));
  const stream = new Blob([raw]).stream().pipeThrough(new DecompressionStream('gzip'));
  const report = JSON.parse(await new Response(stream).text());

  const SEVERITIES = report.severityOrder;
  const MARK_LABELS = {
    verified: 'verified', awaiting_rescan: 'awaiting rescan',
    still_open_reboot: 'still open: reboot likely', working: 'working',
    still_open_not_upgraded: 'still open: not upgraded', still_open: 'still open',
  };
  const PAGE = 60; // cards rendered per group before the observer asks for more

  const byInstance = new Map();
  for (const instance of report.instances) byInstance.set(instance.id, instance);
  const byKey = new Map();
  for (const finding of report.findings) byKey.set(finding.key, finding);

  const findingsFor = (instance) => instance.findingKeys.map((k) => byKey.get(k)).filter(Boolean);
  const searchIndex = new Map();
  const exploitable = new Set();
  const packagesOf = new Map();
  for (const instance of report.instances) {
    const rows = findingsFor(instance);
    if (instance.kev || rows.some((row) => row.exploitAvailable === 'YES')) exploitable.add(instance.id);
    const words = [instance.id, instance.name || '', instance.amiId || '', instance.platform || ''];
    for (const row of rows) {
      words.push(row.vulnId || '');
      for (const pkg of row.packages) words.push(pkg.name || '');
    }
    searchIndex.set(instance.id, words.join(' ').toLowerCase());
    packagesOf.set(instance.id, new Set(rows.flatMap((row) => row.packages.map((p) => p.name))));
  }

  // ---- marks held in the browser; the CLI owns state.json (README mark lifecycle)
  const LOCAL_KEY = `inspectorboard:${report.account}:${report.region}`;
  const localMarks = JSON.parse(localStorage.getItem(LOCAL_KEY) || '{}');
  const markOf = (instance) => localMarks[instance.id] || instance.mark || null;
  const saveMarks = () => {
    localStorage.setItem(LOCAL_KEY, JSON.stringify(localMarks));
    renderStrips();
    render();
  };

  // ---- URL hash state
  const state = { q: '', pkg: null, sev: new Set(), fix: false, kev: false, run: false, view: 'severity', i: null, cve: null };
  function readHash() {
    const params = new URLSearchParams(location.hash.slice(1));
    state.q = params.get('q') || '';
    state.pkg = params.get('pkg');
    state.sev = new Set((params.get('sev') || '').split(',').filter(Boolean));
    state.fix = params.get('fix') === '1';
    state.kev = params.get('kev') === '1';
    state.run = params.get('run') === '1';
    state.view = params.get('view') === 'ami' ? 'ami' : 'severity';
    state.i = params.get('i');
    state.cve = params.get('cve');
  }
  function writeHash() {
    const params = new URLSearchParams();
    if (state.q) params.set('q', state.q);
    if (state.pkg) params.set('pkg', state.pkg);
    if (state.sev.size) params.set('sev', [...state.sev].join(','));
    for (const flag of ['fix', 'kev', 'run']) if (state[flag]) params.set(flag, '1');
    if (state.view === 'ami') params.set('view', 'ami');
    if (state.i) params.set('i', state.i);
    if (state.cve) params.set('cve', state.cve);
    history.replaceState(null, '', `#${params}`);
  }

  // ---- small builders
  function el(tag, props = {}, children = []) {
    const node = Object.assign(document.createElement(tag), props);
    for (const child of [].concat(children)) {
      if (child) node.append(child.nodeType ? child : document.createTextNode(child));
    }
    return node;
  }
  function link(href, text) {
    if (!/^https?:\/\//i.test(href || '')) return el('span', { textContent: text || href || '' });
    return el('a', { href, textContent: text || href, target: '_blank', rel: 'noopener noreferrer' });
  }
  function ago(iso) {
    if (!iso) return 'never';
    const hours = (Date.now() - Date.parse(iso)) / 3.6e6;
    if (!isFinite(hours)) return String(iso);
    if (hours < 48) return `${Math.round(hours)} h ago`;
    return `${Math.round(hours / 24)} d ago`;
  }
  const copy = (text, button) => {
    navigator.clipboard.writeText(text).then(() => {
      const was = button.textContent;
      button.textContent = 'Copied';
      setTimeout(() => { button.textContent = was; }, 1200);
    });
  };

  // ---- filtering
  function matches(instance) {
    // a chip means "has findings at this severity", not "worst is this severity"
    if (state.sev.size && ![...state.sev].some((s) => instance.counts[s])) return false;
    if (state.kev && !exploitable.has(instance.id)) return false;
    if (state.run && instance.state !== 'running') return false;
    if (state.fix && !(instance.fixPct > 0)) return false;
    if (state.pkg && !packagesOf.get(instance.id).has(state.pkg)) return false;
    if (state.q && !searchIndex.get(instance.id).includes(state.q.toLowerCase())) return false;
    return true;
  }

  // ---- cards
  function severityBar(instance) {
    const total = Object.values(instance.counts).reduce((a, b) => a + b, 0) || 1;
    const bar = el('div', { className: 'sevbar' });
    for (const severity of SEVERITIES) {
      const count = instance.counts[severity];
      if (!count) continue;
      const part = el('div');
      part.style.width = `${(count / total) * 100}%`;
      part.style.background = `var(--${severity})`;
      part.title = `${severity}: ${count}`;
      bar.append(part);
    }
    return bar;
  }

  function card(instance) {
    const rows = findingsFor(instance);
    const top = rows.slice(0, 3).map((row) => `${row.vulnId} · ${row.packages[0].name}`);
    const mark = markOf(instance);
    const node = el('button', { className: 'card', type: 'button' }, [
      el('h3', { textContent: instance.name || instance.id }),
      el('div', { className: 'muted', textContent: instance.name ? instance.id : '' }),
      el('div', { className: 'muted', textContent: [instance.platform, instance.amiId, instance.state].filter(Boolean).join(' · ') }),
      severityBar(instance),
      el('div', { className: 'badges' }, [
        el('span', { className: 'badge sev', textContent: `${instance.maxSeverity} ${Object.values(instance.counts).reduce((a, b) => a + b, 0)}` }),
        instance.kev ? el('span', { className: 'badge', textContent: 'KEV' }) : null,
        instance.rebootLikely ? el('span', { className: 'badge', textContent: 'reboot likely' }) : null,
        mark ? el('span', { className: 'badge', textContent: MARK_LABELS[mark.status] || mark.value || 'marked' }) : null,
      ]),
      el('div', { className: 'muted', textContent: `fix available ${Math.round(instance.fixPct * 100)}% · scanned ${ago(instance.scan.lastScannedAt)}` }),
      el('ul', { className: 'cve-list' }, top.map((text) => el('li', { textContent: text }))),
    ]);
    node.querySelector('.badge.sev').style.background = `var(--${instance.maxSeverity})`;
    node.dataset.id = instance.id;
    node.addEventListener('click', () => openPanel(instance.id));
    return node;
  }

  function lazyGrid(instances) {
    const grid = el('div', { className: 'grid' });
    let shown = 0;
    const sentinel = el('div');
    const more = () => {
      for (const instance of instances.slice(shown, shown + PAGE)) grid.append(card(instance));
      shown = Math.min(shown + PAGE, instances.length);
      if (shown >= instances.length) observer.disconnect();
    };
    const observer = new IntersectionObserver((entries) => { if (entries[0].isIntersecting) more(); });
    more();
    grid.append(sentinel);
    observer.observe(sentinel);
    return grid;
  }

  // ---- strips above the groups
  function renderStrips() {
    const strips = $('strips');
    strips.textContent = '';
    const partial = report.status.partial || [];
    if (partial.length) {
      strips.append(el('div', { className: 'strip warn' }, [
        el('h3', { textContent: 'Partial data — this report is incomplete' }),
        el('ul', {}, partial.map((item) => el('li', { textContent: String(item) }))),
      ]));
    }
    const missing = SEVERITIES.filter((s) => !(report.status.severities || SEVERITIES).includes(s));
    if (missing.length) {
      strips.append(el('div', { className: 'strip warn' }, [
        el('h3', { textContent: 'Not collected' }),
        el('div', { textContent: `${missing.join(', ')} were never fetched; this is not a clean bill of health.` }),
      ]));
    }
    if (report.unscanned.length) {
      const byReason = new Map();
      for (const row of report.unscanned) {
        if (!byReason.has(row.reason)) byReason.set(row.reason, []);
        byReason.get(row.reason).push(row.name || row.id);
      }
      const details = [...byReason].map(([reason, names]) => el('details', {}, [
        el('summary', { textContent: `${reason} — ${names.length}` }),
        el('ul', {}, names.map((name) => el('li', { textContent: name }))),
      ]));
      strips.append(el('div', { className: 'strip warn' }, [
        el('h3', { textContent: `Unscanned instances (${report.unscanned.length}) — no findings, so no remediation` }),
        ...details,
      ]));
    }
    const resolved = report.resolvedSinceLastRun || { count: 0 };
    if (resolved.count) {
      strips.append(el('div', { className: 'strip' }, [
        el('h3', { textContent: `Resolved since last run: ${resolved.count}` }),
      ]));
    }
    const ranking = (report.packageRanking || []).slice(0, 10);
    if (ranking.length) {
      strips.append(el('div', { className: 'strip' }, [
        el('h3', { textContent: 'Fix one package, close N findings' }),
        el('div', { className: 'rank' }, ranking.map((group) => {
          const button = el('button', { className: 'chip', type: 'button', textContent: `${group.package} · ${group.findings} · ${group.instances} hosts` });
          button.setAttribute('aria-pressed', String(state.pkg === group.package));
          button.addEventListener('click', () => {
            state.pkg = state.pkg === group.package ? null : group.package;  // click again to clear
            writeHash();
            renderStrips();
            render();
          });
          return button;
        })),
      ]));
    }
    if (Object.keys(localMarks).length) {
      const button = el('button', { className: 'btn', type: 'button', textContent: 'Export state' });
      button.addEventListener('click', exportState);
      strips.append(el('div', { className: 'strip warn' }, [
        el('h3', { textContent: `${Object.keys(localMarks).length} unsaved marks in this browser` }),
        el('div', { className: 'row' }, [
          el('span', { textContent: 'Export, then: inspectorboard state import <file>' }), button,
        ]),
      ]));
    }
  }

  function exportState() {
    const marks = {};
    for (const [id, mark] of Object.entries(localMarks)) {
      marks[id] = { value: mark.value, markedAt: mark.markedAt, keysAtMark: mark.keysAtMark, note: '' };
    }
    const payload = { schema: 1, account: report.account, region: report.region, marks, accepted: {}, verified: {} };
    const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }));
    const anchor = el('a', { href: url, download: `inspectorboard-state-${report.account}-${report.region}.json` });
    anchor.click();
    URL.revokeObjectURL(url);
  }

  // ---- groups
  function render() {
    const groups = $('groups');
    groups.textContent = '';
    const visible = report.instances.filter(matches);
    $('empty').hidden = visible.length > 0;
    $('count').textContent = visible.length === report.instances.length
      ? `${visible.length} instances`
      : `${visible.length} of ${report.instances.length} instances`;

    if (state.view === 'ami') {
      const ids = new Set(visible.map((i) => i.id));
      for (const group of report.amiGroups) {
        const members = group.instances.filter((id) => ids.has(id)).map((id) => byInstance.get(id));
        if (!members.length) continue;
        groups.append(el('div', { className: 'group-head' }, [
          el('h2', { textContent: `${group.amiId || 'unknown AMI'} — ${members.length} instances` }),
          el('span', { className: 'muted', textContent: group.packages.slice(0, 6).join(', ') }),
        ]));
        groups.append(lazyGrid(members));
      }
      const grouped = new Set(report.amiGroups.flatMap((g) => g.instances));
      const rest = visible.filter((i) => !grouped.has(i.id));
      if (rest.length) {
        groups.append(el('div', { className: 'group-head' }, [el('h2', { textContent: `Ungrouped — ${rest.length}` })]));
        groups.append(lazyGrid(rest));
      }
      return;
    }

    for (const severity of SEVERITIES) {
      const members = visible.filter((instance) => instance.maxSeverity === severity);
      if (!members.length) continue;
      const head = el('div', { className: 'group-head' }, [
        el('h2', { textContent: `${severity} — ${members.length} instances` }),
      ]);
      head.querySelector('h2').style.color = `var(--${severity})`;
      groups.append(head, lazyGrid(members));
    }
  }

  // ---- detail panel
  let lastFocus = null;
  function openPanel(instanceId, vulnId) {
    const instance = byInstance.get(instanceId);
    if (!instance) return;
    lastFocus = document.activeElement;
    state.i = instanceId;
    state.cve = vulnId || null;
    writeHash();
    $('panelTitle').textContent = instance.name ? `${instance.name} (${instance.id})` : instance.id;
    $('scrim').hidden = false;
    $('panel').hidden = false;
    document.body.classList.add('panel-open');
    $('panelBody').scrollTop = 0;
    showTab(state.cve ? 'cve' : 'instance');
    $('panelClose').focus();
  }
  function closePanel() {
    $('scrim').hidden = true;
    $('panel').hidden = true;
    document.body.classList.remove('panel-open');
    state.i = null;
    state.cve = null;
    writeHash();
    if (lastFocus) lastFocus.focus();
  }

  function showTab(name) {
    for (const tab of document.querySelectorAll('.tab')) {
      tab.setAttribute('aria-selected', String(tab.dataset.tab === name));
    }
    const instance = byInstance.get(state.i);
    const body = $('panelBody');
    body.textContent = '';
    if (!instance) return;
    body.append(name === 'cve' ? cveTab(instance) : instanceTab(instance));
  }

  function instanceTab(instance) {
    const mark = markOf(instance);
    const console_ = `https://console.aws.amazon.com/ec2/v2/home?region=${report.region}#InstanceDetails:instanceId=${instance.id}`;
    const session = `https://console.aws.amazon.com/systems-manager/session-manager/${instance.id}?region=${report.region}`;
    const wrap = el('div', { className: 'finding' }, [
      el('dl', {}, [
        el('dt', { textContent: 'platform' }), el('dd', { textContent: `${instance.platform || '—'} (${instance.family})` }),
        el('dt', { textContent: 'state' }), el('dd', { textContent: instance.state || '—' }),
        el('dt', { textContent: 'AMI' }), el('dd', { textContent: instance.amiId || '—' }),
        el('dt', { textContent: 'scan' }), el('dd', { textContent: `${instance.scan.status || '—'} · ${instance.scan.mode || '—'} · scanned ${ago(instance.scan.lastScannedAt)}` }),
        el('dt', { textContent: 'reboot' }), el('dd', { textContent: instance.rebootLikely ? `likely (${(instance.rebootPackages || []).join(', ')})` : 'not indicated' }),
        el('dt', { textContent: 'mark' }), el('dd', { textContent: mark ? `${mark.value} — ${MARK_LABELS[mark.status] || 'pending — run inspectorboard to verify'}` : 'none' }),
      ]),
      el('div', { className: 'row' }, [link(console_, 'EC2 console'), link(session, 'Session Manager')]),
    ]);

    const buttons = el('div', { className: 'row' });
    for (const value of ['working', 'remediated', 'clear']) {
      const button = el('button', { className: 'btn', type: 'button', textContent: value });
      button.addEventListener('click', () => {
        if (value === 'clear') delete localMarks[instance.id];
        else localMarks[instance.id] = { value, markedAt: new Date().toISOString(), keysAtMark: instance.findingKeys, status: null };
        saveMarks();
        showTab('instance');
      });
      buttons.append(button);
    }

    const out = el('div', {}, [wrap, el('h3', { textContent: 'Marks' }), buttons]);

    if (instance.script) {
      const copyButton = el('button', { className: 'btn', type: 'button', textContent: 'Copy script' });
      copyButton.addEventListener('click', () => copy(instance.script, copyButton));
      const download = el('button', { className: 'btn', type: 'button', textContent: 'Download .sh' });
      download.addEventListener('click', () => {
        const url = URL.createObjectURL(new Blob([instance.script], { type: 'text/x-shellscript' }));
        el('a', { href: url, download: `fix-${instance.id}.sh` }).click();
        URL.revokeObjectURL(url);
      });
      out.append(el('h3', { textContent: 'Fix script (review before running)' }),
        el('div', { className: 'row' }, [copyButton, download]),
        el('pre', { textContent: instance.script }));
    } else {
      out.append(el('h3', { textContent: 'Fix script' }),
        el('p', { className: 'muted', textContent: 'No script for this platform family. See the Inspector remediation text on the CVE tab.' }));
    }

    // text comes from the report; the viewer never builds AWS commands (invariant 5)
    const rescan = instance.rescanCommands || '';
    const rescanCopy = el('button', { className: 'btn', type: 'button', textContent: 'Copy' });
    rescanCopy.addEventListener('click', () => copy(rescan, rescanCopy));
    out.append(el('h3', { textContent: `Rescan (agent-based ETA ${report.rescan.agentBasedEta}, agentless ${report.rescan.agentlessEta})` }),
      el('div', { className: 'row' }, [rescanCopy]), el('pre', { textContent: rescan }));
    return out;
  }

  function cveTab(instance) {
    const rows = findingsFor(instance);
    const out = el('div', {}, [el('p', { className: 'muted', textContent: `${rows.length} findings` })]);
    for (const row of rows.slice(0, 200)) {
      const pkg = row.packages[0] || {};
      const node = el('div', { className: 'finding' }, [
        el('div', { className: 'row' }, [
          el('span', { className: 'badge sev', textContent: row.severity }),
          el('strong', { textContent: row.vulnId }),
          row.kev ? el('span', { className: 'badge', textContent: 'KEV' }) : null,
          row.exploitAvailable === 'YES' ? el('span', { className: 'badge', textContent: 'exploit' }) : null,
          row.fixAvailable === 'NO' ? el('span', { className: 'badge', textContent: 'no fix' }) : null,
        ]),
        el('div', { textContent: row.title || '' }),
        el('dl', {}, [
          el('dt', { textContent: 'package' }), el('dd', { textContent: `${pkg.name} ${pkg.installed || '?'} → ${pkg.fixedIn || 'no fix'}` }),
          el('dt', { textContent: 'cvss' }), el('dd', { textContent: row.cvss ? `${row.cvss.score} ${row.cvss.vector || ''} (${row.cvss.source || ''})` : '—' }),
          el('dt', { textContent: 'epss' }), el('dd', { textContent: row.epss == null ? '—' : String(row.epss) }),
        ]),
        row.remediationText ? el('div', { className: 'muted', textContent: row.remediationText }) : null,
        el('div', { className: 'row' }, [row.sourceUrl ? link(row.sourceUrl, 'advisory') : null,
          ...(row.refs || []).slice(0, 4).map((href) => link(href))]),
      ]);
      node.querySelector('.badge.sev').style.background = `var(--${row.severity})`;
      out.append(node);
    }
    if (rows.length > 200) out.append(el('p', { className: 'muted', textContent: `… ${rows.length - 200} more; use search to narrow.` }));
    return out;
  }

  // ---- controls
  function buildControls() {
    const counts = {};
    for (const instance of report.instances) {
      for (const severity of SEVERITIES) {
        if (instance.counts[severity]) counts[severity] = (counts[severity] || 0) + 1;
      }
    }
    const chips = $('chips');
    for (const severity of SEVERITIES) {
      if (!counts[severity]) continue;
      const chip = el('button', { className: 'chip', type: 'button', textContent: `${severity} ${counts[severity]}` });
      chip.setAttribute('aria-pressed', String(state.sev.has(severity)));
      chip.style.borderColor = `var(--${severity})`;
      chip.addEventListener('click', () => {
        state.sev.has(severity) ? state.sev.delete(severity) : state.sev.add(severity);
        chip.setAttribute('aria-pressed', String(state.sev.has(severity)));
        writeHash();
        render();
      });
      chips.append(chip);
    }
    const toggles = $('toggles');
    for (const [flag, label] of [['fix', 'fix available'], ['kev', 'exploit / KEV'], ['run', 'running only']]) {
      const button = el('button', { className: 'chip', type: 'button', textContent: label });
      button.setAttribute('aria-pressed', String(state[flag]));
      button.addEventListener('click', () => {
        state[flag] = !state[flag];
        button.setAttribute('aria-pressed', String(state[flag]));
        writeHash();
        render();
      });
      toggles.append(button);
    }
  }

  // ---- keyboard
  function focusCard(step) {
    const cards = [...document.querySelectorAll('.card')];
    if (!cards.length) return;
    const index = cards.indexOf(document.activeElement);
    cards[Math.max(0, Math.min(cards.length - 1, index + step))].focus();
  }
  document.addEventListener('keydown', (event) => {
    if (event.target.tagName === 'INPUT' || event.target.tagName === 'TEXTAREA') {
      if (event.key === 'Escape') event.target.blur();
      return;
    }
    if (event.key === '/') { event.preventDefault(); $('search').focus(); }
    else if (event.key === 'j') focusCard(1);
    else if (event.key === 'k') focusCard(-1);
    else if (event.key === 'Escape' && !$('panel').hidden) closePanel();
    else if (event.key === '?') $('shortcuts').showModal();
    else if (event.key === 'c' && !$('panel').hidden) {
      const instance = byInstance.get(state.i);
      if (instance && instance.script) copy(instance.script, $('panelClose'));
    }
  });

  // ---- boot
  readHash();
  $('title').textContent = `${report.account} · ${report.region} · ${report.instances.length} instances · ${report.findings.length} findings · generated ${ago(report.generatedAt)}`;
  $('title').title = report.generatedAt;
  $('search').value = state.q;
  $('search').addEventListener('input', (event) => { state.q = event.target.value; writeHash(); render(); });
  $('viewToggle').addEventListener('click', (event) => {
    state.view = state.view === 'ami' ? 'severity' : 'ami';
    event.target.setAttribute('aria-pressed', String(state.view === 'ami'));
    writeHash();
    render();
  });
  $('viewToggle').setAttribute('aria-pressed', String(state.view === 'ami'));
  $('help').addEventListener('click', () => $('shortcuts').showModal());
  $('panelClose').addEventListener('click', closePanel);
  $('scrim').addEventListener('click', closePanel);
  for (const tab of document.querySelectorAll('.tab')) {
    tab.addEventListener('click', () => showTab(tab.dataset.tab));
  }
  window.addEventListener('hashchange', () => { readHash(); render(); });

  buildControls();
  renderStrips();
  render();
  if (state.i) openPanel(state.i, state.cve);
})();
