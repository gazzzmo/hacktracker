/* Hack Tracker client. Reads data/incidents.json and renders the filterable list.
   No dependencies, no build step. */

const DATA_URL = 'data/incidents.json';
const PAGE = 60;
const STEP = 60;

const RISK = new Set(['Government IDs', 'Financial accounts', 'Payment cards', 'Health records', 'Passwords', 'Biometrics', 'Private messages']);
const CHIP_ORDER = [
  'Passwords', 'Government IDs', 'Financial accounts', 'Payment cards', 'Health records',
  'Email addresses', 'Phone numbers', 'Postal addresses', 'Dates of birth',
  'Private messages', 'Employment data', 'Business & IP', 'Other personal data',
];

const state = {
  q: '',
  data: '',
  source: '',
  kind: '',
  period: '3y',
  sort: 'newest',
  limit: PAGE,
  open: null,
};

const els = {};
let ALL = [];
let META = {};

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function num(value) {
  if (!value) return '0';
  return value.toLocaleString('en-AU');
}

function compact(value) {
  if (!value) return '0';
  const units = [[1e12, 'trillion'], [1e9, 'billion'], [1e6, 'million'], [1e3, 'thousand']];
  for (const [size, name] of units) {
    if (value >= size) {
      const n = value / size;
      return (n >= 100 ? Math.round(n) : n.toFixed(1).replace(/\.0$/, '')) + ' ' + name;
    }
  }
  return String(value);
}

function fmtDate(iso) {
  if (!iso) return 'undated';
  const parts = iso.slice(0, 10).split('-');
  if (parts.length !== 3) return iso;
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const m = months[parseInt(parts[1], 10) - 1] || '';
  return `${parseInt(parts[2], 10)} ${m} ${parts[0]}`;
}

function badgeFor(item) {
  if (item.kind === 'breach') return { text: item.confidence === 'confirmed' ? 'Verified' : 'Reported', cls: 'verified' };
  if (item.kind === 'disclosure') return { text: '8-K filed', cls: 'disclosed' };
  if (item.kind === 'extortion') return { text: 'Claimed', cls: 'claimed' };
  return { text: 'Reported', cls: '' };
}

function sourceList(item) {
  return (item.sources || []).map((s) => s.name).filter(Boolean);
}

/* ---------------- filtering ---------------- */

function cutoff() {
  if (state.period === 'all') return null;
  const months = { '12m': 12, '3y': 36, '5y': 60 }[state.period];
  if (!months) return null;
  const d = new Date();
  d.setMonth(d.getMonth() - months);
  return d.toISOString().slice(0, 10);
}

function matches(item) {
  const since = cutoff();
  const when = item.date || item.disclosed || '';
  if (since && (!when || when < since)) return false;
  if (state.kind && item.kind !== state.kind) return false;
  if (state.source && !(item.sources || []).some((s) => s.key === state.source)) return false;
  if (state.data && !(item.data || []).includes(state.data)) return false;
  if (state.q) {
    const hay = [
      item.company, item.domain, item.headline, item.group, item.sector,
      item.country, item.summary, item.ticker, (item.data || []).join(' '),
      (item.data_detail || []).join(' '),
    ].filter(Boolean).join(' ').toLowerCase();
    for (const term of state.q.toLowerCase().split(/\s+/).filter(Boolean)) {
      if (!hay.includes(term)) return false;
    }
  }
  return true;
}

function visible() {
  const rows = ALL.filter(matches);
  if (state.sort === 'records') {
    rows.sort((a, b) => (b.records || 0) - (a.records || 0));
  } else if (state.sort === 'oldest') {
    rows.sort((a, b) => (a.date || '').localeCompare(b.date || ''));
  } else {
    rows.sort((a, b) => (b.date || b.disclosed || '').localeCompare(a.date || a.disclosed || ''));
  }
  return rows;
}

/* ---------------- rendering ---------------- */

function renderFigures() {
  const counts = META.counts || {};
  els.fIncidents.textContent = num(counts.incidents);
  els.fIncidentsSub.textContent = 'across ' + num(counts.companies) + ' organisations';
  els.fRecords.textContent = compact(counts.records_exposed);
  els.fRecordsSub.textContent = 'account records counted';
  const srcCount = (counts.feeds || []).length;
  els.fSources.textContent = String(srcCount);
  els.fSourcesSub.textContent = 'public feeds and registers';
  els.fUpdated.textContent = fmtDate((META.generated_at || '').slice(0, 10));
  els.fUpdatedSub.textContent = 'rebuilt daily';
}

function renderChips() {
  const counts = {};
  for (const item of ALL) for (const d of item.data || []) counts[d] = (counts[d] || 0) + 1;
  const classes = CHIP_ORDER.filter((c) => counts[c]);
  const wrap = els.chips;
  wrap.textContent = '';

  const make = (label, value) => {
    const b = el('button', null, label);
    b.type = 'button';
    b.setAttribute('aria-pressed', String(state.data === value));
    b.addEventListener('click', () => {
      state.data = state.data === value ? '' : value;
      state.limit = PAGE;
      renderChips();
      renderList();
      syncUrl();
    });
    return b;
  };

  wrap.append(make('All data types', ''));
  for (const c of classes) wrap.append(make(c + ' (' + counts[c] + ')', c));
}

function renderRow(item) {
  const li = el('li', 'incident');
  li.dataset.id = item.id;

  const row = el('button', 'row');
  row.type = 'button';
  row.setAttribute('aria-expanded', String(state.open === item.id));

  row.append(el('span', 'when', fmtDate(item.date || item.disclosed)));

  const who = el('span', 'who');
  who.append(el('span', 'name', item.company || 'Unattributed report'));
  const bits = [];
  if (item.domain && item.domain.toLowerCase() !== (item.company || '').toLowerCase()) bits.push(item.domain);
  if (item.sector) bits.push(item.sector);
  if (item.group) bits.push(item.group + ' leak site');
  if (item.country) bits.push(item.country);
  who.append(el('span', 'sub', bits.join('  ·  ') || (item.headline || '').slice(0, 90)));
  row.append(who);

  const tags = el('span', 'tags');
  const data = (item.data || []).slice(0, 5);
  const classes = data.length && data[0] === 'Not disclosed' ? ['muted'] : [];
  for (const d of data) {
    tags.append(el('span', 'tag' + (RISK.has(d) ? ' risk' : (classes[0] ? ' muted' : '')), d));
  }
  if ((item.data || []).length > 5) tags.append(el('span', 'tag muted', '+' + (item.data.length - 5)));
  row.append(tags);

  const count = el('span', 'count');
  if (item.records) {
    count.append(document.createTextNode(num(item.records)));
    count.append(el('span', null, 'records'));
  } else if (item.data_size) {
    count.append(document.createTextNode(item.data_size));
    count.append(el('span', null, 'claimed'));
  } else {
    count.append(document.createTextNode('n/a'));
    count.append(el('span', null, 'unknown'));
  }
  row.append(count);

  const badge = badgeFor(item);
  row.append(el('span', 'badge ' + badge.cls, badge.text));

  row.addEventListener('click', () => toggle(item, li, row));
  li.append(row);

  if (state.open === item.id) {
    const detail = buildDetail(item);
    detail.classList.add('open');
    li.append(detail);
    row.setAttribute('aria-expanded', 'true');
  }
  return li;
}

function buildDetail(item) {
  const box = el('div', 'detail');

  if (item.headline) box.append(el('p', 'lead', item.headline));
  box.append(el('p', 'lead', item.summary || 'No narrative published with this record.'));

  const dl = el('dl');
  const add = (label, value, isNode) => {
    if (!value) return;
    dl.append(el('dt', null, label));
    const dd = el('dd');
    if (isNode) dd.append(value); else dd.textContent = value;
    dl.append(dd);
  };

  add('Incident date', fmtDate(item.date));
  if (item.disclosed && item.disclosed !== item.date) add('Publicly disclosed', fmtDate(item.disclosed));
  add('Records affected', item.records ? num(item.records) : (item.data_size ? item.data_size + ' (claimed by the group)' : 'Not stated'));
  add('Data reported taken', (item.data || []).join(', ') || 'Not stated');
  if ((item.data_detail || []).length) add('Source classification', item.data_detail.join(', '));
  add('Sector', item.sector);
  add('Country', item.country);
  if (item.ticker) add('Ticker', item.ticker);
  if (item.group) add('Extortion group', item.group);
  add('Confidence', {
    confirmed: 'Confirmed. Reported by the organisation or a verified public breach register.',
    disclosed: 'Confirmed by the organisation in a filing with the US Securities and Exchange Commission.',
    claimed: 'Claimed. A criminal group has listed this victim. The theft has not been independently confirmed.',
    reported: 'Reported. Press account. Details may change as the story develops.',
  }[item.confidence] || 'Reported.');

  box.append(dl);

  const links = el('div', 'links');
  for (const s of item.sources || []) {
    if (!s.url) continue;
    const a = el('a', null, 'View on ' + (s.name || s.key) + ' \u2197');
    a.href = s.url;
    a.rel = 'noopener nofollow';
    a.target = '_blank';
    links.append(a);
  }
  const copy = el('a', null, 'Copy link to this record');
  copy.href = '#' + encodeURIComponent(item.id);
  copy.addEventListener('click', (event) => {
    event.preventDefault();
    const link = location.origin + location.pathname + '#' + encodeURIComponent(item.id);
    if (navigator.clipboard) navigator.clipboard.writeText(link).catch(() => {});
    copy.textContent = 'Link copied';
    history.replaceState(null, '', '#' + encodeURIComponent(item.id));
    setTimeout(() => { copy.textContent = 'Copy link to this record'; }, 1800);
  });
  links.append(copy);
  box.append(links);
  return box;
}

function toggle(item, li, row) {
  const isOpen = state.open === item.id;
  const openDetail = li.querySelector('.detail');
  if (isOpen) {
    state.open = null;
    if (openDetail) openDetail.remove();
    row.setAttribute('aria-expanded', 'false');
    history.replaceState(null, '', location.pathname + location.search);
    return;
  }
  state.open = item.id;
  for (const other of els.list.querySelectorAll('.detail.open')) {
    other.classList.remove('open');
    other.remove();
  }
  for (const other of els.list.querySelectorAll('.row[aria-expanded="true"]')) {
    other.setAttribute('aria-expanded', 'false');
  }
  const detail = buildDetail(item);
  detail.classList.add('open');
  li.append(detail);
  row.setAttribute('aria-expanded', 'true');
}

function renderList() {
  const rows = visible();
  const shown = rows.slice(0, state.limit);
  els.list.textContent = '';
  const frag = document.createDocumentFragment();
  for (const item of shown) frag.append(renderRow(item));
  els.list.append(frag);

  els.status.textContent = rows.length === 0
    ? 'No incidents match those filters.'
    : `Showing ${num(shown.length)} of ${num(rows.length)} matching incidents`;

  els.empty.hidden = rows.length !== 0;
  els.more.hidden = shown.length >= rows.length;
  els.reset.hidden = rows.length === ALL.length;
}

function syncUrl() {
  const params = new URLSearchParams();
  if (state.q) params.set('q', state.q);
  if (state.data) params.set('data', state.data);
  if (state.source) params.set('source', state.source);
  if (state.kind) params.set('kind', state.kind);
  if (state.period !== '3y') params.set('period', state.period);
  if (state.sort !== 'newest') params.set('sort', state.sort);
  const qs = params.toString();
  history.replaceState(null, '', location.pathname + (qs ? '?' + qs : '') + (state.open ? '#' + encodeURIComponent(state.open) : ''));
}

function readUrl() {
  const params = new URLSearchParams(location.search);
  state.q = params.get('q') || '';
  state.data = params.get('data') || '';
  state.source = params.get('source') || '';
  state.kind = params.get('kind') || '';
  state.period = params.get('period') || '3y';
  state.sort = params.get('sort') || 'newest';
  const hash = decodeURIComponent((location.hash || '').slice(1));
  if (hash) state.open = hash;
}

/* ---------------- wiring ---------------- */

function bind() {
  // Filtering 1,200 records is a few milliseconds, so render straight away.
  // A debounce here only adds a delay and a timer that a background tab throttles.
  els.search.addEventListener('input', (event) => {
    state.q = event.target.value.trim();
    state.limit = PAGE;
    renderList();
    syncUrl();
  });
  els.search.addEventListener('search', () => {
    state.q = els.search.value.trim();
    renderList();
    syncUrl();
  });

  for (const [key, node] of [['source', els.source], ['kind', els.kind], ['period', els.period], ['sort', els.sort]]) {
    node.value = state[key];
    node.addEventListener('change', () => {
      state[key] = node.value;
      state.limit = PAGE;
      renderList();
      syncUrl();
    });
  }

  els.more.addEventListener('click', () => {
    state.limit += STEP;
    renderList();
  });

  els.reset.addEventListener('click', () => {
    state.q = '';
    state.data = '';
    state.source = '';
    state.kind = '';
    state.period = 'all';
    state.sort = 'newest';
    state.limit = PAGE;
    els.search.value = '';
    els.source.value = '';
    els.kind.value = '';
    els.period.value = 'all';
    els.sort.value = 'newest';
    renderChips();
    renderList();
    syncUrl();
  });
}

async function start() {
  els.search = document.getElementById('q');
  els.chips = document.getElementById('chips');
  els.list = document.getElementById('results');
  els.status = document.getElementById('status');
  els.empty = document.getElementById('empty');
  els.more = document.getElementById('more');
  els.reset = document.getElementById('reset');
  els.source = document.getElementById('f-source');
  els.kind = document.getElementById('f-kind');
  els.period = document.getElementById('f-period');
  els.sort = document.getElementById('f-sort');
  els.fIncidents = document.getElementById('fig-incidents');
  els.fIncidentsSub = document.getElementById('fig-incidents-sub');
  els.fRecords = document.getElementById('fig-records');
  els.fRecordsSub = document.getElementById('fig-records-sub');
  els.fSources = document.getElementById('fig-sources');
  els.fSourcesSub = document.getElementById('fig-sources-sub');
  els.fUpdated = document.getElementById('fig-updated');
  els.fUpdatedSub = document.getElementById('fig-updated-sub');

  readUrl();
  els.search.value = state.q;
  bind();

  try {
    const response = await fetch(DATA_URL, { cache: 'no-cache' });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    const payload = await response.json();
    ALL = payload.incidents || [];
    META = payload;
  } catch (error) {
    els.status.textContent = 'The dataset could not be loaded (' + error.message + ').';
    els.empty.hidden = false;
    els.empty.textContent = 'No data available. The daily rebuild may still be running.';
    return;
  }

  if (state.open) {
    const idx = visible().findIndex((r) => r.id === state.open);
    if (idx >= state.limit) state.limit = Math.ceil((idx + 1) / STEP) * STEP;
  }

  renderFigures();
  renderChips();
  renderList();
}

document.addEventListener('DOMContentLoaded', start);
