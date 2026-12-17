/* =========================================================
   LOGO AND FETCH CONFIGURATION
   ========================================================= */

const LOGO = "M447 351 442 340 332 347ZM440 334 433 323 326 330ZM432 317 428 307 319 313ZM130 371 456 369 451 358 321 369 290 298 162 298ZM269 20 333 119 289 20ZM239 20 304 128 260 20ZM209 20 274 129 230 20ZM179 20 244 129 200 20ZM19 364 74 285 82 287 48 364 103 285 109 285 110 288 77 363 132 285 138 285 105 363 162 284 225 148 311 300 424 301 349 148 224 147 172 20 164 20Z";

const _fetch = window.fetch.bind(window);

window.fetch = (u, o) =>
    _fetch(u, o).then(r => {
        if (r.status === 401 && location.pathname !== '/login') {
            location.href = '/login';
        }

        return r;
    });


/* =========================================================
   HELPER FUNCTIONS
   ========================================================= */

const $ = s => document.querySelector(s);

const esc = s =>
    String(s == null ? '' : s).replace(/[&<>"]/g, c => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;'
    }[c]));


/* =========================================================
   LOGO AND FAVICON
   ========================================================= */

$('#logo').innerHTML = '<path d="' + LOGO + '"/>';

$('#fav').href = "data:image/svg+xml," + encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 474 388">' +
    '<path fill="#33336b" d="' + LOGO + '"/>' +
    '</svg>'
);


/* =========================================================
   APPLICATION STATE
   ========================================================= */

let S = {
    tab: 'tickets',
    f: 'all',
    rt: 'batch',
    d: [],
    ST: [],
    CL: [],
    SLA: {},
    open: new Set(),
    q: '',
    from: '',
    to: '',
    sev: '',
    raw: '',
    del: [],

    fd1: '',
    fd2: '',
    fs: '',
    fa: '',
    fst: '',

    pg: 1,
    ps: 25,
    sel: new Set(),

    days: 14,

    aud: [],
    audRaw: '',
    cur: null,
    ap: 1,
    aps: 25,
    audMeta: null,

    // Dashboard geo map (Attack origins).
    geo: loadGeoCache(),
    geoPending: new Set(),
    mapSel: null,
    mapF: 'all',
    blocked: new Set(),
    _ipStats: null
};

const TZ = {
    timeZone: 'Asia/Manila'
};


/* =========================================================
   DATE AND TIME HELPERS
   ========================================================= */

const when = ts => {
    const d = new Date(ts);

    return isNaN(d)
        ? esc(ts)
        : `<div>${d.toLocaleDateString('en-US', {
            ...TZ,
            month: 'short',
            day: 'numeric',
            year: 'numeric'
        })}</div>
        <div class="mu">${d.toLocaleTimeString('en-US', {
            ...TZ,
            hour: 'numeric',
            minute: '2-digit'
        })}</div>`;
};

const fdt = ts => {
    const d = new Date(ts);

    return isNaN(d)
        ? esc(ts)
        : d.toLocaleString('en-US', {
            ...TZ,
            month: 'short',
            day: 'numeric',
            year: 'numeric',
            hour: 'numeric',
            minute: '2-digit',
            second: '2-digit'
        });
};

const dayKey = ts =>
    new Date(ts).toLocaleDateString('en-CA', TZ);

const dur = s =>
    s == null
        ? '-'
        : s < 60
            ? s + ' s'
            : s < 3600
                ? Math.round(s / 60) + ' min'
                : s < 86400
                    ? (s / 3600).toFixed(1) + ' h'
                    : (s / 86400).toFixed(1) + ' d';


/* =========================================================
   TICKET HELPERS
   ========================================================= */

const isOpen = t => !S.CL.includes(t.status);

const by = id => S.d.find(t => t.id === id);

const sevPill = t =>
    `<span class="pill ${t.sev}">${t.sev}</span>`;

const stSel = t =>
    `<select class="st" data-v="${esc(t.status)}" data-st="${esc(t.id)}">
        ${S.ST.map(s =>
            `<option${s === t.status ? ' selected' : ''}>${s}</option>`
        ).join('')}
    </select>`;

const dl = q =>
    `<details class="dd">
        <summary class="btn ghost">Download &#9662;</summary>
        <div class="menu">
            <a href="/api/report?fmt=pdf&${q}">PDF</a>
            <a href="/api/report?fmt=xlsx&${q}">XLSX</a>
        </div>
    </details>`;


/* =========================================================
   USER / AUDIT ACTOR
   ========================================================= */

const showWho = () => {
    $('#who').textContent =
        localStorage.getItem('awb-actor') || 'Set your name';
};

const actor = () => {
    let n = localStorage.getItem('awb-actor');

    if (!n) {
        n = (prompt('Your name, for the audit trail:') || '')
            .trim()
            .slice(0, 40);

        if (n) {
            localStorage.setItem('awb-actor', n);
            showWho();
        }
    }

    return n || 'unknown';
};


/* =========================================================
   API POST HELPER
   ========================================================= */

const post = (u, b) =>
    fetch(u, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-AWB': '1'
        },
        body: JSON.stringify({
            ...b,
            actor: actor()
        })
    });


/* =========================================================
   TICKET FILTERING AND PAGINATION
   ========================================================= */

function flist() {
    const all = S.d;

    const list =
        S.f === 'batch'
            ? all.filter(t => t.kind === 'batch')
            : S.f === 'incident'
                ? all.filter(t => t.kind === 'incident')
                : S.f === 'open'
                    ? all.filter(isOpen)
                    : S.f === 'overdue'
                        ? all.filter(t => t.overdue)
                        : all.filter(t =>
                            t.kind === 'batch' ||
                            !t.batch ||
                            !by(t.batch)
                        );

    const q = S.q.toLowerCase();

    return list.filter(t =>
        (!q || [
            t.id,
            t.rule,
            t.desc,
            t.agent,
            t.ip,
            t.sev,
            t.assignee
        ].join(' ').toLowerCase().includes(q)) &&

        (!S.fd1 || dayKey(t.ts) >= S.fd1) &&
        (!S.fd2 || dayKey(t.ts) <= S.fd2) &&
        (!S.fs || t.sev === S.fs) &&
        (!S.fa || t.agent === S.fa) &&
        (!S.fst || t.status === S.fst)
    );
}

function pageList() {
    const l = flist();
    const pages = Math.max(1, Math.ceil(l.length / S.ps));

    if (S.pg > pages) {
        S.pg = pages;
    }

    return l.slice(
        (S.pg - 1) * S.ps,
        S.pg * S.ps
    );
}


/* =========================================================
   DATE RANGE FILTER
   ========================================================= */

const fk = k =>
    new Date(k + 'T00:00:00Z').toLocaleDateString('en-US', {
        timeZone: 'UTC',
        month: 'short',
        day: 'numeric'
    });

const fky = k =>
    new Date(k + 'T00:00:00Z').toLocaleDateString('en-US', {
        timeZone: 'UTC',
        month: 'short',
        day: 'numeric',
        year: 'numeric'
    });

const rngLabel = (a, b) =>
    !S[a] && !S[b]
        ? 'Any date'
        : S[a] && S[b]
            ? (S[a] === S[b]
                ? fky(S[a])
                : fk(S[a]) + ' - ' + fky(S[b]))
            : S[a]
                ? 'From ' + fky(S[a])
                : 'Until ' + fky(S[b]);

function applyRng(k, a, b) {
    const n = dayKey(Date.now());

    if (k === 'all') {
        S[a] = S[b] = '';
    } else if (k === 'today') {
        S[a] = S[b] = n;
    } else if (k === 'yest') {
        S[a] = S[b] = dayKey(Date.now() - 864e5);
    } else if (k === 'month') {
        S[a] = n.slice(0, 8) + '01';
        S[b] = n;
    } else {
        S[a] = dayKey(Date.now() - (+k - 1) * 864e5);
        S[b] = n;
    }

    S.pg = 1;
    render();
}

function rangePicker(a, b) {
    const on = !!(S[a] || S[b]);

    return `<details class="dd rng">
        <summary class="btn ghost${on ? ' act' : ''}">
            <svg class="i" viewBox="0 0 24 24"
                style="width:16px;height:16px;vertical-align:-3px;margin-right:6px">
                <rect x="3" y="5" width="18" height="16" rx="2"/>
                <path d="M3 10h18M8 3v4M16 3v4"/>
            </svg>
            ${rngLabel(a, b)} &#9662;
        </summary>

        <div class="menu" data-ra="${a}" data-rb="${b}">
            ${[
                ['today', 'Today'],
                ['yest', 'Yesterday'],
                ['7', 'Last 7 days'],
                ['30', 'Last 30 days'],
                ['month', 'This month'],
                ['all', 'Any date']
            ].map(([k, l]) =>
                `<button class="pre" data-rng="${k}">${l}</button>`
            ).join('')}

            <div class="rc">
                <label class="mu">
                    From
                    <input type="date" id="rng1" value="${S[a]}">
                </label>

                <label class="mu">
                    To
                    <input type="date" id="rng2" value="${S[b]}">
                </label>

                <button class="btn" data-rapply="1">Apply</button>
            </div>
        </div>
    </details>`;
}


/* =========================================================
   AGENT LIST
   ========================================================= */

const agentList = a => {
    const p = String(a || '').split(', ').filter(Boolean);

    return p.length
        ? p.map((x, i) =>
            '<span class="ag">' +
            esc(x) +
            (i < p.length - 1 ? ',' : '') +
            '</span>'
        ).join(' ')
        : '-';
};


/* =========================================================
   TICKET TABLE ROW
   ========================================================= */

function ticketRow(t, kid, last) {
    const b = t.kind === 'batch';
    const na = (t.alerts || []).length;
    const n = na || t.children.length;
    const unit = na ? 'alert' : 'ticket';
    const op = b && S.open.has(t.id) && S.f !== 'open';

    const chip = b
        ? (
            n
                ? `<button class="exp${op ? ' open' : ''}"
                    data-tog="${esc(t.id)}"
                    title="${op ? 'Hide' : 'Show'} what is inside this batch">

                    <svg class="i" viewBox="0 0 24 24">
                        <path d="M9 6l6 6-6 6"/>
                    </svg>

                    ${op ? 'Hide ' + unit + 's' : n + ' ' + unit + (n === 1 ? '' : 's')}
                </button>`
                : '<div class="mu" style="margin-top:6px">Nothing linked</div>'
        )
        : '';

    const cls = [
        kid ? 'kid' : '',
        last ? 'last' : '',
        b ? 'bt' : '',
        op ? 'on' : '',
        t.overdue ? 'over' : ''
    ].filter(Boolean).join(' ');

    return `<tr data-row="${esc(t.id)}" class="${cls}">
        <td class="c1">
            ${kid
                ? ''
                : `<input type="checkbox" class="chk"
                    data-sel="${esc(t.id)}"
                    ${S.sel.has(t.id) ? ' checked' : ''}>`
            }
        </td>

        <td class="nw">
            ${kid ? '<span class="br">&#8627;</span>' : ''}
            <span style="display:inline-block;vertical-align:top">
                ${when(t.ts)}
            </span>
        </td>

        <td class="nw id">
            <div>
                <span class="tid">${esc(t.id)}</span>
                ${b ? '<span class="tag">Batch</span>' : ''}
                ${t.overdue ? '<span class="late">Overdue</span>' : ''}
                ${t.has_note ? ' <span class="mu" title="Has notes">&#9998;</span>' : ''}
            </div>
            ${chip}
        </td>

        <td>${esc(t.rule) || '-'}</td>
        <td class="sm">${esc(t.desc) || '-'}</td>
        <td>${b ? n : '1'}</td>
        <td>${sevPill(t)}</td>
        <td>${agentList(t.agent)}</td>
        <td class="nw">${esc(t.ip) || '-'}</td>
        <td class="nw">
            ${esc(t.assignee) || '<span class="mu">Unassigned</span>'}
        </td>
        <td>${stSel(t)}</td>
        <td>
            <button class="ib txt" data-del="${esc(t.id)}">Delete</button>
        </td>
    </tr>`;
}


/* =========================================================
   ALERT ROW
   ========================================================= */

function alertRow(a, last, bid, i) {
    return `<tr class="kid al${last ? ' last' : ''}">
        <td class="c1"></td>

        <td class="nw">
            <span class="br">&#8627;</span>
            <span style="display:inline-block;vertical-align:top">
                ${when(a.ts)}
            </span>
        </td>

        <td class="nw mu">Alert only</td>
        <td>${esc(a.rule) || '-'}</td>
        <td class="sm">${esc(a.desc) || '-'}</td>
        <td>1</td>
        <td>${sevPill(a)}</td>
        <td>${agentList(a.agent)}</td>
        <td class="nw">${esc(a.ip) || '-'}</td>
        <td class="nw mu">-</td>

        <td class="nw">
            <button class="ib txt"
                data-mk="${esc(bid)}"
                data-mi="${i}"
                data-mr="${esc(a.rule)}">
                Create ticket
            </button>
        </td>

        <td></td>
    </tr>`;
}


/* =========================================================
   BATCH TICKET ROWS
   ========================================================= */

function batchRows(t) {
    const al = t.alerts || [];
    const inAl = new Set(
        al.map(a => a.ticket).filter(Boolean)
    );

    const items = [];

    al.forEach((a, i) => {
        const k = a.ticket && by(a.ticket);
        items.push(k ? { k } : { a, i });
    });

    t.children
        .map(by)
        .filter(Boolean)
        .filter(k => !inAl.has(k.id))
        .forEach(k => items.push({ k }));

    const n = items.length;
    const wt = items.filter(x => x.k).length;
    const noT = al.length - al.filter(a => a.ticket && by(a.ticket)).length;
    const word = al.length ? 'alert' : 'ticket';
    const id = esc(t.id);

    const acts = `<span class="acts">
        <button class="btn ghost"
            data-bs="Acknowledged"
            data-bid="${id}">
            Acknowledge all
        </button>

        <button class="btn ghost"
            data-bs="Resolved"
            data-bid="${id}">
            Resolve all
        </button>

        ${noT
            ? `<button class="btn ghost"
                data-bmk="${id}"
                data-bn="${noT}">
                Create ${noT} ticket${noT === 1 ? '' : 's'}
            </button>`
            : ''
        }
    </span>`;

    let h = `<tr class="bh">
        <td colspan="12">
            <b>${n} ${word}${n === 1 ? '' : 's'} inside batch ${id}</b>
            <span>
                ${al.length
                    ? wt + ' of ' + al.length + ' have an individual ticket.'
                    : 'Click a ticket to see its details.'
                }
            </span>
            ${acts}
        </td>
    </tr>`;

    items.forEach((x, i) => {
        h += x.k
            ? ticketRow(x.k, true, i === n - 1)
            : alertRow(x.a, i === n - 1, t.id, x.i);
    });

    return h;
}


/* =========================================================
   BATCH ACTION HANDLER
   ========================================================= */

async function bact(url, body, ask) {
    if (ask && !confirm(ask)) {
        return;
    }

    const r = await post(url, body);
    const j = await r.json().catch(() => ({}));

    if (!r.ok) {
        alert(j.error || 'That did not work.');
        return;
    }

    await load(true);
}


/* =========================================================
   TICKET HISTORY VIEW
   ========================================================= */

function tickets() {
    const all = S.d;

    const batches = all.filter(t => t.kind === 'batch');
    const inc = all.filter(t => t.kind === 'incident');
    const over = all.filter(t => t.overdue);

    const card = (k, l, n) =>
        `<button class="stat${S.f === k ? ' on' : ''}" data-f="${k}">
            <small>${l}</small>
            <b>${n}</b>
        </button>`;

    const list = flist();
    const pages = Math.max(1, Math.ceil(list.length / S.ps));

    if (S.pg > pages) {
        S.pg = pages;
    }

    const from = (S.pg - 1) * S.ps;
    const page = list.slice(from, from + S.ps);

    let rows = '';

    page.forEach(t => {
        rows += ticketRow(t, false);

        if (t.kind === 'batch' && S.open.has(t.id) && S.f !== 'open') {
            rows += batchRows(t);
        }
    });

    const agents = [
        ...new Set(all.map(t => t.agent).filter(Boolean))
    ].sort();

    const opt = (arr, v) =>
        arr.map(x =>
            `<option${x === v ? ' selected' : ''}>${esc(x)}</option>`
        ).join('');

    const allOn = page.length && page.every(t => S.sel.has(t.id));

    const bulk = S.sel.size
        ? `<div class="bulk">
            <b>${S.sel.size} selected</b>

            <select id="bst">
                ${S.ST.map(s => `<option>${s}</option>`).join('')}
            </select>

            <button class="btn" data-bapply="1">Apply status</button>
            <button class="btn red" data-bdel="1">Delete</button>
            <button class="btn ghost" data-bclr="1">Clear selection</button>
        </div>`
        : '';

    return `
        <h2>Ticket history</h2>
        <p class="d">
            Every alert and batch report sent from Wazuh. Click a row for details.
        </p>

        <div class="stats">
            ${card('all', 'Total tickets', all.length)}
            ${card('batch', 'Batch reports', batches.length)}
            ${card('incident', 'Individual incidents', inc.length)}
            ${card('open', 'Open', all.filter(isOpen).length)}
            ${card('overdue', 'Overdue', over.length)}
        </div>

        <div class="bar">
            <input id="q"
                placeholder="Search ticket, rule, agent, IP or assignee"
                value="${esc(S.q)}"
                style="min-width:280px">

            ${rangePicker('fd1', 'fd2')}

            <select data-k="fs">
                <option value="">Any severity</option>
                ${opt(['Critical', 'High'], S.fs)}
            </select>

            <select data-k="fa">
                <option value="">Any agent</option>
                ${opt(agents, S.fa)}
            </select>

            <select data-k="fst">
                <option value="">Any status</option>
                ${opt(S.ST, S.fst)}
            </select>

            <button class="btn ghost" data-clr="1">Clear filters</button>
        </div>

        ${bulk}

        <div class="card">
            <table class="tk">
                <tr>
                    <th class="c1">
                        <input type="checkbox" class="chk"
                            data-all="1"
                            ${allOn ? ' checked' : ''}
                            title="Select this page">
                    </th>
                    <th>Date (UTC+8)</th>
                    <th>Ticket</th>
                    <th>Rule</th>
                    <th>Summary</th>
                    <th>Alerts</th>
                    <th>Severity</th>
                    <th>Agent</th>
                    <th>Source IP</th>
                    <th>Assignee</th>
                    <th>Status</th>
                    <th></th>
                </tr>

                ${rows}
            </table>

            ${rows
                ? ''
                : '<div class="empty">No tickets match this view.</div>'
            }
        </div>

        <div class="pager">
            <span class="mu">
                Showing ${list.length ? from + 1 : 0}-${Math.min(from + S.ps, list.length)}
                of ${list.length}
            </span>

            <span style="display:flex;gap:10px;align-items:center">
                <button class="btn ghost"
                    data-pg="-1"
                    ${S.pg <= 1 ? ' disabled' : ''}>
                    Previous
                </button>

                <span class="mu">Page ${S.pg} of ${pages}</span>

                <button class="btn ghost"
                    data-pg="1"
                    ${S.pg >= pages ? ' disabled' : ''}>
                    Next
                </button>

                <select data-k="ps">
                    ${[10, 25, 50, 100].map(n =>
                        `<option value="${n}"${n === S.ps ? ' selected' : ''}>
                            ${n} per page
                        </option>`
                    ).join('')}
                </select>
            </span>
        </div>
    `;
}


/* =========================================================
   DASHBOARD GEO MAP (Attack origins)

   The real backend only gives us the raw source IP per
   ticket (t.ip) - no coordinates, ASN or risk score. We
   resolve coordinates/ASN client-side via a free HTTPS
   GeoIP API (ipwho.is, no key required) and cache results
   in localStorage so repeat visits don't re-resolve the
   same IPs. "Risk" is a local heuristic computed from real
   ticket volume/severity/overdue data - not threat intel.
   ========================================================= */

function loadGeoCache() {
    try {
        return JSON.parse(localStorage.getItem('awb-geo-cache2') || '{}');
    } catch (e) {
        return {};
    }
}

let geoSaveT;

function saveGeoCache() {
    clearTimeout(geoSaveT);

    geoSaveT = setTimeout(() => {
        try {
            localStorage.setItem('awb-geo-cache2', JSON.stringify(S.geo));
        } catch (e) {
        }
    }, 400);
}

const PRIVATE_IP =
    /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

let geoRenderT;

function geoResolved() {
    clearTimeout(geoRenderT);

    geoRenderT = setTimeout(() => {
        if (S.tab === 'dash') {
            S._ipStats = null;
            render();
        }
    }, 300);
}

const geoOk = g => !!g && !(g.fail && g.t && Date.now() - g.t > 12e4);

async function geoLookup(ip) {
    if (geoOk(S.geo[ip]) || S.geoPending.has(ip)) {
        return;
    }

    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || PRIVATE_IP.test(ip)) {
        S.geo[ip] = { fail: true };
        return;
    }

    S.geoPending.add(ip);

    try {
        const r = await fetch('https://ipwho.is/' + ip);
        const j = await r.json();

        S.geo[ip] = (j && j.success !== false && j.latitude != null)
            ? {
                lat: j.latitude,
                lon: j.longitude,
                city: j.city || '',
                country: j.country || '',
                asn: (j.connection && (j.connection.isp || j.connection.org)) || ''
            }
            : { fail: true, t: Date.now() };

    } catch (e) {
        S.geo[ip] = { fail: true, t: Date.now() };

    } finally {
        S.geoPending.delete(ip);
        saveGeoCache();
        geoResolved();
    }
}

function queueGeoLookups(ips) {
    const todo = ips.filter(ip => !geoOk(S.geo[ip]) && !S.geoPending.has(ip));
    let i = 0;

    const next = () => {
        if (i >= todo.length) {
            return;
        }

        geoLookup(todo[i++]).finally(next);
    };

    // Resolve a few IPs at a time instead of all at once.
    for (let w = 0; w < 3; w++) {
        next();
    }
}

// Natural Earth projection, scale 176.15, centred at (480, 271.5):
// this is the projection the world-land path was drawn with.
function geoProject(lon, lat) {
    const l = lon * Math.PI / 180;
    const p = lat * Math.PI / 180;
    const p2 = p * p;
    const p4 = p2 * p2;
    const X = l * (.8707 - .131979 * p2 + p4 * (-.013791 + p4 * (.003971 * p2 - .001529 * p4)));
    const Y = p * (1.007226 + p2 * (.015085 + p4 * (-.044475 + .028874 * p2 - .005916 * p4)));

    return [480 + 176.15 * X, 271.5 - 176.15 * Y];
}

const riskCol = r =>
    r >= 70 ? 'var(--crit)' : r >= 40 ? 'var(--high)' : 'var(--live)';

const riskBg = r =>
    r >= 70 ? 'var(--critbg)' : r >= 40 ? 'var(--highbg)' : 'var(--accent2bg)';

function kpiDelta(cur, prev) {
    if (!prev) {
        return cur > 0 ? '<span class="dl up">new</span>' : '';
    }

    const d = Math.round((cur - prev) / prev * 100);

    if (d === 0) {
        return '<span class="dl" style="color:var(--mut)">flat</span>';
    }

    return `<span class="dl ${d > 0 ? 'up' : 'dn'}">` +
        `${d > 0 ? '&#9650;' : '&#9660;'} ${Math.abs(d)}%</span>`;
}

// Aggregate real tickets into one row per source IP.
function ipGeoStats(inc, allTickets) {
    const m = {};

    inc.forEach(t => {
        if (!t.ip) {
            return;
        }

        if (!m[t.ip]) {
            m[t.ip] = { ip: t.ip, n: 0, crit: 0, high: 0, over: false, rules: {}, last: 0, tix: [] };
        }

        const o = m[t.ip];

        o.n++;
        if (t.sev === 'Critical') o.crit++;
        if (t.sev === 'High') o.high++;
        if (t.overdue) o.over = true;
        if (t.tms > o.last) o.last = t.tms;
        o.tix.push(t);

        const rk = (t.rule || 'Unknown rule') + (t.desc ? ' - ' + t.desc : '');
        o.rules[rk] = (o.rules[rk] || 0) + 1;
    });

    const first = {};

    allTickets.forEach(t => {
        if (!t.ip) {
            return;
        }

        if (!(t.ip in first) || t.tms < first[t.ip]) {
            first[t.ip] = t.tms;
        }
    });

    const maxN = Math.max(1, ...Object.values(m).map(o => o.n));
    const now = Date.now();

    return Object.values(m).map(o => {
        const freq = o.n / maxN;
        const sevW = (o.crit * 3 + o.high) / Math.max(1, o.n * 3);
        const risk = Math.max(1, Math.min(100,
            Math.round(freq * 45 + sevW * 40 + (o.over ? 15 : 0))
        ));

        const bl = S.blocked.has(o.ip);

        return {
            ...o,
            risk,
            blocked: bl,
            isNew: !bl && (now - (first[o.ip] ?? 0)) < 864e5,
            topRule: Object.entries(o.rules).sort((a, b) => b[1] - a[1])[0]?.[0] || '-',
            geo: S.geo[o.ip] || null
        };
    }).sort((a, b) => b.n - a.n);
}

function gmRows() {
    if (!S._ipStats) {
        const n = S.days;
        const keys = [];

        for (let i = n - 1; i >= 0; i--) {
            keys.push(dayKey(Date.now() - i * 864e5));
        }

        const inc = S.d.filter(t =>
            t.kind === 'incident' &&
            keys.includes(dayKey(t.ts))
        );

        S._ipStats = ipGeoStats(inc, S.d);
    }

    return S._ipStats;
}

const gmCnt = r =>
    S.mapF === 'c' ? r.crit : S.mapF === 'h' ? r.high : r.n;

function gmVisible() {
    return gmRows().filter(r =>
        r.geo && !r.geo.fail && r.geo.lat != null && gmCnt(r) > 0 &&
        !GM_HIDE.includes(r.ip)
    );
}

const ago = ts => {
    const m = Math.max(1, Math.round((Date.now() - ts) / 6e4));

    return m < 60
        ? m + 'm ago'
        : m < 1440
            ? Math.round(m / 60) + 'h ago'
            : Math.round(m / 1440) + 'd ago';
};

// Server marker. Shown at the company site (Makati, PH).
// The GCP VM itself is in us-central1 (Iowa): use [-93.6, 41.6] for that.
const GM_SRV = [121.02, 14.55];

// Test / internal source IPs that should not be drawn as attack pins.
const GM_HIDE = ['136.158.28.205'];

let gmV = { k: 1, x: 0, y: 0 };
let gmK0 = 1;
let gmCW = 1;
let gmCH = 1;
let gmFresh = true;
let gmRO = null;
let gmReclusterT = null;

function gmClamp() {
    const w = 960 * gmV.k;
    const h = 480 * gmV.k;

    gmV.x = w <= gmCW ? (gmCW - w) / 2 : Math.min(0, Math.max(gmCW - w, gmV.x));
    gmV.y = h <= gmCH ? (gmCH - h) / 2 : Math.min(0, Math.max(gmCH - h, gmV.y));
}

let gmRaf = 0;

function gmApply() {
    gmClamp();

    if (gmRaf) {
        return;
    }

    gmRaf = requestAnimationFrame(() => {
        gmRaf = 0;

        const w = $('#geoworld');

        if (w) {
            w.setAttribute('transform', `translate(${gmV.x} ${gmV.y}) scale(${gmV.k})`);
        }

        gmPlace();

        clearTimeout(gmReclusterT);
        gmReclusterT = setTimeout(() => gmPins(true), 220);
    });
}

function gmFit() {
    const mw = $('#geomw');

    if (!mw) {
        return;
    }

    const r = mw.getBoundingClientRect();

    gmCW = r.width || 1;
    gmCH = r.height || 1;

    const ms = $('#geoms');

    if (ms) {
        ms.setAttribute('width', gmCW);
        ms.setAttribute('height', gmCH);
    }

    const was = gmV.k <= gmK0 * 1.001;

    gmK0 = Math.max(gmCW / 960, gmCH / 480) || 1;

    if (gmFresh || was) {
        gmV.k = gmK0;
        gmV.x = (gmCW - 960 * gmK0) / 2;
        gmV.y = gmCH / 2 - 215 * gmK0;
        gmFresh = false;
    }

    gmApply();
}

function gmZoomAt(px, py, f) {
    const nk = Math.min(gmK0 * 40, Math.max(gmK0, gmV.k * f));

    f = nk / gmV.k;
    gmV.x = px - (px - gmV.x) * f;
    gmV.y = py - (py - gmV.y) * f;
    gmV.k = nk;

    gmApply();
}

function gmFocus(x, y, t) {
    t = Math.min(gmK0 * 40, Math.max(gmV.k, t));

    const f = gmV.k;
    const fx = gmV.x;
    const fy = gmV.y;
    const tx = gmCW / 2 - x * t;
    const ty = gmCH / 2 - y * t;
    const t0 = performance.now();

    const step = now => {
        const u = Math.min(1, (now - t0) / 400);
        const e = 1 - Math.pow(1 - u, 3);

        gmV.k = f + (t - f) * e;
        gmV.x = fx + (tx - fx) * e;
        gmV.y = fy + (ty - fy) * e;

        gmApply();

        if (u < 1) {
            requestAnimationFrame(step);
        }
    };

    requestAnimationFrame(step);
}

function gmClusters() {
    const v = gmVisible();
    const used = new Set();
    const out = [];

    v.forEach(r => {
        if (used.has(r.ip)) {
            return;
        }

        const grp = [r];
        used.add(r.ip);

        const [x1, y1] = geoProject(r.geo.lon, r.geo.lat);

        v.forEach(r2 => {
            if (r2.ip !== r.ip && !used.has(r2.ip)) {
                const [x2, y2] = geoProject(r2.geo.lon, r2.geo.lat);
                const dx = (x1 - x2) * gmV.k;
                const dy = (y1 - y2) * gmV.k;

                if (Math.hypot(dx, dy) < 26) {
                    grp.push(r2);
                    used.add(r2.ip);
                }
            }
        });

        out.push(grp);
    });

    return out;
}

function gmPlace() {
    const sc = 1 / gmV.k;

    document.querySelectorAll('#geopins .geopin').forEach(g => {
        g.setAttribute('transform', `translate(${g.dataset.x} ${g.dataset.y}) scale(${sc})`);
    });

    const gs = $('#geosrv');

    if (gs) {
        const [sx, sy] = geoProject(GM_SRV[0], GM_SRV[1]);
        gs.setAttribute('transform', `translate(${sx} ${sy}) scale(${sc})`);
    }
}

function gmHeat() {
    const he = $('#geoheat');

    if (he) {
        he.innerHTML = '';
    }

    return;

    const v = gmVisible();
    const byC = {};

    v.forEach(r => {
        const k = r.geo.country || '?';

        if (!byC[k]) {
            byC[k] = { x: 0, y: 0, n: 0, c: 0 };
        }

        const [x, y] = geoProject(r.geo.lon, r.geo.lat);

        byC[k].x += x;
        byC[k].y += y;
        byC[k].n++;
        byC[k].c += gmCnt(r);
    });

    const mx = Math.max(1, ...Object.values(byC).map(o => o.c));
    let g = '';

    Object.values(byC).forEach(o => {
        const t = o.c / mx;

        g += `<circle cx="${o.x / o.n}" cy="${o.y / o.n}" r="${(7 + t * 18).toFixed(1)}" ` +
            `fill="var(--pri)" opacity="${(.1 + t * .26).toFixed(2)}"/>`;
    });

    const el = $('#geoheat');

    if (el) {
        el.innerHTML = g;
    }
}

const gmCol = r =>
    S.mapF === 'c' ? 'var(--crit)'
        : S.mapF === 'h' ? 'var(--high)'
            : r.crit > 0 ? 'var(--crit)' : 'var(--high)';

function gmArc() {
    const el = $('#geoarc');

    if (!el) {
        return;
    }

    const vis = gmVisible();
    const list = S.mapArcs ? vis : vis.filter(x => x.ip === S.mapSel);
    const [x2, y2] = geoProject(GM_SRV[0], GM_SRV[1]);

    el.innerHTML = list.map(r => {
        const [x1, y1] = geoProject(r.geo.lon, r.geo.lat);
        const on = r.ip === S.mapSel;

        return `<path d="M${x1},${y1}Q${(x1 + x2) / 2},${Math.min(y1, y2) - 70} ${x2},${y2}" ` +
            `fill="none" stroke="var(--tx)" stroke-opacity="${on ? .55 : .3}" stroke-width="1.3" ` +
            `stroke-dasharray="6 5" vector-effect="non-scaling-stroke"/>`;
    }).join('');
}

function gmArcOld() {
    const el = $('#geoarc');

    if (!el) {
        return;
    }

    const r = gmVisible().find(x => x.ip === S.mapSel);

    if (!r) {
        el.innerHTML = '';
        return;
    }

    const [x1, y1] = geoProject(r.geo.lon, r.geo.lat);
    const [x2, y2] = geoProject(GM_SRV[0], GM_SRV[1]);

    el.innerHTML = `<path d="M${x1},${y1}Q${(x1 + x2) / 2},${Math.min(y1, y2) - 70} ${x2},${y2}" ` +
        `fill="none" stroke="var(--tx)" stroke-opacity=".5" stroke-width="1.3" ` +
        `stroke-dasharray="6 5" vector-effect="non-scaling-stroke"/>`;
}

// One expanding sonar ring, animated with SVG <animate> (works without CSS).
function gmRing(rad, col, dur, delay, mx, op) {
    return `<circle r="${rad}" fill="none" stroke="${col}" stroke-width="1.6" opacity="0" pointer-events="none">` +
        `<animate attributeName="r" values="${rad};${(rad * mx).toFixed(1)}" dur="${dur}s" begin="${delay}s" repeatCount="indefinite"/>` +
        `<animate attributeName="opacity" values="${op};0" dur="${dur}s" begin="${delay}s" repeatCount="indefinite"/>` +
        `</circle>`;
}

const gmDeb = (f, ms) => {
    let t;

    return e => {
        const ev = { target: e.target };

        clearTimeout(t);
        t = setTimeout(() => f(ev), ms);
    };
};

function gmPins(light) {
    const gpEl = $('#geopins');

    if (gpEl) {
        gpEl.classList.toggle('dvin', !light);
    }

    const v = gmVisible();

    if (S.mapSel && !v.find(r => r.ip === S.mapSel)) {
        S.mapSel = null;
    }

    if (!S.mapSel && v.length) {
        S.mapSel = v[0].ip;
    }

    let g = '';

    gmClusters().forEach(grp => {
        if (grp.length > 1) {
            const c = S.mapF === 'c' ? 'var(--crit)'
                : S.mapF === 'h' ? 'var(--high)'
                    : grp.some(r => r.crit > 0) ? 'var(--crit)' : 'var(--high)';
            const n = Math.min(3, grp.length);
            const off = [[0, -3.4], [3, 2], [-3, 2]];
            let dots = '';

            for (let d = n - 1; d >= 0; d--) {
                dots += `<circle cx="${off[d][0]}" cy="${off[d][1]}" r="4.6" ` +
                    `fill="${c}" opacity="${d === 0 ? 1 : .72}" ` +
                    `stroke="var(--card)" stroke-width="1"/>`;
            }

            const pc = grp.map(r => geoProject(r.geo.lon, r.geo.lat));
            const cx = pc.reduce((a, p) => a + p[0], 0) / pc.length;
            const cy = pc.reduce((a, p) => a + p[1], 0) / pc.length;

            g += `<g class="geopin" data-x="${cx}" data-y="${cy}" data-cl="${grp.map(r => r.ip).join('|')}">` +
                `${dots}<circle r="11" fill="transparent"/></g>`;
            return;
        }

        const r = grp[0];
        const cn = gmCnt(r);
        const rad = 5.5;
        const c = gmCol(r);
        const isSel = r.ip === S.mapSel;

        const [px, py] = geoProject(r.geo.lon, r.geo.lat);

        g += `<g class="geopin${isSel ? ' on' : ''}" data-x="${px}" data-y="${py}" data-ip="${esc(r.ip)}">` +
            (r.blocked
                ? `<circle r="${rad}" fill="var(--bg)" stroke="var(--mut)" stroke-width="1.4" stroke-dasharray="2 2"/>`
                : r.isNew
                    ? gmRing(rad, c, 1.1, 0, 3.4, .95) + gmRing(rad, c, 1.1, .55, 3.4, .95)
                    : gmRing(rad, c, 2.6, 0, 2.8, .65) + gmRing(rad, c, 2.6, 1.3, 2.8, .65)) +
            (r.blocked ? '' : `<circle r="${rad}" fill="${c}" stroke="var(--card)" stroke-width="1"/>`) +
            `<circle class="sl" r="${rad + 3}" fill="none" stroke="var(--tx)" stroke-width="1"/>` +
            (r.isNew
                ? `<g pointer-events="none">` +
                  `<rect x="${rad + 2}" y="${-rad - 11}" width="22" height="10" rx="5" fill="var(--new)"/>` +
                  `<text x="${rad + 13}" y="${-rad - 3.5}" text-anchor="middle" font-size="7" ` +
                  `font-weight="700" fill="#fff">NEW</text></g>`
                : '') +
            `<circle r="${rad + 6}" fill="transparent"/></g>`;
    });

    g += `<g id="geosrv" pointer-events="none"><circle r="5.5" ` +
        `fill="var(--live)" stroke="var(--card)" stroke-width="1"/>` +
        gmRing(5.5, 'var(--live)', 2.2, 0, 3, .85) +
        gmRing(5.5, 'var(--live)', 2.2, 1.1, 3, .85) + `</g>`;

    const el = $('#geopins');

    if (el) {
        el.innerHTML = g;
    }

    gmPlace();

    if (light) {
        return;
    }

    gmHeat();
    gmArc();
    gmDetail();
}

function gmDetail(ipOv) {
    const d = $('#geodet');

    if (!d) {
        return;
    }

    const r = gmRows().find(x => x.ip === (ipOv || S.mapSel));

    if (!r) {
        d.innerHTML = '<div class="geolb">Selected IP</div>' +
            '<span class="mu">No source IPs for this filter.</span>';
        return;
    }

    const loc = (r.geo && !r.geo.fail)
        ? `${esc(r.geo.city || 'Unknown city')}, ${esc(r.geo.country || 'Unknown country')}`
        : 'Locating&hellip;';

    const tix = r.tix.slice().sort((a, b) => b.tms - a.tms).slice(0, 2).map(t =>
        `<button class="geotk" data-tid="${esc(t.id)}">` +
        `<span>${esc(t.id)} &middot; ${esc(t.rule || '')}${t.desc ? ' ' + esc(t.desc) : ''}</span>` +
        `${sevPill(t)}</button>`
    ).join('');

    d.innerHTML = `
        <div class="geolb">Selected IP</div>
        <div class="geoip">
            ${esc(r.ip)}
            ${r.isNew ? '<span class="pill n">NEW</span>' : ''}
            ${r.blocked ? '<span class="pill" style="background:var(--bd);color:var(--mut)">Blocked</span>' : ''}
        </div>
        <div class="mu">${loc}</div>

        <div style="margin:5px 0;display:flex;gap:5px;flex-wrap:wrap">
            ${r.geo && r.geo.asn ? `<span class="asn">${esc(r.geo.asn)}</span>` : ''}
            <span class="risk" style="background:${riskBg(r.risk)};color:${riskCol(r.risk)}">
                Risk ${r.risk}
            </span>
        </div>

        <div class="mu" style="margin:4px 0">
            <b style="color:var(--crit)">${r.crit}</b> critical &middot;
            <b style="color:var(--hitx)">${r.high}</b> high &middot;
            last ${ago(r.last)}
        </div>
        ${tix}
    `;
}

function gmList() {
    const el = $('#geonl');

    if (!el) {
        return;
    }

    const rows = gmRows();
    const nw = rows.filter(r => r.isNew && !GM_HIDE.includes(r.ip));
    const nb = rows.filter(r => r.blocked).length;

    el.innerHTML = '<div class="geolb">New source IPs (first seen in 24 h)</div>' +
        (nw.length
            ? nw.map(r =>
                `<button class="geoni" data-ip="${esc(r.ip)}">` +
                `${esc(r.ip)}${r.geo && r.geo.city ? ' &middot; ' + esc(r.geo.city) : ''}` +
                `</button>`
            ).join('')
            : '<span class="mu">None in the last 24 hours.</span>') +
        (nb ? `<div class="geofoot">${nb} IP${nb === 1 ? '' : 's'} already blocked</div>` : '');
}

function gmSelect(ip) {
    S.mapSel = ip;

    document.querySelectorAll('#geopins .geopin').forEach(g =>
        g.classList.toggle('on', g.dataset.ip === ip)
    );

    gmArc();
    gmDetail();
}

function gmFocusIp(ip) {
    const r = gmRows().find(x => x.ip === ip);

    if (r && r.geo && !r.geo.fail) {
        const [x, y] = geoProject(r.geo.lon, r.geo.lat);
        gmFocus(x, y, Math.max(gmV.k, gmK0 * 8));
    }
}

// Wires up pan/zoom/clustering and click handling for the
// map. Called once after every render() while on the
// Dashboard tab, since the SVG is rebuilt from scratch
// each time (the app re-renders the whole view on data
// refresh); gmV/gmK0 live outside render() so pan and zoom
// survive those refreshes.
function initMap() {
    const mw = $('#geomw');

    if (!mw) {
        return;
    }

    const rows = gmRows();

    queueGeoLookups(rows.map(r => r.ip).filter(ip => !geoOk(S.geo[ip])));

    const done = gmVisible();
    const countries = new Set(done.map(r => r.geo.country).filter(Boolean)).size;

    $('#geomsub').textContent =
        done.length + ' IP' + (done.length === 1 ? '' : 's') +
        ' \u00b7 ' + countries + ' countr' + (countries === 1 ? 'y' : 'ies') +
        (rows.length > done.length && S.mapF === 'all'
            ? ' \u00b7 ' + (rows.length - done.length) + ' not located'
            : '');

    gmFit();
    gmPins();
    gmList();

    if (gmRO) {
        gmRO.disconnect();
    }

    gmRO = new ResizeObserver(() => gmFit());
    gmRO.observe(mw);

    mw.onwheel = e => {
        e.preventDefault();

        const r = mw.getBoundingClientRect();
        gmZoomAt(e.clientX - r.left, e.clientY - r.top, Math.exp(-e.deltaY * .0016));
    };

    const pts = new Map();
    let pinchD = 0;
    let dg = null;

    const mid = () => {
        const a = [...pts.values()];
        return [(a[0].x + a[1].x) / 2, (a[0].y + a[1].y) / 2];
    };

    const dist = () => {
        const a = [...pts.values()];
        return Math.hypot(a[0].x - a[1].x, a[0].y - a[1].y);
    };

    mw.onpointerdown = e => {
        mw.setPointerCapture(e.pointerId);
        pts.set(e.pointerId, { x: e.clientX, y: e.clientY });

        if (pts.size >= 2) {
            dg = null;
            pinchD = dist();
            return;
        }

        if (e.target.closest('.geopin')) {
            return;
        }

        dg = { x: e.clientX, y: e.clientY, vx: gmV.x, vy: gmV.y };
        mw.classList.add('dr');
    };

    mw.onpointermove = e => {
        if (!pts.has(e.pointerId)) {
            return;
        }

        pts.set(e.pointerId, { x: e.clientX, y: e.clientY });

        if (pts.size >= 2) {
            const r = mw.getBoundingClientRect();
            const [mx, my] = mid();
            const nd = dist();

            if (pinchD > 0) {
                gmZoomAt(mx - r.left, my - r.top, nd / pinchD);
            }

            pinchD = nd;
            return;
        }

        if (!dg) {
            return;
        }

        gmV.x = dg.vx + e.clientX - dg.x;
        gmV.y = dg.vy + e.clientY - dg.y;
        gmApply();
    };

    const endPt = e => {
        pts.delete(e.pointerId);

        if (pts.size < 2) {
            pinchD = 0;
        }

        if (pts.size === 0) {
            dg = null;
            mw.classList.remove('dr');
        }
    };

    mw.onpointerup = endPt;
    mw.onpointercancel = endPt;

    mw.ondblclick = e => {
        if (e.target.closest('.geopin')) {
            return;
        }

        const r = mw.getBoundingClientRect();
        gmZoomAt(e.clientX - r.left, e.clientY - r.top, 2);
    };

    const tip = $('#geotip');
    const gp = $('#geopins');

    gp.onclick = e => {
        const b = e.target.closest('[data-ip],[data-cl]');

        if (!b) {
            return;
        }

        if (b.dataset.cl) {
            const pts2 = b.dataset.cl.split('|')
                .map(ip => rows.find(r => r.ip === ip))
                .filter(r => r && r.geo)
                .map(r => geoProject(r.geo.lon, r.geo.lat));

            if (!pts2.length) {
                return;
            }

            const cx = pts2.reduce((a, p) => a + p[0], 0) / pts2.length;
            const cy = pts2.reduce((a, p) => a + p[1], 0) / pts2.length;

            gmFocus(cx, cy, Math.min(gmK0 * 40, gmV.k * 4));
            return;
        }

        gmSelect(b.dataset.ip);
        gmFocusIp(b.dataset.ip);
    };

    gp.onmouseover = e => {
        const g = e.target.closest('.geopin');

        if (!g || g.dataset.cl) {
            return;
        }

        const r = rows.find(r => r.ip === g.dataset.ip);

        if (!r || !r.geo) {
            return;
        }

        const [x, y] = geoProject(r.geo.lon, r.geo.lat);

        tip.textContent = (r.isNew ? 'NEW \u00b7 ' : r.blocked ? 'Blocked \u00b7 ' : '') + r.ip +
            (r.geo.city ? ' \u00b7 ' + r.geo.city : '') + ' \u00b7 ' + gmCnt(r) + ' attempts';
        tip.style.left = (gmV.x + x * gmV.k) + 'px';
        tip.style.top = (gmV.y + y * gmV.k) + 'px';
        tip.style.opacity = 1;
        gmSelect(r.ip);
    };

    gp.onmouseout = () => {
        tip.style.opacity = 0;
    };

    $('#geoarcs').onclick = e => {
        S.mapArcs = !S.mapArcs;
        e.currentTarget.classList.toggle('on', !!S.mapArcs);
        gmArc();
    };

    $('#geozi').onclick = () => gmZoomAt(gmCW / 2, gmCH / 2, 1.6);
    $('#geozo').onclick = () => gmZoomAt(gmCW / 2, gmCH / 2, 1 / 1.6);
    $('#geozr').onclick = () => {
        gmV.k = gmK0;
        gmV.x = (gmCW - 960 * gmK0) / 2;
        gmV.y = gmCH / 2 - 215 * gmK0;
        gmApply();
    };

    $('#geofind').oninput = gmDeb(e => {
        const q = e.target.value.trim().toLowerCase();

        if (!q) {
            return;
        }

        const r = gmVisible().find(r =>
            r.ip.includes(q) ||
            (r.geo.city || '').toLowerCase().includes(q) ||
            (r.geo.country || '').toLowerCase().includes(q)
        );

        if (!r) {
            return;
        }

        gmSelect(r.ip);
        gmFocusIp(r.ip);
    }, 220);

    $('#geochips').onclick = e => {
        const b = e.target.closest('button');

        if (!b) {
            return;
        }

        S.mapF = b.dataset.f;

        [...$('#geochips').children].forEach(x =>
            x.classList.toggle('on', x === b)
        );

        const vis = gmVisible();
        const cs = new Set(vis.map(r => r.geo.country).filter(Boolean)).size;

        $('#geomsub').textContent =
            vis.length + ' IP' + (vis.length === 1 ? '' : 's') +
            ' \u00b7 ' + cs + ' countr' + (cs === 1 ? 'y' : 'ies');

        gmPins();
    };

    $('#geodet').onclick = e => {
        const tk = e.target.closest('[data-tid]');

        if (tk) {
            openDrawer(tk.dataset.tid);
            return;
        }

        const b = e.target.closest('[data-geoview]');

        if (!b) {
            return;
        }

        S.tab = 'tickets';
        S.q = b.dataset.geoview;
        S.pg = 1;

        closeDrawer();
        render();
    };

    $('#geonl').onclick = e => {
        const b = e.target.closest('.geoni');

        if (!b) {
            return;
        }

        gmSelect(b.dataset.ip);
        gmFocusIp(b.dataset.ip);
    };
}


/* =========================================================
   DASHBOARD VIEW
   ========================================================= */

function dash() {
    const n = S.days;
    const keys = [];

    for (let i = n - 1; i >= 0; i--) {
        keys.push(dayKey(Date.now() - i * 864e5));
    }

    const inc = S.d.filter(t =>
        t.kind === 'incident' &&
        keys.includes(dayKey(t.ts))
    );

    const SV = ['Critical', 'High'];

    const per = keys.map(k => {
        const o = { k, n: 0 };

        SV.forEach(s => o[s] = 0);

        inc.forEach(t => {
            if (dayKey(t.ts) === k) {
                o[t.sev]++;
                o.n++;
            }
        });

        return o;
    });

    const mx = Math.max(1, ...per.map(o => o.n));

    const cols = per.map(o =>
        `<div class="dcol" title="${o.k}: ${o.n} alert(s)">
            <div class="dstack">
                ${SV.slice().reverse().map(s =>
                    o[s]
                        ? `<i class="${s}s" style="height:${o[s] / mx * 100}%"></i>`
                        : ''
                ).join('')}
            </div>

            <span class="dl">
                ${n > 14 ? o.k.slice(8) : o.k.slice(5)}
            </span>
        </div>`
    ).join('');

    const top = (f, k) => {
        const m = {};

        inc.forEach(t => {
            const v = f(t);

            if (v) {
                m[v] = (m[v] || 0) + 1;
            }
        });

        return Object.entries(m)
            .sort((a, b) => b[1] - a[1])
            .slice(0, k || 5);
    };

    const hb = arr => {
        const m = Math.max(1, ...arr.map(a => a[1]));

        return arr.length
            ? arr.map(([l, c, cls]) =>
                `<div class="hb">
                    <span class="hl" title="${esc(l)}">${esc(l)}</span>
                    <div class="ht">
                        <i class="${cls || ''}" style="width:${c / m * 100}%"></i>
                    </div>
                    <b>${c}</b>
                </div>`
            ).join('')
            : '<div class="empty">No alerts in this range.</div>';
    };

    const tt = inc.map(t => t.tta).filter(x => x != null);

    const avg = tt.length
        ? dur(Math.round(tt.reduce((a, b) => a + b, 0) / tt.length))
        : '-';

    const sevRows = SV.map(s => [
        s,
        inc.filter(t => t.sev === s).length,
        s + 's'
    ]);

    // ---- Previous-period comparison and new-IP counts,
    // used by the enriched KPI strip below. Computed from
    // real ticket data, same window length as the current
    // selection, shifted back by n days. ----
    const prevKeys = [];

    for (let i = 2 * n - 1; i >= n; i--) {
        prevKeys.push(dayKey(Date.now() - i * 864e5));
    }

    const prevInc = S.d.filter(t =>
        t.kind === 'incident' &&
        prevKeys.includes(dayKey(t.ts))
    );

    const prevCrit = prevInc.filter(t => t.sev === 'Critical').length;

    const firstSeen = {};

    S.d.forEach(t => {
        if (!t.ip) {
            return;
        }

        if (!(t.ip in firstSeen) || t.tms < firstSeen[t.ip]) {
            firstSeen[t.ip] = t.tms;
        }
    });

    const now = Date.now();

    const newIPs = new Set(
        inc.map(t => t.ip)
            .filter(ip => ip && (now - (firstSeen[ip] ?? 0)) < 864e5)
    ).size;

    const prevNewIPs = new Set(
        S.d.filter(t =>
            t.ip &&
            (firstSeen[t.ip] ?? 0) >= now - 2 * 864e5 &&
            (firstSeen[t.ip] ?? 0) < now - 864e5
        ).map(t => t.ip)
    ).size;

    // ---- Delta helper: flag comparisons against a partly covered period ----
    const firstTs = Math.min(...S.d.filter(t => t.kind === 'incident').map(t => t.tms), Date.now());
    const prevStart = Date.now() - (2 * n - 1) * 864e5;
    const partial = firstTs > prevStart;

    const kd = (c, p) => kpiDelta(c, p);

    const kdPartial = (c, p) => {
        const h = kpiDelta(c, p);

        return partial && h
            ? h.replace('class="dl ', 'title="Compared with a period the data only partly covers (tickets start ' +
                dayKey(firstTs) + ')" class="dl part ').replace('</span>', '*</span>')
            : h;
    };

    // ---- Prototype v5 cards: daily series, hours, donuts ----
    const rowsAll = gmRows();
    const dayOf = ip => firstSeen[ip] != null ? dayKey(firstSeen[ip]) : '';

    const dd = keys.map(k => {
        const day = inc.filter(t => dayKey(t.ts) === k);
        const ips = new Set(day.map(t => t.ip).filter(Boolean));

        return {
            l: k.slice(5),
            c: day.filter(t => t.sev === 'Critical').length,
            h: day.filter(t => t.sev === 'High').length,
            u: ips.size,
            nw: [...ips].filter(ip => dayOf(ip) === k).length
        };
    });

    S._dc = dd;

    const hf = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Asia/Manila', hour: '2-digit', hourCycle: 'h23'
    });

    const hrs = Array(24).fill(0);

    inc.forEach(t => {
        const h = parseInt(hf.format(new Date(t.tms)), 10);

        if (h >= 0 && h < 24) {
            hrs[h]++;
        }
    });

    const hm = Math.max(1, ...hrs);

    const hcells = hrs.map((h, i) =>
        `<div title="${String(i).padStart(2, '0')}:00 \u00b7 ${h} attempts" ` +
        `style="opacity:${(.1 + h / hm * .9).toFixed(2)}"></div>`
    ).join('');

    const ackN = inc.filter(t => t.ack_ts || t.status !== 'New').length;

    const lateN = inc.filter(t =>
        t.overdue ||
        (t.tta != null && S.SLA[t.sev] && t.tta > S.SLA[t.sev] * 60)
    ).length;

    const blN = rowsAll.filter(r => r.blocked).length;
    const total = inc.length || 0;
    const slaPct = total ? Math.round((total - lateN) / total * 100) : 100;

    const donut = (it, ct, cap) => {
        const C = 2 * Math.PI * 30;
        const T = it.reduce((a, x) => a + x.v, 0) || 1;
        let off = 0;
        let o = '';

        it.forEach(x => {
            const l = x.v / T * C;

            o += `<circle cx="40" cy="40" r="30" fill="none" stroke="${x.c}" stroke-width="11" ` +
                `stroke-dasharray="${l} ${C - l}" stroke-dashoffset="${-off}" transform="rotate(-90 40 40)"/>`;
            off += l;
        });

        return `<div class="dvdn"><svg viewBox="0 0 80 80">${o}` +
            `<text x="40" y="45" text-anchor="middle" font-size="15" font-weight="600" fill="var(--tx)">${ct}</text></svg>` +
            `<div class="cap">${cap}</div>` +
            it.filter(x => x.l).map(x =>
                `<div><i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${x.c};margin-right:4px"></i>` +
                `${x.l} <b>${x.v}</b></div>`
            ).join('') +
            `</div>`;
    };

    const rbars = (arr, col) => {
        const m = Math.max(1, ...arr.map(a => a[1]));

        return arr.length
            ? arr.map(([l, c]) =>
                `<div class="dvrow"><span class="n" title="${esc(l)}">${esc(l)}</span>` +
                `<span class="b"><i style="width:${Math.round(c / m * 100)}%;${col ? 'background:' + col : ''}"></i></span>` +
                `<span class="v">${c}</span></div>`
            ).join('')
            : '<div class="mu">No data yet.</div>';
    };

    const cc = {};

    rowsAll.forEach(r => {
        if (r.geo && !r.geo.fail && r.geo.country) {
            cc[r.geo.country] = (cc[r.geo.country] || 0) + r.n;
        }
    });

    const topC = Object.entries(cc).sort((a, b) => b[1] - a[1]).slice(0, 3);
    const topR = top(t => t.rule ? t.rule + ' ' + t.desc : '', 3);
    const topA = top(t => t.agent, 3);

    return `
        <h2>Dashboard</h2>
        <p class="d">Alerts from individual incident tickets. Days use UTC+8.</p>

        <div class="tabs">
            ${[7, 14, 30].map(d =>
                `<button data-days="${d}" class="${S.days === d ? 'on' : ''}">
                    Last ${d} days
                </button>`
            ).join('')}
        </div>

        <div class="dv">
        <div class="geocard">
            <div class="geotop">
                <h3>Attack origins</h3>
                <span class="mu geomsub" id="geomsub"></span>

                <div class="geochips" id="geochips">
                    <button data-f="all" class="${S.mapF === 'all' ? 'on' : ''}">All</button>
                    <button data-f="c" class="${S.mapF === 'c' ? 'on' : ''}">Critical</button>
                    <button data-f="h" class="${S.mapF === 'h' ? 'on' : ''}">High</button>
                </div>

                <input id="geofind" placeholder="Find IP, city or country">

                <div class="geolegend">
                    <span><i style="background:var(--crit)"></i>Critical</span>
                    <span><i style="background:var(--high)"></i>High only</span>
                    <span><i style="border:2px solid var(--new);background:none"></i>New: fast sonar</span>
                    <span><i style="background:none;border:2px dashed var(--mut)"></i>Blocked</span>
                    <span><i style="background:var(--live)"></i>Server</span>
                </div>

                <div class="geozoom">
                    <button id="geozi" title="Zoom in">+</button>
                    <button id="geozo" title="Zoom out">&minus;</button>
                    <button id="geoarcs" title="Show or hide all attack lines" class="${S.mapArcs ? 'on' : ''}">Lines</button>
                    <button id="geozr" title="Reset view">Reset</button>
                </div>
            </div>

            <div class="geomap" id="geomw">
                <svg id="geoms">
                    <g id="geoworld">
                        <use href="#worldland" class="geoland"/>
                        <g id="geoheat"></g>
                        <g id="geoarc"></g>
                        <g id="geopins"></g>
                    </g>
                </svg>
                <div class="geotip" id="geotip"></div>
            </div>

            <div class="geoinfo">
                <div class="geopanel" id="geodet"></div>
                <div class="geopanel" id="geonl"></div>
            </div>

            <div class="geohs">
                <span>Attempts by hour</span><span>00</span>
                <div class="geohm">${hcells}</div>
                <span>23</span><span>UTC+8 &middot; scroll or pinch to zoom, drag to pan</span>
            </div>
        </div>

        <div class="kpis">
            <div class="kpi">
                <i class="ic"><svg viewBox="0 0 24 24"><path d="M4 19h16M7 19V9M12 19V5M17 19v-7"/></svg></i>
                <div>
                    <small>Alerts in range</small>
                    <div class="num"><b>${inc.length}</b>${kd(inc.length, prevInc.length)}</div>
                </div>
            </div>

            <div class="kpi">
                <i class="ic"><svg viewBox="0 0 24 24"><path d="M12 9v4M12 17h.01M10.3 3.9 2.8 17a2 2 0 0 0 1.7 3h15a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg></i>
                <div>
                    <small>Critical</small>
                    <div class="num">
                        <b style="color:var(--crit)">${sevRows[0][1]}</b>
                        ${kd(sevRows[0][1], prevCrit)}
                    </div>
                </div>
            </div>

            <div class="kpi">
                <i class="ic"><svg viewBox="0 0 24 24"><path d="M12 7v5l3 3"/><circle cx="12" cy="12" r="9"/></svg></i>
                <div>
                    <small>Overdue now</small>
                    <div class="num"><b>${S.d.filter(t => t.kind === 'incident' && t.overdue).length}</b></div>
                </div>
            </div>

            <div class="kpi">
                <i class="ic"><svg viewBox="0 0 24 24"><path d="m5 13 4 4L19 7"/></svg></i>
                <div>
                    <small>Avg time to acknowledge</small>
                    <div class="num"><b>${avg}</b></div>
                </div>
            </div>

            <div class="kpi">
                <i class="ic"><svg viewBox="0 0 24 24"><path d="M12 2v4M12 18v4M4.9 4.9l2.8 2.8M16.3 16.3l2.8 2.8M2 12h4M18 12h4M4.9 19.1l2.8-2.8M16.3 7.7l2.8-2.8"/></svg></i>
                <div>
                    <small>New source IPs (24 h)</small>
                    <div class="num">
                        <b style="color:var(--new)">${newIPs}</b>
                        ${kd(newIPs, prevNewIPs)}
                    </div>
                </div>
            </div>
        </div>

        <div class="dvbr">
            <div class="dvc">
                <h3>Overview <span>status, SLA and blocked IPs</span></h3>
                <div class="dvdr3">
                    ${donut([
                        { v: total - ackN, c: 'var(--pri)', l: 'Open' },
                        { v: ackN, c: 'var(--live)', l: 'Acked' }
                    ], total, 'Status')}
                    ${donut([
                        { v: total - lateN, c: 'var(--live)', l: 'In SLA' },
                        { v: lateN, c: 'var(--bd)', l: 'Late' }
                    ], slaPct + '%', 'SLA')}
                    ${donut([
                        { v: rowsAll.length - blN, c: 'var(--pri)', l: 'Active' },
                        { v: blN, c: 'var(--mut)', l: 'Blocked' }
                    ], rowsAll.length, 'IPs')}
                </div>
            </div>

            <div class="dvc">
                <h3>Alerts per day <span>by severity</span></h3>
                <div class="dvll">
                    <span><i style="background:var(--crit)"></i>Critical</span>
                    <span><i style="background:var(--high)"></i>High</span>
                </div>
                <div class="dvcb"><svg id="dvch"></svg></div>
            </div>

            <div class="dvc">
                <h3>Source IPs per day <span>total vs new</span></h3>
                <div class="dvll">
                    <span><i style="background:var(--pri)"></i>Unique</span>
                    <span><i style="background:var(--new)"></i>New</span>
                </div>
                <div class="dvcb"><svg id="dvln"></svg></div>
            </div>

            <div class="dvstk">
                <div class="dvc"><h3>Top countries <span>alerts</span></h3>${rbars(topC, 'var(--crit)')}</div>
                <div class="dvc"><h3>Top rules <span>alerts</span></h3>${rbars(topR)}</div>
                <div class="dvc"><h3>Top targeted assets <span>alerts</span></h3>${rbars(topA, 'var(--accent2)')}</div>
            </div>
        </div>
        </div>
    `;
}



/* =========================================================
   DASHBOARD CHARTS (prototype v5: bars + line, sized to card)
   ========================================================= */

let dvRO = null;

function dashCharts() {
    const d = S._dc;
    const a = $('#dvch');
    const b = $('#dvln');

    if (!d || !a || !b || !d.length) {
        return;
    }

    const ax = (W, H, L, B, top) => {
        let o = '';

        for (let i = 0; i <= 3; i++) {
            const y = 6 + (H - B - 6) * (1 - i / 3);

            o += `<line x1="${L}" x2="${W}" y1="${y}" y2="${y}" stroke="var(--bd)"/>` +
                `<text x="0" y="${y + 3}" font-size="10" fill="var(--mut)">${Math.round(top * i / 3)}</text>`;
        }

        return o;
    };

    const L = 22;
    const B = 16;

    let W = a.parentElement.clientWidth;
    let H = a.parentElement.clientHeight;

    if (W < 40 || H < 40) {
        return;
    }

    const pw = (W - L) / d.length;
    const top = Math.ceil(Math.max(...d.map(x => x.c + x.h)) / 3) * 3 || 3;
    const sc = v => v / top * (H - B - 6);
    const bw = Math.min(pw * .66, 22);
    const st = Math.ceil(d.length / 6);
    let o = ax(W, H, L, B, top);

    d.forEach((x, i) => {
        const cx = L + pw * i + (pw - bw) / 2;
        const hh = sc(x.h);
        const hc = sc(x.c);
        const y0 = H - B;

        if (x.h) {
            o += `<rect x="${cx}" y="${y0 - hh}" width="${bw}" height="${hh}" rx="2" fill="var(--high)"/>`;
        }

        if (x.c) {
            o += `<rect x="${cx}" y="${y0 - hh - hc - (x.h ? 1.5 : 0)}" width="${bw}" height="${hc}" rx="2" fill="var(--crit)"/>`;
        }

        if (i % st === 0) {
            o += `<text x="${cx + bw / 2}" y="${H - 3}" font-size="10" text-anchor="middle" fill="var(--mut)">${x.l}</text>`;
        }
    });

    a.setAttribute('viewBox', `0 0 ${W} ${H}`);
    a.innerHTML = o;

    W = b.parentElement.clientWidth;
    H = b.parentElement.clientHeight;

    const pw2 = (W - L - 6) / Math.max(1, d.length - 1);
    const t3 = Math.ceil((Math.max(1, ...d.map(x => x.u)) + 1) / 3) * 3;
    const y = v => 6 + (H - B - 6) * (1 - v / t3);

    const line = (arr, c) =>
        `<polyline fill="none" stroke="${c}" stroke-width="2" stroke-linejoin="round" ` +
        `points="${arr.map((v, i) => (L + pw2 * i) + ',' + y(v)).join(' ')}"/>` +
        arr.map((v, i) =>
            `<circle cx="${L + pw2 * i}" cy="${y(v)}" r="2.4" fill="${c}"/>`
        ).join('');

    b.setAttribute('viewBox', `0 0 ${W} ${H}`);
    b.innerHTML = ax(W, H, L, B, t3) +
        line(d.map(x => x.u), 'var(--pri)') +
        line(d.map(x => x.nw), 'var(--new)') +
        d.map((x, i) =>
            i % Math.ceil(d.length / 5) === 0
                ? `<text x="${L + pw2 * i}" y="${H - 3}" font-size="10" text-anchor="middle" fill="var(--mut)">${x.l}</text>`
                : ''
        ).join('');

    if (!dvRO) {
        dvRO = new ResizeObserver(() => dashCharts());
    }

    dvRO.disconnect();
    dvRO.observe(a.parentElement);
}


/* =========================================================
   REPORTS VIEW
   ========================================================= */

function reports() {
    const tabs = [
        ['batch', 'Batch reports'],
        ['incident', 'Individual reports'],
        ['custom', 'Custom reports']
    ];

    let list = S.d.filter(t =>
        S.rt === 'batch'
            ? t.kind === 'batch'
            : S.rt === 'incident'
                ? (
                    t.kind === 'incident' &&
                    ['Critical', 'High'].includes(t.sev)
                )
                : true
    );

    if (S.rt === 'custom') {
        list = list.filter(t =>
            (!S.from || dayKey(t.ts) >= S.from) &&
            (!S.to || dayKey(t.ts) <= S.to) &&
            (!S.sev || t.sev === S.sev)
        );
    }

    const gq = S.rt === 'custom'
        ? `kind=custom&from=${S.from}&to=${S.to}&sev=${S.sev}`
        : `kind=${S.rt}`;

    const filt = S.rt === 'custom'
        ? `<div class="bar">
            ${rangePicker('from', 'to')}

            <select id="rs">
                <option value="">Any severity</option>

                ${['Critical', 'High'].map(s =>
                    `<option${S.sev === s ? ' selected' : ''}>${s}</option>`
                ).join('')}
            </select>
        </div>`
        : '';

    const rows = list.map(t =>
        `<tr>
            <td class="nw">${when(t.ts)}</td>
            <td class="nw id">${esc(t.id)}</td>
            <td class="nw">
                ${t.kind === 'batch' ? 'Batch report' : 'Individual report'}
            </td>
            <td class="sm">${esc(t.desc) || '-'}</td>
            <td>${sevPill(t)}</td>
            <td>${stSel(t)}</td>
            <td>${dl('id=' + encodeURIComponent(t.id))}</td>
        </tr>`
    ).join('');

    return `
        <div style="display:flex;justify-content:space-between;align-items:flex-end">
            <div>
                <h2>Reports</h2>
                <p class="d">Generate and download security reports.</p>
            </div>

            <details class="dd">
                <summary class="btn">Generate report &#9662;</summary>

                <div class="menu">
                    <a href="/api/report?fmt=pdf&${gq}">PDF</a>
                    <a href="/api/report?fmt=xlsx&${gq}">XLSX</a>
                </div>
            </details>
        </div>

        <div class="tabs">
            ${tabs.map(([k, l]) =>
                `<button data-rt="${k}" class="${S.rt === k ? 'on' : ''}">
                    ${l}
                </button>`
            ).join('')}
        </div>

        ${filt}

        <div class="card">
            <table>
                <tr>
                    <th>Date generated (UTC+8)</th>
                    <th>Ticket</th>
                    <th>Type</th>
                    <th>Summary</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Download</th>
                </tr>

                ${rows}
            </table>

            ${rows
                ? ''
                : '<div class="empty">No reports in this view yet.</div>'
            }
        </div>
    `;
}


/* =========================================================
   AUDIT LOG VIEW
   ========================================================= */

function audit() {
    const M = S.audMeta || {
        total: 0,
        page: 1,
        pages: 1,
        size: S.aps,
        bytes: 0
    };

    const rows = S.aud.map(a =>
        `<tr>
            <td class="nw">${when(a.ts)}</td>
            <td class="nw">${esc(a.actor)}</td>
            <td class="nw">${esc(a.ip)}</td>

            <td class="nw">
                <span class="tag" style="margin:0">
                    ${esc(a.action)}
                </span>
            </td>

            <td class="nw id">${esc(a.target)}</td>
            <td>${esc(a.detail)}</td>
        </tr>`
    ).join('');

    const sz = M.bytes >= 1048576
        ? (M.bytes / 1048576).toFixed(1) + ' MB'
        : Math.max(1, Math.round(M.bytes / 1024)) + ' KB';

    const from = M.total
        ? (M.page - 1) * M.size + 1
        : 0;

    const to = Math.min(M.page * M.size, M.total);

    return `
        <div style="display:flex;justify-content:space-between;align-items:flex-end;gap:12px;flex-wrap:wrap">
            <div>
                <h2>Audit log</h2>
                <p class="d">
                    Every status change, note, assignment and deletion.
                    The name is what the operator typed.
                    The IP comes from nginx.
                </p>
            </div>

            <button class="btn red"
                data-acl="1"
                style="margin-bottom:20px">
                Clean up log
            </button>
        </div>

        <div class="card">
            <table>
                <tr>
                    <th>Time (UTC+8)</th>
                    <th>Who</th>
                    <th>IP</th>
                    <th>Action</th>
                    <th>Ticket</th>
                    <th>Detail</th>
                </tr>

                ${rows}
            </table>

            ${rows
                ? ''
                : '<div class="empty">No audit entries yet.</div>'
            }
        </div>

        <div class="pager">
            <span class="mu">
                Showing ${from}-${to} of ${M.total} entries
                &middot; log size ${sz}
            </span>

            <span style="display:flex;gap:10px;align-items:center">
                <button class="btn ghost"
                    data-ap="-1"
                    ${M.page <= 1 ? ' disabled' : ''}>
                    Previous
                </button>

                <span class="mu">Page ${M.page} of ${M.pages}</span>

                <button class="btn ghost"
                    data-ap="1"
                    ${M.page >= M.pages ? ' disabled' : ''}>
                    Next
                </button>

                <select data-ak="aps">
                    ${[10, 25, 50, 100].map(n =>
                        `<option value="${n}"${n === S.aps ? ' selected' : ''}>
                            ${n} per page
                        </option>`
                    ).join('')}
                </select>
            </span>
        </div>
    `;
}


/* =========================================================
   LOAD AUDIT LOG DATA
   ========================================================= */

async function loadAudit(force) {
    try {
        const r = await fetch('/api/audit?page=' + S.ap + '&size=' + S.aps);
        const txt = await r.text();

        if (!force && txt === S.audRaw) {
            return;
        }

        S.audRaw = txt;

        const j = JSON.parse(txt);

        S.aud = j.rows || [];
        S.audMeta = j;
        S.ap = j.page;

        if (S.tab === 'audit') {
            render();
        }
    } catch (e) {
    }
}


/* =========================================================
   MAIN RENDER FUNCTION
   ========================================================= */

function render() {
    $('#view').innerHTML = {
        tickets,
        dash,
        reports,
        audit
    }[S.tab]();

    document.querySelectorAll('aside [data-tab]').forEach(b =>
        b.classList.toggle('on', b.dataset.tab === S.tab)
    );

    if (S.tab === 'dash') {
        initMap();
        dashCharts();
    }
}


/* =========================================================
   LOAD TICKET DATA
   ========================================================= */

async function load(force) {
    try {
        const r = await fetch('/api/tickets');
        const txt = await r.text();

        if (!force && txt === S.raw) {
            return;
        }

        const busy =
            (
                document.activeElement &&
                document.activeElement.matches('select,input,textarea')
            ) ||
            document.querySelector('.dd[open]') ||
            $('#mask').classList.contains('on');

        if (!force && busy) {
            return;
        }

        S.raw = txt;

        const j = JSON.parse(txt);

        S.d = j.tickets;

        // ts arrives as text: keep a numeric copy for all date maths
        S.d.forEach(t => {
            const n = typeof t.ts === 'number' ? t.ts : Date.parse(t.ts);

            t.tms = isNaN(n) ? Date.parse(String(t.ts).replace(' ', 'T')) : n;
        });
        S.ST = j.statuses;
        S.CL = j.closed;
        S.SLA = j.sla || {};
        S.me = j.me || '';
        S._ipStats = null;

        try {
            const br = await fetch('/api/blocked');
            if (br.ok) {
                const bj = await br.json();
                S.blocked = new Set(bj.blocked || []);
            }
        } catch (e) {
        }

        $('#logout').title =
            'Sign out' + (S.me ? ' (' + S.me + ')' : '');

        S.sel.forEach(i => {
            if (!by(i)) {
                S.sel.delete(i);
            }
        });

        render();

    } catch (e) {
    }
}


/* =========================================================
   TICKET DETAIL DRAWER
   ========================================================= */

async function openDrawer(id) {
    S.cur = id;

    const r = await fetch('/api/ticket?id=' + encodeURIComponent(id));

    if (!r.ok) {
        return;
    }

    const j = await r.json();

    if (S.cur !== id) {
        return;
    }

    const t = j.ticket;

    const kv = (k, v) =>
        `<div class="kv">
            <span>${k}</span>
            <b>${v}</b>
        </div>`;

    const sla = S.SLA[t.sev];

    $('#dtitle').innerHTML =
        '<b>' + esc(t.id) + '</b> ' +
        sevPill(t) +
        (t.overdue ? '<span class="late">Overdue</span>' : '');

    const tl = j.events.map(e =>
        `<li>
            <b>${esc(e.what)}</b>
            <div class="mu">
                ${fdt(e.ts)}${e.actor ? ' - ' + esc(e.actor) : ''}
            </div>
        </li>`
    ).join('');

    const kids = j.children.map(c =>
        `<button class="linkb" data-open="${esc(c.id)}">
            ${esc(c.id)} - ${esc(c.desc)}
        </button>`
    ).join('');

    $('#dbody').innerHTML = `
        <div class="kv">
            <span>Status</span>
            ${stSel(t)}
        </div>

        ${kv('Opened', fdt(t.ts))}
        ${kv('Rule', esc(t.rule || '-') + (t.level ? ' (level ' + esc(t.level) + ')' : ''))}
        ${kv('Summary', esc(t.desc) || '-')}
        ${kv('Agent', esc(t.agent) || '-')}
        ${kv('Source IP', esc(t.ip) || '-')}

        ${kv('Acknowledged', t.ack_ts ? fdt(t.ack_ts) : 'Not yet')}
        ${kv('Time to acknowledge', dur(t.tta))}
        ${kv('Target (' + t.sev + ')', sla ? dur(sla * 60) : '-')}

        <div class="h3">Assignee and notes</div>

        <input id="as"
            value="${esc(t.assignee)}"
            placeholder="Assignee (name)"
            style="width:100%;margin-bottom:10px">

        <textarea id="nt"
            rows="4"
            placeholder="Notes"
            style="width:100%">${esc(j.notes)}</textarea>

        <div style="display:flex;gap:12px;align-items:center;margin-top:10px">
            <button class="btn" data-save="1">Save</button>
            <span class="mu" id="sv"></span>
        </div>

        ${kids ? '<div class="h3">Linked tickets</div>' + kids : ''}

        <div class="h3">Timeline</div>

        <ol class="tl">
            ${tl || '<li class="mu">No events recorded.</li>'}
        </ol>

        <div class="h3">Raw log</div>

        ${t.kind === 'batch'
            ? '<div class="mu">Batch reports have no single raw log. Open a linked ticket.</div>'
            : `<pre class="raw">${j.raw
                ? esc(j.raw)
                : 'Not found in alerts.json (older than the scanned window, rotated, or a test alert).'
            }</pre>`
        }
    `;

    $('#dr').classList.add('on');
    $('#dmask').classList.add('on');
}


/* =========================================================
   CLOSE DETAIL DRAWER
   ========================================================= */

function closeDrawer() {
    S.cur = null;

    $('#dr').classList.remove('on');
    $('#dmask').classList.remove('on');
}


/* =========================================================
   DELETE TICKET MODAL
   ========================================================= */

function openDel() {
    const n = S.del.length;

    $('#mtxt').textContent =
        n === 1
            ? 'Delete ' + S.del[0] + '. A backup copy is saved first.'
            : 'Delete ' + n + ' selected tickets. A backup copy is saved first.';

    $('#kidsrow').style.display =
        S.del.some(i => (by(i) || { children: [] }).children.length)
            ? 'block'
            : 'none';

    $('#kids').checked = false;
    $('#pw').value = '';
    $('#err').textContent = '';

    $('#mask').classList.add('on');
    $('#pw').focus();
}


/* =========================================================
   CLICK EVENT HANDLER
   ========================================================= */

document.addEventListener('click', async e => {
    const T = e.target;

    // Close dropdowns when clicking outside them.
    if (!T.closest('.dd')) {
        document.querySelectorAll('.dd[open]').forEach(d =>
            d.removeAttribute('open')
        );
    }

    const t = T.closest(
        '[data-tab],[data-f],[data-rt],[data-tog],[data-del],' +
        '[data-pg],[data-clr],[data-bapply],[data-bdel],[data-bclr],' +
        '[data-open],[data-days],[data-save],[data-rng],[data-rapply],' +
        '[data-ap],[data-acl],[data-mk],[data-bs],[data-bmk]'
    );

    if (t) {
        const D = t.dataset;

        // Navigation tabs.
        if (D.tab) {
            S.tab = D.tab;
            closeDrawer();
            render();

            if (D.tab === 'audit') {
                loadAudit();
            }
        }

        // Ticket filters.
        else if (D.f) {
            S.f = D.f;
            S.pg = 1;
            render();
        }

        // Report tabs.
        else if (D.rt) {
            S.rt = D.rt;
            render();
        }

        // Expand or collapse batch tickets.
        else if (D.tog) {
            S.open.has(D.tog)
                ? S.open.delete(D.tog)
                : S.open.add(D.tog);

            render();
        }

        // Delete individual ticket.
        else if (D.del) {
            S.del = [D.del];
            openDel();
        }

        // Ticket pagination.
        else if (D.pg) {
            S.pg += +D.pg;
            render();
        }

        // Clear ticket filters.
        else if (D.clr) {
            S.q = S.fd1 = S.fd2 = S.fs = S.fa = S.fst = '';
            S.pg = 1;
            render();
        }

        // Apply bulk status change.
        else if (D.bapply) {
            const ids = new Set(S.sel);
            const st = $('#bst').value;
            const nowIso = new Date().toISOString();

            // Show the change instantly; the server confirms in the background.
            S.d.forEach(t => {
                if (ids.has(t.id)) {
                    t.status = st;

                    if (st !== 'New' && !t.ack_ts) {
                        t.ack_ts = nowIso;
                    }

                    if (S.CL.includes(st)) {
                        t.overdue = false;
                    }
                }
            });

            S.sel.clear();
            S._ipStats = null;
            render();

            post('/api/bulk', {
                ids: [...ids],
                status: st
            }).then(() => load(true), () => load(true));
        }

        // Bulk delete selected tickets.
        else if (D.bdel) {
            S.del = [...S.sel];
            openDel();
        }

        // Clear ticket selection.
        else if (D.bclr) {
            S.sel.clear();
            render();
        }

        // Open ticket details.
        else if (D.open) {
            openDrawer(D.open);
        }

        // Change dashboard date range.
        else if (D.days) {
            S.days = +D.days;
            render();
        }

        // Audit log pagination.
        else if (D.ap) {
            S.ap += +D.ap;
            loadAudit(true);
        }

        // Open audit cleanup modal.
        else if (D.acl) {
            openClr();
        }

        // Create ticket from an individual batch alert.
        else if (D.mk) {
            bact('/api/batch/ticket', {
                id: D.mk,
                index: +D.mi,
                rule: D.mr
            });
        }

        // Create tickets for all unassigned batch alerts.
        else if (D.bmk) {
            bact(
                '/api/batch/ticket',
                {
                    id: D.bmk,
                    all: true
                },
                'Create ' + D.bn +
                ' ticket(s) for the alerts in this batch that have none?'
            );
        }

        // Update all tickets inside a batch.
        else if (D.bs) {
            bact(
                '/api/batch/status',
                {
                    id: D.bid,
                    status: D.bs
                },
                'Set the batch and every ticket inside it to ' + D.bs + '?'
            );
        }

        // Apply date range preset.
        else if (D.rng) {
            const m = t.closest('.menu');

            applyRng(
                D.rng,
                m.dataset.ra,
                m.dataset.rb
            );
        }

        // Apply custom date range.
        else if (D.rapply) {
            const m = t.closest('.menu');
            const a = m.dataset.ra;
            const b = m.dataset.rb;

            S[a] = $('#rng1').value;
            S[b] = $('#rng2').value;

            if (S[a] && S[b] && S[a] > S[b]) {
                const x = S[a];
                S[a] = S[b];
                S[b] = x;
            }

            S.pg = 1;
            render();
        }

        // Save ticket metadata.
        else if (D.save) {
            const id = S.cur;

            await post('/api/meta', {
                id,
                assignee: $('#as').value,
                notes: $('#nt').value
            });

            load(true);
            await openDrawer(id);

            $('#sv').textContent = 'Saved';
        }

        return;
    }

    // Open ticket details when clicking a table row.
    const r = T.closest('tr[data-row]');

    if (r && !T.closest('select,input,a,button,.dd')) {
        openDrawer(r.dataset.row);
    }
});


/* =========================================================
   CHANGE EVENT HANDLER
   ========================================================= */

document.addEventListener('change', async e => {
    const t = e.target;
    const D = t.dataset;

    // Update ticket status.
    if (D.st) {
        D.v = t.value;

        await post('/api/status', {
            id: D.st,
            status: t.value
        });

        await load(true);

        if (S.cur === D.st) {
            openDrawer(D.st);
        }
    }

    // Change audit log page size.
    else if (D.ak) {
        S[D.ak] = +t.value;
        S.ap = 1;
        loadAudit(true);
    }

    // Update ticket filters or page size.
    else if (D.k) {
        S[D.k] = D.k === 'ps'
            ? +t.value
            : t.value;

        S.pg = 1;
        render();
    }

    // Select or deselect an individual ticket.
    else if (D.sel) {
        t.checked
            ? S.sel.add(D.sel)
            : S.sel.delete(D.sel);

        render();
    }

    // Select or deselect all tickets on the current page.
    else if (D.all !== undefined) {
        pageList().forEach(x =>
            t.checked
                ? S.sel.add(x.id)
                : S.sel.delete(x.id)
        );

        render();
    }

    // Custom report date filters.
    else if (t.id === 'rf') {
        S.from = t.value;
        render();
    }

    else if (t.id === 'rtt') {
        S.to = t.value;
        render();
    }

    else if (t.id === 'rs') {
        S.sev = t.value;
        render();
    }
});


/* =========================================================
   SEARCH INPUT HANDLER
   ========================================================= */

document.addEventListener('input', e => {
    if (e.target.id === 'q') {
        S.q = e.target.value;
        S.pg = 1;

        const p = e.target.selectionStart;

        render();

        const q = $('#q');

        q.focus();
        q.setSelectionRange(p, p);
    }
});


/* =========================================================
   KEYBOARD SHORTCUTS
   ========================================================= */

document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
        closeDrawer();

        $('#mask').classList.remove('on');
        $('#amask').classList.remove('on');
    }
});


/* =========================================================
   DRAWER AND MODAL CONTROLS
   ========================================================= */

$('#dmask').onclick = closeDrawer;
$('#dx').onclick = closeDrawer;

$('#mc').onclick = () =>
    $('#mask').classList.remove('on');


/* =========================================================
   AUDIT LOG CLEANUP
   ========================================================= */

function openClr() {
    $('#apw').value = '';
    $('#aerr').textContent = '';

    $('#amask').classList.add('on');
    $('#apw').focus();
}

$('#amc').onclick = () =>
    $('#amask').classList.remove('on');


$('#amok').onclick = async () => {
    const v = $('#amode').value;

    const r = await post('/api/audit/clear', {
        password: $('#apw').value,
        mode: v === 'all' ? 'all' : 'older',
        days: v === 'all' ? 0 : +v
    });

    const j = await r.json();

    if (!r.ok) {
        $('#aerr').textContent = j.error;
        return;
    }

    $('#amask').classList.remove('on');

    S.ap = 1;
    loadAudit(true);
};


/* =========================================================
   DELETE TICKET CONFIRMATION
   ========================================================= */

$('#mok').onclick = async () => {
    const r = await post('/api/delete', {
        ids: S.del,
        password: $('#pw').value,
        with_children: $('#kids').checked
    });

    const j = await r.json();

    if (!r.ok) {
        $('#err').textContent = j.error;
        return;
    }

    $('#mask').classList.remove('on');

    S.sel.clear();

    closeDrawer();
    load(true);
};


/* =========================================================
   SIDEBAR CONTROLS
   ========================================================= */

$('#pinb').onclick = () => {
    $('#sb').classList.toggle('pin');
    $('#pinb').classList.toggle('on');
};


/* =========================================================
   AUDIT ACTOR NAME CONTROL
   ========================================================= */

$('#who').onclick = () => {
    localStorage.removeItem('awb-actor');

    actor();
    showWho();
};


/* =========================================================
   LOGOUT
   ========================================================= */

$('#logout').onclick = async () => {
    try {
        await fetch('/api/logout', {
            method: 'POST',
            headers: {
                'X-AWB': '1'
            },
            body: '{}'
        });
    } catch (e) {
    }

    location.href = '/login';
};


/* =========================================================
   THEME CONFIGURATION
   ========================================================= */

const SUN = `
    <svg class="i" viewBox="0 0 24 24">
        <circle cx="12" cy="12" r="4"/>
        <path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19"/>
    </svg>`;

const MOON = `
    <svg class="i" viewBox="0 0 24 24">
        <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>
    </svg>`;

function theme(n) {
    document.documentElement.dataset.theme = n;

    localStorage.setItem('awb-theme', n);

    $('#theme').innerHTML = n === 'dark'
        ? SUN
        : MOON;
}

// Initialize saved theme.
theme(localStorage.getItem('awb-theme') || 'light');

// Toggle between light and dark themes.
$('#theme').onclick = () =>
    theme(
        document.documentElement.dataset.theme === 'dark'
            ? 'light'
            : 'dark'
    );


/* =========================================================
   CLOCK AND AUTOMATIC DATA REFRESH
   ========================================================= */

// Update the displayed clock every second.
setInterval(() => {
    $('#clock').textContent =
        new Date().toLocaleTimeString('en-US', {
            ...TZ
        }) + ' (UTC+8)';
}, 1000);


// Refresh ticket and audit data (never overlapping, paused when the tab is hidden).
let loadBusy = false;

setInterval(async () => {
    if (loadBusy || document.hidden) {
        return;
    }

    loadBusy = true;

    try {
        await load(false);

        if (S.tab === 'audit') {
            await loadAudit();
        }
    } finally {
        loadBusy = false;
    }
}, 15000);


/* =========================================================
   INITIALIZE APPLICATION
   ========================================================= */

showWho();
load(true);
