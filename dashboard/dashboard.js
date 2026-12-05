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
    audMeta: null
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

        <div class="kpis">
            <div class="kpi">
                <small>Alerts in range</small>
                <b>${inc.length}</b>
            </div>

            <div class="kpi">
                <small>Critical</small>
                <b>${sevRows[0][1]}</b>
            </div>

            <div class="kpi">
                <small>Overdue now</small>
                <b>${S.d.filter(t => t.overdue).length}</b>
            </div>

            <div class="kpi">
                <small>Avg time to acknowledge</small>
                <b>${avg}</b>
            </div>
        </div>

        <div class="grid2">
            <div class="panel wide">
                <h3>Alerts per day</h3>
                <div class="dwrap">${cols}</div>
            </div>

            <div class="panel">
                <h3>By severity</h3>
                ${hb(sevRows)}
            </div>

            <div class="panel">
                <h3>Top rules</h3>
                ${hb(top(t => t.rule ? t.rule + ' - ' + t.desc : ''))}
            </div>

            <div class="panel">
                <h3>Top source IPs</h3>
                ${hb(top(t => t.ip))}
            </div>

            <div class="panel">
                <h3>Top agents</h3>
                ${hb(top(t => t.agent))}
            </div>
        </div>
    `;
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
        S.ST = j.statuses;
        S.CL = j.closed;
        S.SLA = j.sla || {};
        S.me = j.me || '';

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
            await post('/api/bulk', {
                ids: [...S.sel],
                status: $('#bst').value
            });

            S.sel.clear();
            load(true);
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


// Refresh ticket and audit data every five seconds.
setInterval(() => {
    load(false);

    if (S.tab === 'audit') {
        loadAudit();
    }
}, 5000);


/* =========================================================
   INITIALIZE APPLICATION
   ========================================================= */

showWho();
load(true);
