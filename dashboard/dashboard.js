/* =========================================================
   DASHBOARD VIEW  (attack map + charts)
   Needs world.js (map outlines, made by make_world.mjs).
   Only this view is touched. render() is unchanged.
   ========================================================= */

// Where your Wazuh server is (the dashed line on the map ends here).
const DMX_SERVER = { lat: 41.26, lon: -95.86, label: 'Server' };

// IP -> location lookup. Replace with your own backend later,
// e.g. ip => '/api/geo?ip=' + ip  (see dmxNorm for accepted shapes).
const DMX_GEO_URL = ip => 'https://ipwho.is/' + encodeURIComponent(ip);
const DMX_GEO_TTL = 30 * 864e5;

const DMX = {
    V: { k: 1, x: 0, y: 0 }, k0: 1, fresh: true, cw: 1, ch: 1,
    F: 'all', sel: '', svg: null, ro: null, rt: null,
    P: [], busy: new Set(), geo: {}
};

try {
    DMX.geo = JSON.parse(localStorage.getItem('awb.geo') || '{}');
} catch (e) {
}


/* ---------- location lookup ---------- */

const dmxPrivate = ip =>
    !/^[\d.]+$|:/.test(ip) ||
    /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) ||
    /^(::1|fe80|fc|fd)/i.test(ip);

function dmxNorm(j) {
    if (!j || j.success === false) return null;

    const lat = +(j.latitude ?? j.lat), lon = +(j.longitude ?? j.lon);

    if (!isFinite(lat) || !isFinite(lon) || (!lat && !lon)) return null;

    const c = j.connection;

    return {
        lat, lon,
        city: j.city || '',
        cc: j.country || j.country_name || '',
        asn: c ? 'AS' + c.asn + ' ' + (c.org || c.isp || '') : (j.asn || '')
    };
}

async function dmxGeoLoad(ips) {
    const need = ips.filter(ip =>
        !dmxPrivate(ip) &&
        !DMX.busy.has(ip) &&
        !(DMX.geo[ip] && Date.now() - DMX.geo[ip].t < DMX_GEO_TTL)
    ).slice(0, 40);

    if (!need.length) return;

    need.forEach(ip => DMX.busy.add(ip));

    let i = 0;

    const worker = async () => {
        while (i < need.length) {
            const ip = need[i++];

            try {
                const r = await fetch(DMX_GEO_URL(ip));
                const g = dmxNorm(await r.json());

                DMX.geo[ip] = g ? { ...g, t: Date.now() } : { fail: 1, t: Date.now() };
                DMX.busy.delete(ip);
            } catch (e) {
                setTimeout(() => DMX.busy.delete(ip), 60000);
            }
        }
    };

    await Promise.all([worker(), worker(), worker(), worker()]);

    try {
        localStorage.setItem('awb.geo', JSON.stringify(DMX.geo));
    } catch (e) {
    }

    if ($('#m-mw')) dmxPaint();
}


/* ---------- map maths (same projection as world.js) ---------- */

function dmxProj(lat, lon) {
    const l = lon * Math.PI / 180, p = lat * Math.PI / 180,
        p2 = p * p, p4 = p2 * p2;

    return [
        WORLD.tx + WORLD.k * l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4))),
        WORLD.ty - WORLD.k * p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)))
    ];
}

function dmxFit() {
    const r = $('#m-mw').getBoundingClientRect(), V = DMX.V,
        was = V.k <= DMX.k0 * 1.001;

    DMX.cw = r.width;
    DMX.ch = r.height;
    DMX.svg.setAttribute('width', r.width);
    DMX.svg.setAttribute('height', r.height);
    DMX.k0 = Math.min(r.width / 960, r.height / 480);

    if (DMX.fresh || was) {
        V.k = DMX.k0;
        DMX.fresh = false;
    }

    dmxApply();
}

function dmxApply() {
    const V = DMX.V, w = 960 * V.k, h = 480 * V.k;

    V.x = w <= DMX.cw ? (DMX.cw - w) / 2 : Math.min(0, Math.max(DMX.cw - w, V.x));
    V.y = h <= DMX.ch ? (DMX.ch - h) / 2 : Math.min(0, Math.max(DMX.ch - h, V.y));

    $('#m-world').setAttribute('transform', `translate(${V.x} ${V.y}) scale(${V.k})`);
    dmxPlace();

    clearTimeout(DMX.rt);
    DMX.rt = setTimeout(dmxPins, 120);
}

function dmxZoom(px, py, f) {
    const V = DMX.V, nk = Math.min(DMX.k0 * 40, Math.max(DMX.k0, V.k * f));

    f = nk / V.k;
    V.x = px - (px - V.x) * f;
    V.y = py - (py - V.y) * f;
    V.k = nk;
    dmxApply();
}

function dmxFocus(x, y, t) {
    const V = DMX.V;

    t = Math.min(DMX.k0 * 40, Math.max(V.k, t));

    const f = V.k, fx = V.x, fy = V.y,
        tx = DMX.cw / 2 - x * t, ty = DMX.ch / 2 - y * t, t0 = performance.now();

    const step = n => {
        const u = Math.min(1, (n - t0) / 400), e = 1 - Math.pow(1 - u, 3);

        V.k = f + (t - f) * e;
        V.x = fx + (tx - fx) * e;
        V.y = fy + (ty - fy) * e;
        dmxApply();

        if (u < 1) requestAnimationFrame(step);
    };

    requestAnimationFrame(step);
}


/* ---------- data ---------- */

function dmxData() {
    const n = S.days, DAY = 864e5, inc = S.d.filter(t => t.kind === 'incident'),
        keys = [], pkeys = [];

    for (let i = n - 1; i >= 0; i--) keys.push(dayKey(Date.now() - i * DAY));
    for (let i = 2 * n - 1; i >= n; i--) pkeys.push(dayKey(Date.now() - i * DAY));

    const cur = inc.filter(t => keys.includes(dayKey(t.ts))),
        prev = inc.filter(t => pkeys.includes(dayKey(t.ts))),
        first = {}, agg = {};

    inc.forEach(t => {
        const ms = +new Date(t.ts);

        if (t.ip && (!(t.ip in first) || ms < first[t.ip])) first[t.ip] = ms;
    });

    cur.forEach(t => {
        if (!t.ip) return;

        const a = agg[t.ip] || (agg[t.ip] = { ip: t.ip, c: 0, h: 0, last: 0 });

        t.sev === 'Critical' ? a.c++ : a.h++;
        a.last = Math.max(a.last, +new Date(t.ts));
    });

    let unloc = 0;
    const P = [];

    Object.values(agg).forEach(a => {
        const g = DMX.geo[a.ip];

        if (!g || g.fail) {
            unloc++;
            return;
        }

        const [x, y] = dmxProj(g.lat, g.lon);

        P.push({
            ...a, ...g, x, y,
            n: a.c + a.h,
            nw: first[a.ip] >= Date.now() - DAY
        });
    });

    P.sort((a, b) => b.n - a.n);

    return { n, inc, keys, pkeys, cur, prev, first, P, unloc, ips: Object.keys(agg) };
}

const dmxCnt = p =>
    DMX.F === 'c' ? p.c : DMX.F === 'h' ? p.h : p.n;

const dmxVis = () =>
    DMX.P.map((p, i) => i).filter(i => dmxCnt(DMX.P[i]) > 0);

const dmxCol = p =>
    DMX.F === 'c' ? 'var(--m-crit)'
        : DMX.F === 'h' ? 'var(--m-high)'
            : p.c > 0 ? 'var(--m-crit)' : 'var(--m-high)';


/* ---------- pins, clusters, glow ---------- */

function dmxClusters() {
    const v = dmxVis(), used = new Set(), out = [], P = DMX.P;

    v.forEach(i => {
        if (used.has(i)) return;

        const grp = [i];
        used.add(i);

        v.forEach(j => {
            if (j !== i && !used.has(j) &&
                Math.hypot((P[i].x - P[j].x) * DMX.V.k, (P[i].y - P[j].y) * DMX.V.k) < 26) {
                grp.push(j);
                used.add(j);
            }
        });

        out.push(grp);
    });

    return out;
}

function dmxPlace() {
    const P = DMX.P, k = DMX.V.k;

    document.querySelectorAll('#m-gp .pin').forEach(g => {
        let x, y;

        if (g.dataset.cl) {
            const ix = g.dataset.cl.split(',').map(Number);

            x = ix.reduce((a, i) => a + P[i].x, 0) / ix.length;
            y = ix.reduce((a, i) => a + P[i].y, 0) / ix.length;
        } else {
            x = P[g.dataset.i].x;
            y = P[g.dataset.i].y;
        }

        g.setAttribute('transform', `translate(${x} ${y}) scale(${1 / k})`);
    });

    const s = $('#m-gs');

    if (s) {
        const q = dmxProj(DMX_SERVER.lat, DMX_SERVER.lon);
        s.setAttribute('transform', `translate(${q[0]} ${q[1]}) scale(${1 / k})`);
    }
}

function dmxHeat() {
    const by = {};

    dmxVis().forEach(i => {
        const p = DMX.P[i], o = by[p.cc] || (by[p.cc] = { x: 0, y: 0, n: 0, c: 0 });

        o.x += p.x;
        o.y += p.y;
        o.n++;
        o.c += dmxCnt(p);
    });

    const mx = Math.max(1, ...Object.values(by).map(o => o.c));

    $('#m-heat').innerHTML = Object.values(by).map(o => {
        const t = o.c / mx;

        return `<circle cx="${o.x / o.n}" cy="${o.y / o.n}" r="${(10 + t * 34).toFixed(1)}" fill="var(--pri)" opacity="${(.1 + t * .26).toFixed(2)}"/>`;
    }).join('');
}

function dmxPins() {
    if (!$('#m-gp')) return;

    const P = DMX.P, v = dmxVis();
    let S0 = P.findIndex(p => p.ip === DMX.sel);

    if (!v.includes(S0)) {
        S0 = v.length ? v[0] : -1;
        DMX.sel = S0 >= 0 ? P[S0].ip : '';
    }

    let g = `<g id="m-gs"><rect x="-4" y="-4" width="8" height="8" rx="2" fill="var(--m-srv)" stroke="var(--card)" stroke-width="1.2"/><text y="-9" font-size="8" text-anchor="middle" fill="var(--tx)">${esc(DMX_SERVER.label)}</text></g>`;

    dmxClusters().forEach(grp => {
        if (grp.length > 1) {
            const c = grp.some(i => P[i].c > 0) ? 'var(--m-crit)' : 'var(--m-high)',
                n = Math.min(3, grp.length),
                off = [[0, -3.4], [3, 2], [-3, 2]];
            let dots = '';

            for (let d = n - 1; d >= 0; d--) {
                dots += `<circle cx="${off[d][0]}" cy="${off[d][1]}" r="4.6" fill="${c}" opacity="${d ? .72 : 1}" stroke="var(--card)" stroke-width="1"/>`;
            }

            g += `<g class="pin" data-cl="${grp.join(',')}">${dots}<circle r="11" fill="transparent"/></g>`;
            return;
        }

        const i = grp[0], p = P[i], c = dmxCol(p),
            r = Math.min(5.5, 2.4 + Math.sqrt(dmxCnt(p)) * .42);

        g += `<g class="pin${i === S0 ? ' on' : ''}" data-i="${i}">` +
            (p.nw
                ? `<circle class="son nw" r="${r}" stroke="${c}"/><circle class="son nw d" r="${r}" stroke="${c}"/>`
                : `<circle class="son od" r="${r}" stroke="${c}"/>`) +
            `<circle r="${r}" fill="${c}" stroke="var(--card)" stroke-width="1"/>` +
            `<circle class="sl" r="${r + 3}" fill="none" stroke="var(--tx)" stroke-width="1"/>` +
            (p.nw
                ? `<g pointer-events="none"><rect x="${r + 2}" y="${-r - 11}" width="22" height="10" rx="5" fill="var(--m-new)"/><text x="${r + 13}" y="${-r - 3.5}" text-anchor="middle" font-size="7" font-weight="700" fill="#fff">NEW</text></g>`
                : '') +
            `<circle r="${r + 6}" fill="transparent"/></g>`;
    });

    $('#m-gp').innerHTML = g;
    dmxHeat();
    dmxArc();
    dmxPlace();
}

function dmxArc() {
    const p = DMX.P.find(p => p.ip === DMX.sel), el = $('#m-ga');

    if (!p) {
        el.innerHTML = '';
        return;
    }

    const q = dmxProj(DMX_SERVER.lat, DMX_SERVER.lon);

    el.innerHTML = `<path d="M${p.x},${p.y}Q${(p.x + q[0]) / 2},${Math.min(p.y, q[1]) - 70} ${q[0]},${q[1]}" fill="none" stroke="var(--tx)" stroke-opacity=".5" stroke-width="1.3" stroke-dasharray="6 5" vector-effect="non-scaling-stroke"/>`;
}

function dmxSelect(ip, zoom) {
    DMX.sel = ip;

    document.querySelectorAll('#m-gp .pin').forEach(g =>
        g.classList.toggle('on', DMX.P[g.dataset.i] && DMX.P[g.dataset.i].ip === ip)
    );

    dmxArc();
    dmxDetail();

    const p = DMX.P.find(p => p.ip === ip);

    if (zoom && p) dmxFocus(p.x, p.y, DMX.k0 * 8);
}


/* ---------- side panels ---------- */

function dmxDetail() {
    const p = DMX.P.find(p => p.ip === DMX.sel), d = $('#m-det');

    if (!p) {
        d.innerHTML = '<span class="m-mut">No IPs for this filter.</span>';
        return;
    }

    const tk = S.d
        .filter(t => t.kind === 'incident' && t.ip === p.ip)
        .sort((a, b) => +new Date(b.ts) - +new Date(a.ts))
        .slice(0, 2);

    d.innerHTML = `
        <div class="m-lb">Selected IP</div>
        <div class="m-ip">${esc(p.ip)} ${p.nw ? '<span class="m-pill n">NEW</span>' : ''}</div>
        <div class="m-mut">${esc([p.city, p.cc].filter(Boolean).join(', '))}</div>
        ${p.asn ? `<div style="margin:5px 0"><span class="m-asn">${esc(p.asn)}</span></div>` : ''}
        <div class="m-mut" style="margin:4px 0">
            <b style="color:var(--m-crit)">${p.c}</b> critical ·
            <b style="color:var(--m-hitx)">${p.h}</b> high ·
            last ${new Date(p.last).toLocaleString('en-US', { ...TZ, month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })}
        </div>
        ${tk.map(t => `
            <button class="m-tk" data-open="${esc(t.id)}">
                <span>${esc(t.id)} · ${esc(t.rule)}</span>
                <span class="m-pill ${t.sev === 'High' ? 'h' : ''}">${esc(t.sev)}</span>
            </button>`).join('')}
    `;
}

function dmxNew() {
    const n = DMX.P.map((p, i) => i).filter(i => DMX.P[i].nw);

    $('#m-nl').innerHTML =
        '<div class="m-lb">New source IPs (first seen in 24 h)</div>' +
        (n.length
            ? n.map(i => `<button class="m-ni" data-ip="${esc(DMX.P[i].ip)}">${esc(DMX.P[i].ip)} · ${esc(DMX.P[i].city || DMX.P[i].cc)}</button>`).join('')
            : '<span class="m-mut">None in the last 24 hours.</span>');
}


/* ---------- charts ---------- */

function dmxBars(el, rows, col) {
    const m = Math.max(1, ...rows.map(r => r[1]));

    el.innerHTML = rows.length
        ? rows.map(r => `<div class="m-row"><span class="n" title="${esc(r[0])}">${esc(r[0])}</span><span class="b"><i style="width:${Math.round(r[1] / m * 100)}%;${col ? 'background:' + col : ''}"></i></span><span class="v">${r[1]}</span></div>`).join('')
        : '<span class="m-mut">No alerts in this range.</span>';
}

function dmxDonut(it, ct, cap) {
    const C = 2 * Math.PI * 30, T = it.reduce((a, x) => a + x.v, 0) || 1;
    let off = 0, o = '';

    it.forEach(x => {
        const l = x.v / T * C;

        o += `<circle cx="40" cy="40" r="30" fill="none" stroke="${x.c}" stroke-width="11" stroke-dasharray="${l} ${C - l}" stroke-dashoffset="${-off}" transform="rotate(-90 40 40)"/>`;
        off += l;
    });

    return `<div class="m-dn"><svg viewBox="0 0 80 80">${o}<text x="40" y="45" text-anchor="middle" font-size="15" font-weight="600" fill="var(--tx)">${ct}</text></svg><div class="cap">${cap}</div>${it.filter(x => x.l).map(x => `<div><i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${x.c};margin-right:4px"></i>${x.l} <b>${x.v}</b></div>`).join('')}</div>`;
}

function dmxAx(W, H, L, B, top) {
    let o = '';

    for (let i = 0; i <= 3; i++) {
        const y = 6 + (H - B - 6) * (1 - i / 3);

        o += `<line x1="${L}" x2="${W}" y1="${y}" y2="${y}" stroke="var(--bd)"/><text x="0" y="${y + 3}" font-size="10" fill="var(--mut)">${Math.round(top * i / 3)}</text>`;
    }

    return o;
}

function dmxCharts(D) {
    D = D || dmxData();

    const dims = id => [$(id).parentElement.clientWidth, $(id).parentElement.clientHeight],
        n = D.keys.length, L = 22, B = 16,
        per = D.keys.map(k => {
            const t = D.cur.filter(x => dayKey(x.ts) === k),
                ips = new Set(t.map(x => x.ip).filter(Boolean));

            return {
                k,
                c: t.filter(x => x.sev === 'Critical').length,
                h: t.filter(x => x.sev !== 'Critical').length,
                u: ips.size,
                nw: [...ips].filter(ip => dayKey(D.first[ip]) === k).length
            };
        });

    let [W, H] = dims('#m-ch');

    if (W < 40) return;

    const pw = (W - L) / n,
        top = Math.ceil(Math.max(...per.map(x => x.c + x.h), 1) / 3) * 3,
        sc = v => v / top * (H - B - 6),
        bw = Math.min(pw * .66, 22),
        st = Math.ceil(n / 6),
        lab = k => n > 14 ? k.slice(8) : k.slice(5);
    let o = dmxAx(W, H, L, B, top);

    per.forEach((x, i) => {
        const cx = L + pw * i + (pw - bw) / 2, hh = sc(x.h), hc = sc(x.c), y0 = H - B;

        if (x.h) o += `<rect x="${cx}" y="${y0 - hh}" width="${bw}" height="${hh}" rx="2" fill="var(--m-high)"><title>${x.k}: ${x.h} high</title></rect>`;
        if (x.c) o += `<rect x="${cx}" y="${y0 - hh - hc - (x.h ? 1.5 : 0)}" width="${bw}" height="${hc}" rx="2" fill="var(--m-crit)"><title>${x.k}: ${x.c} critical</title></rect>`;
        if (i % st === 0) o += `<text x="${cx + bw / 2}" y="${H - 3}" font-size="10" text-anchor="middle" fill="var(--mut)">${lab(x.k)}</text>`;
    });

    $('#m-ch').setAttribute('viewBox', `0 0 ${W} ${H}`);
    $('#m-ch').innerHTML = o;

    [W, H] = dims('#m-ln');

    const pw2 = (W - L - 6) / Math.max(1, n - 1),
        t3 = Math.ceil(Math.max(...per.map(x => x.u), 1) / 3) * 3,
        y = v => 6 + (H - B - 6) * (1 - v / t3),
        line = (key, c) =>
            `<polyline fill="none" stroke="${c}" stroke-width="2" stroke-linejoin="round" points="${per.map((x, i) => (L + pw2 * i) + ',' + y(x[key])).join(' ')}"/>` +
            per.map((x, i) => `<circle cx="${L + pw2 * i}" cy="${y(x[key])}" r="2.4" fill="${c}"/>`).join('');

    $('#m-ln').setAttribute('viewBox', `0 0 ${W} ${H}`);
    $('#m-ln').innerHTML =
        dmxAx(W, H, L, B, t3) + line('u', 'var(--pri)') + line('nw', 'var(--m-new)') +
        per.map((x, i) => i % Math.ceil(n / 5) === 0 ? `<text x="${L + pw2 * i}" y="${H - 3}" font-size="10" text-anchor="middle" fill="var(--mut)">${lab(x.k)}</text>` : '').join('');
}


/* ---------- paint everything ---------- */

function dmxPaint() {
    if (!$('#m-mw')) return;

    const D = dmxData(), P = DMX.P = D.P, cur = D.cur, T = cur.length,
        C = cur.filter(t => t.sev === 'Critical').length,
        delta = (id, a, b) => {
            const el = $(id), d = b ? Math.round((a - b) / b * 100) : null;

            el.className = 'dl' + (d > 0 ? ' up' : d < 0 ? ' dn' : '');
            el.textContent = d === null ? '' : d === 0 ? 'flat' : (d > 0 ? '▲ ' : '▼ ') + Math.abs(d) + '%';
        };

    dmxGeoLoad(D.ips);

    // KPIs
    const tt = cur.map(t => t.tta).filter(x => x != null),
        newN = P.filter(p => p.nw).length;

    $('#m-k1').textContent = T;
    $('#m-k2').textContent = C;
    $('#m-k3').textContent = S.d.filter(t => t.overdue).length;
    $('#m-k4').textContent = tt.length ? dur(Math.round(tt.reduce((a, b) => a + b, 0) / tt.length)) : '-';
    $('#m-k5').textContent = newN;
    delta('#m-k1d', T, D.prev.length);
    delta('#m-k2d', C, D.prev.filter(t => t.sev === 'Critical').length);
    $('#m-k5d').textContent = '';

    // Donuts: status, SLA, severity
    const open = cur.filter(isOpen).length,
        due = cur.filter(t => t.tta != null || t.overdue),
        ok = due.filter(t => t.tta != null && t.tta <= (S.SLA[t.sev] || 60) * 60).length,
        sla = due.length ? Math.round(ok / due.length * 100) : 100;

    $('#m-d3').innerHTML =
        dmxDonut([{ v: open, c: 'var(--pri)', l: 'Open' }, { v: T - open, c: 'var(--live)', l: 'Closed' }], T, 'Status') +
        dmxDonut([{ v: sla, c: 'var(--live)', l: 'In SLA' }, { v: 100 - sla, c: 'var(--bd)', l: 'Late' }], sla + '%', 'SLA') +
        dmxDonut([{ v: C, c: 'var(--m-crit)', l: 'Critical' }, { v: T - C, c: 'var(--m-high)', l: 'High' }], T, 'Severity');

    // Top lists
    const top = (f, k) => {
        const m = {};

        cur.forEach(t => {
            const v = f(t);

            if (v) m[v] = (m[v] || 0) + 1;
        });

        return Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, k);
    };

    const cc = {};

    P.forEach(p => {
        if (p.cc) cc[p.cc] = (cc[p.cc] || 0) + dmxCnt(p);
    });

    dmxBars($('#m-cl'), Object.entries(cc).filter(e => e[1]).sort((a, b) => b[1] - a[1]).slice(0, 2), 'var(--m-crit)');
    dmxBars($('#m-rl'), top(t => t.rule ? t.rule + ' - ' + t.desc : '', 2));
    dmxBars($('#m-ag'), top(t => t.agent, 2), 'var(--m-a2)');

    // Hour strip (UTC+8)
    const hr = Array(24).fill(0);

    cur.forEach(t => {
        const h = parseInt(new Date(t.ts).toLocaleString('en-US', { ...TZ, hour: 'numeric', hour12: false }), 10) % 24;

        if (!isNaN(h)) hr[h]++;
    });

    const m = Math.max(1, ...hr);

    $('#m-hm').innerHTML = hr.map((h, i) =>
        `<div title="${String(i).padStart(2, '0')}:00 · ${h} alerts" style="opacity:${(.1 + h / m * .9).toFixed(2)}"></div>`
    ).join('');

    const v = dmxVis();

    $('#m-sub').textContent =
        v.length + ' IPs · ' + new Set(v.map(i => P[i].cc)).size + ' countries' +
        (D.unloc ? ' · ' + D.unloc + ' not located' : '');

    dmxCharts(D);
    dmxPins();
    dmxDetail();
    dmxNew();
}


/* ---------- mount (runs after render() writes the markup) ---------- */

function dmxMount() {
    const mw = $('#m-mw');

    if (!mw) return;

    if (typeof WORLD === 'undefined') {
        mw.innerHTML = '<div class="m-mut" style="padding:20px">Map outlines missing. Run make_world.mjs to create world.js.</div>';
        return;
    }

    // Build the heavy map SVG once, then re-attach it on every render.
    if (!DMX.svg) {
        const t = document.createElement('template');

        t.innerHTML = `<svg id="m-ms"><g id="m-world"><path class="land" d="${WORLD.land}"/><path class="bdr" d="${WORLD.bord}"/><g id="m-heat"></g><g id="m-ga"></g><g id="m-gp"></g></g></svg>`;
        DMX.svg = t.content.firstChild;
    }

    mw.prepend(DMX.svg);

    const V = DMX.V, tip = $('#m-tip'), pts = new Map();
    let dg = null, pinchD = 0;

    const mid = () => {
        const a = [...pts.values()];
        return [(a[0].x + a[1].x) / 2, (a[0].y + a[1].y) / 2];
    };

    const dist = () => {
        const a = [...pts.values()];
        return Math.hypot(a[0].x - a[1].x, a[0].y - a[1].y);
    };

    // Pins: click to select / zoom into a group.
    $('#m-gp').onclick = e => {
        const b = e.target.closest('[data-i],[data-cl]');

        if (!b) return;

        if (b.dataset.cl) {
            const ix = b.dataset.cl.split(',').map(Number), P = DMX.P;

            dmxFocus(
                ix.reduce((a, i) => a + P[i].x, 0) / ix.length,
                ix.reduce((a, i) => a + P[i].y, 0) / ix.length,
                V.k * 4
            );
            return;
        }

        dmxSelect(DMX.P[+b.dataset.i].ip, false);
    };

    $('#m-gp').onmouseover = e => {
        const g = e.target.closest('.pin');

        if (!g || g.dataset.cl) return;

        const p = DMX.P[+g.dataset.i];

        tip.textContent = (p.nw ? 'NEW · ' : '') + p.ip + ' · ' + (p.city || p.cc) + ' · ' + dmxCnt(p) + ' alerts';
        tip.style.left = (V.x + p.x * V.k) + 'px';
        tip.style.top = (V.y + p.y * V.k) + 'px';
        tip.style.opacity = 1;
    };

    $('#m-gp').onmouseout = () => tip.style.opacity = 0;

    $('#m-nl').onclick = e => {
        const b = e.target.closest('[data-ip]');

        if (b) dmxSelect(b.dataset.ip, true);
    };

    // Filters, find box, zoom buttons.
    $('#m-chips').onclick = e => {
        const b = e.target.closest('button');

        if (!b) return;

        DMX.F = b.dataset.f;
        [...$('#m-chips').children].forEach(x => x.classList.toggle('on', x === b));
        dmxPaint();
    };

    $('#m-find').oninput = e => {
        const q = e.target.value.trim().toLowerCase();

        if (!q) return;

        const i = dmxVis().find(i => {
            const p = DMX.P[i];

            return p.ip.includes(q) || (p.city || '').toLowerCase().includes(q) || (p.cc || '').toLowerCase().includes(q);
        });

        if (i != null) dmxSelect(DMX.P[i].ip, true);
    };

    $('#m-zi').onclick = () => dmxZoom(DMX.cw / 2, DMX.ch / 2, 1.6);
    $('#m-zo').onclick = () => dmxZoom(DMX.cw / 2, DMX.ch / 2, 1 / 1.6);
    $('#m-zr').onclick = () => {
        V.k = DMX.k0;
        dmxApply();
    };

    // Wheel, drag, pinch, double click.
    mw.addEventListener('wheel', e => {
        e.preventDefault();

        const r = mw.getBoundingClientRect();

        dmxZoom(e.clientX - r.left, e.clientY - r.top, Math.exp(-e.deltaY * .0016));
    }, { passive: false });

    mw.onpointerdown = e => {
        mw.setPointerCapture(e.pointerId);
        pts.set(e.pointerId, { x: e.clientX, y: e.clientY });

        if (pts.size >= 2) {
            dg = null;
            pinchD = dist();
            return;
        }

        if (e.target.closest('.pin')) return;

        dg = { x: e.clientX, y: e.clientY, vx: V.x, vy: V.y };
        mw.classList.add('dr');
    };

    mw.onpointermove = e => {
        if (!pts.has(e.pointerId)) return;

        pts.set(e.pointerId, { x: e.clientX, y: e.clientY });

        if (pts.size >= 2) {
            const r = mw.getBoundingClientRect(), [mx, my] = mid(), nd = dist();

            if (pinchD > 0) dmxZoom(mx - r.left, my - r.top, nd / pinchD);

            pinchD = nd;
            return;
        }

        if (!dg) return;

        V.x = dg.vx + e.clientX - dg.x;
        V.y = dg.vy + e.clientY - dg.y;
        dmxApply();
    };

    const end = e => {
        pts.delete(e.pointerId);

        if (pts.size < 2) pinchD = 0;

        if (!pts.size) {
            dg = null;
            mw.classList.remove('dr');
        }
    };

    mw.onpointerup = end;
    mw.onpointercancel = end;

    mw.ondblclick = e => {
        if (e.target.closest('.pin')) return;

        const r = mw.getBoundingClientRect();

        dmxZoom(e.clientX - r.left, e.clientY - r.top, 2);
    };

    // Re-fit on resize.
    if (DMX.ro) DMX.ro.disconnect();

    DMX.ro = new ResizeObserver(() => {
        if (!$('#m-mw')) return;

        dmxFit();
        dmxCharts();
    });

    DMX.ro.observe($('#view'));

    dmxFit();
    dmxPaint();
}


/* ---------- markup returned to render() ---------- */

function dash() {
    setTimeout(dmxMount, 0);

    const kpi = (ic, lb, id, st) => `
        <div class="m-kpi">
            <i class="ic"><svg viewBox="0 0 24 24">${ic}</svg></i>
            <div class="tx">
                <small>${lb}</small>
                <div class="num"><b id="m-k${id}"${st || ''}></b><span class="dl" id="m-k${id}d"></span></div>
            </div>
        </div>`;

    return `
        <div class="dmx">

            <div class="m-top">
                <h2>Dashboard</h2>

                <div class="tabs">
                    ${[7, 14, 30].map(d =>
                        `<button data-days="${d}" class="${S.days === d ? 'on' : ''}">Last ${d} days</button>`
                    ).join('')}
                </div>

                <span class="m-mut">Alerts from incident tickets. Days use UTC+8.</span>
            </div>

            <div class="m-card m-mc">
                <div class="m-mh">
                    <h3>Attack origins <span id="m-sub"></span></h3>

                    <div class="m-chips" id="m-chips">
                        ${[['all', 'All'], ['c', 'Critical'], ['h', 'High']].map(f =>
                            `<button data-f="${f[0]}" class="${DMX.F === f[0] ? 'on' : ''}">${f[1]}</button>`
                        ).join('')}
                    </div>

                    <div class="m-find"><input id="m-find" placeholder="Find IP, city or country" autocomplete="off"></div>

                    <div class="m-lg">
                        <span><i style="background:var(--m-crit)"></i>Critical</span>
                        <span><i style="background:var(--m-high)"></i>High only</span>
                        <span><i style="border:2px solid var(--m-new)"></i>New: fast sonar</span>
                    </div>

                    <div class="m-zb">
                        <button id="m-zi" aria-label="Zoom in">+</button>
                        <button id="m-zo" aria-label="Zoom out">−</button>
                        <button id="m-zr">Reset</button>
                    </div>
                </div>

                <div class="m-mw" id="m-mw"><div class="m-tip" id="m-tip"></div></div>

                <div class="m-info">
                    <div class="m-ov" id="m-det"></div>
                    <div class="m-ov" id="m-nl"></div>
                </div>

                <div class="m-hs">
                    <span>Alerts by hour</span><span>00</span>
                    <div class="m-hm" id="m-hm"></div>
                    <span>23</span><span>UTC+8 · scroll or pinch to zoom, drag to pan</span>
                </div>
            </div>

            <div class="m-kpis">
                ${kpi('<path d="M4 19h16M7 19V9M12 19V5M17 19v-7"/>', 'Alerts in range', 1)}
                ${kpi('<path d="M12 9v4M12 17h.01M10.3 3.9 2.8 17a2 2 0 0 0 1.7 3h15a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/>', 'Critical', 2, ' style="color:var(--m-crit)"')}
                ${kpi('<path d="M12 7v5l3 3"/><circle cx="12" cy="12" r="9"/>', 'Overdue now', 3)}
                ${kpi('<path d="m5 13 4 4L19 7"/>', 'Avg time to acknowledge', 4)}
                ${kpi('<path d="M12 2v4M12 18v4M4.9 4.9l2.8 2.8M16.3 16.3l2.8 2.8M2 12h4M18 12h4M4.9 19.1l2.8-2.8M16.3 7.7l2.8-2.8"/>', 'New source IPs (24 h)', 5, ' style="color:var(--m-new)"')}
            </div>

            <div class="m-br">
                <div class="m-card"><h3>Overview <span>status, SLA and severity</span></h3><div class="m-dr3" id="m-d3"></div></div>

                <div class="m-card"><h3>Alerts per day <span>by severity</span></h3>
                    <div class="m-ll"><span><i style="background:var(--m-crit)"></i>Critical</span><span><i style="background:var(--m-high)"></i>High</span></div>
                    <div class="m-cb"><svg id="m-ch"></svg></div></div>

                <div class="m-card"><h3>Source IPs per day <span>total vs new</span></h3>
                    <div class="m-ll"><span><i style="background:var(--pri)"></i>Unique</span><span><i style="background:var(--m-new)"></i>New</span></div>
                    <div class="m-cb"><svg id="m-ln"></svg></div></div>

                <div class="m-stk">
                    <div class="m-card"><h3>Top countries <span>alerts</span></h3><div id="m-cl"></div></div>
                    <div class="m-card"><h3>Top rules <span>alerts</span></h3><div id="m-rl"></div></div>
                    <div class="m-card"><h3>Top targeted assets <span>alerts</span></h3><div id="m-ag"></div></div>
                </div>
            </div>

        </div>
    `;
}
