(() => {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const BANNER_KEY = 'countersign_last_banner';
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

  function el(tag, attrs = {}, text = '') {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
    if (text) node.textContent = text;
    return node;
  }

  function persistAndReload(bannerObj) {
    try {
      sessionStorage.setItem(BANNER_KEY, JSON.stringify(bannerObj));
    } catch (_err) {
      // Ignore storage errors in restricted contexts
    }
    window.location.reload();
  }

  function showBanner({ tone = 'ok', badge = 'DONE', title = '', summary = '', payload = null, link = null }) {
    const banner = document.getElementById('live-result-banner');
    if (!banner) return;
    banner.className = `result-banner visible tone-${tone}`;

    const badgeEl = document.getElementById('live-result-badge');
    const titleEl = document.getElementById('live-result-title');
    const summaryEl = document.getElementById('live-result-summary');
    const jsonEl = document.getElementById('live-result-json');
    const linkEl = document.getElementById('live-result-link');

    badgeEl.className = `chip ${tone}`;
    badgeEl.textContent = badge;
    titleEl.textContent = title;
    summaryEl.textContent = summary;
    jsonEl.textContent = payload ? JSON.stringify(payload, null, 2) : '';

    if (link && link.href) {
      linkEl.setAttribute('href', link.href);
      linkEl.textContent = link.label;
      linkEl.hidden = false;
    } else {
      linkEl.removeAttribute('href');
      linkEl.textContent = '';
      linkEl.hidden = true;
    }
  }

  function setStatusPill(pillEl, toneClass, labelText) {
    if (!pillEl) return;
    pillEl.className = `status-pill ${toneClass}`;
    while (pillEl.firstChild) pillEl.removeChild(pillEl.firstChild);
    const dot = document.createElement('span');
    dot.className = 'status-dot';
    const txt = document.createElement('span');
    txt.textContent = labelText;
    pillEl.append(dot, txt);
  }

  function updateHeaderBadges(verifyData) {
    const chainChip = document.getElementById('header-chain-chip');
    const cosignChip = document.getElementById('header-cosign-chip');
    if (chainChip && verifyData) {
      if (verifyData.ok) {
        setStatusPill(chainChip, 'ok', `CHAIN VALID · size=${verifyData.tree_size}`);
      } else {
        setStatusPill(chainChip, 'bad', `TAMPER AT seq=${verifyData.first_bad_seq}`);
      }
    }
    if (cosignChip && verifyData) {
      if (verifyData.cosigned) {
        setStatusPill(cosignChip, 'ok', 'COSIGNED');
      } else {
        setStatusPill(cosignChip, 'warn', 'NO WITNESS COSIGN');
      }
    }
    const stepChain = document.getElementById('step-chain-status');
    if (stepChain && verifyData) {
      stepChain.className = verifyData.ok ? 'done' : 'bad';
      stepChain.textContent = `3 · SHA-256 Chain ${verifyData.ok ? 'Valid' : 'Tampered'}`;
    }
    const stepCosign = document.getElementById('step-cosign-status');
    if (stepCosign && verifyData) {
      stepCosign.className = verifyData.cosigned ? 'done' : '';
      stepCosign.textContent = `4 · Witness ${verifyData.cosigned ? 'Cosigned' : 'Pending'}`;
    }
    const pre = document.getElementById('verify-json-pre');
    if (pre && verifyData) {
      pre.textContent = JSON.stringify(verifyData, null, 2);
    }
    const out = document.getElementById('verify-out');
    if (out && verifyData) {
      out.textContent = verifyData.ok ? `VALID (tree_size=${verifyData.tree_size})` : `INVALID at seq=${verifyData.first_bad_seq}`;
    }
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    const data = await res.json();
    return { status: res.status, data };
  }

  // ---- Zetris Gliding Pill Navigation Thumb ----
  function syncNavThumb() {
    const nav = document.getElementById('nav-seg');
    const thumb = document.getElementById('nav-thumb');
    if (!nav || !thumb) return;
    const active = nav.querySelector('.nav-tab.active');
    if (!active) {
      thumb.style.opacity = '0';
      return;
    }
    const nr = nav.getBoundingClientRect();
    const ar = active.getBoundingClientRect();
    if (!ar.width) return;
    thumb.style.opacity = '1';
    thumb.style.width = `${ar.width.toFixed(1)}px`;
    thumb.style.transform = `translate3d(${(ar.left - nr.left - 3).toFixed(1)}px, 0, 0)`;
  }

  // ---- Zetris Ambient Sheen + Slow Cursor-Only Perimeter Card Spotlight ----
  function initZetrisVisualPolish() {
    if (reducedMotion.matches) return;
    if (window.matchMedia && !window.matchMedia('(hover: hover) and (pointer: fine)').matches) return;

    const glowEl = document.querySelector('.glow');
    if (glowEl) {
      window.addEventListener('pointermove', (event) => {
        glowEl.style.setProperty('--mx', `${event.clientX}px`);
        glowEl.style.setProperty('--my', `${event.clientY}px`);
      }, { passive: true });
    }

    const cards = Array.from(document.querySelectorAll('.hbg-card'));
    if (!cards.length) return;
    const states = [];
    let rafId = null;
    let lastTs = 0;

    cards.forEach((card) => {
      const spot = card.querySelector('.hbg-spot');
      if (!spot) return;
      const st = { card, spot, curX: 0, curY: 0, targetX: 0, targetY: 0, initialized: false };
      states.push(st);

      const updateTarget = (e, isEnter) => {
        const rect = card.getBoundingClientRect();
        const x = e.clientX - rect.left;
        const y = e.clientY - rect.top;
        st.targetX = x;
        st.targetY = y;
        if (isEnter && (!st.initialized || parseFloat(spot.style.opacity || '0') < 0.05)) {
          st.curX = x;
          st.curY = y;
          st.initialized = true;
          spot.style.transform = `translate3d(${(x - 88).toFixed(1)}px,${(y - 88).toFixed(1)}px,0)`;
        }
        spot.style.opacity = '0.72';
        if (!rafId) {
          lastTs = performance.now();
          rafId = requestAnimationFrame(step);
        }
      };

      card.addEventListener('pointerenter', (e) => updateTarget(e, true), { passive: true });
      card.addEventListener('pointermove', (e) => updateTarget(e, false), { passive: true });
      card.addEventListener('pointerleave', () => {
        spot.style.opacity = '0';
      }, { passive: true });
    });

    function step(now) {
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;
      const alpha = 1 - Math.exp(-4.2 * dt);
      let moving = false;
      for (const st of states) {
        const dx = st.targetX - st.curX;
        const dy = st.targetY - st.curY;
        if (Math.abs(dx) > 0.3 || Math.abs(dy) > 0.3) {
          st.curX += dx * alpha;
          st.curY += dy * alpha;
          st.spot.style.transform = `translate3d(${(st.curX - 88).toFixed(1)}px,${(st.curY - 88).toFixed(1)}px,0)`;
          moving = true;
        }
      }
      rafId = moving ? requestAnimationFrame(step) : null;
    }
  }

  // ---- Interactive Offline SVG Trust Network Topology (Zetris Palette) ----
  function renderNetworkGraph(state) {
    const svg = document.getElementById('trust-network-svg');
    if (!svg || !state) return;
    while (svg.firstChild) svg.removeChild(svg.firstChild);

    const agents = state.agents || [];
    const receipts = state.receipts || [];
    const foreign = state.foreign_cards || [];
    const poolBalance = state.pool_insurance || 0;

    const coords = agents.filter((a) => a.origin === 'local' && a.role === 'coordinator');
    const prods = agents.filter((a) => a.origin === 'local' && a.role === 'producer');
    const verifs = agents.filter((a) => a.origin === 'local' && a.role === 'verifier');

    const maxCol = Math.max(coords.length, prods.length, verifs.length, 2);
    const rowSpacing = 86;
    const baseHeight = Math.max(320, 108 + maxCol * rowSpacing + (foreign.length > 0 ? 78 : 22));
    const width = 1080;
    svg.setAttribute('viewBox', `0 0 ${width} ${baseHeight}`);

    const defs = el('defs');
    const makeArrow = (id, color) => {
      const m = el('marker', { id, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' });
      m.appendChild(el('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: color }));
      return m;
    };
    defs.appendChild(makeArrow('arrow-ok', '#699F8D'));
    defs.appendChild(makeArrow('arrow-accent', '#2E6FD8'));
    defs.appendChild(makeArrow('arrow-bad', '#DC6860'));
    svg.appendChild(defs);

    const colX = { coord: 150, prod: 525, verif: 925 };
    const boxDims = { coord: 228, prod: 248, verif: 228 };

    const colHeaders = [
      { x: colX.coord, label: 'COORDINATORS (REQUESTERS)' },
      { x: colX.prod, label: 'PRODUCERS (BONDED WORKERS)' },
      { x: colX.verif, label: 'INDEPENDENT VERIFIERS' },
    ];
    for (const ch of colHeaders) {
      svg.appendChild(el('text', {
        x: ch.x, y: 24, 'text-anchor': 'middle', fill: '#6E6E73',
        'font-size': 10.5, 'font-weight': 600, 'letter-spacing': '0.06em',
        'font-family': 'SF Mono, ui-monospace, monospace',
      }, ch.label));
    }

    const pos = {};
    const totalColSpan = maxCol * rowSpacing;
    const placeColumn = (list, cx) => {
      const colHeight = Math.max(1, list.length) * rowSpacing;
      const topOffset = 50 + Math.max(0, (totalColSpan - colHeight) / 2);
      list.forEach((agent, idx) => {
        pos[agent.handle] = { x: cx, y: topOffset + idx * rowSpacing, agent };
      });
    };
    placeColumn(coords, colX.coord);
    placeColumn(prods, colX.prod);
    placeColumn(verifs, colX.verif);

    const vaultY = baseHeight - (foreign.length > 0 ? 114 : 58);
    const vaultPos = { x: colX.prod, y: vaultY };

    const passHireCounts = new Map();
    const passVerifyCounts = new Map();
    const slashCounts = new Map();

    for (const r of receipts) {
      const req = r.requester_handle;
      const wrk = r.worker_handle;
      const ver = r.verifier_handle;
      if (req && wrk) passHireCounts.set(`${req}->${wrk}`, (passHireCounts.get(`${req}->${wrk}`) || 0) + 1);
      if (wrk && ver) passVerifyCounts.set(`${wrk}->${ver}`, (passVerifyCounts.get(`${wrk}->${ver}`) || 0) + 1);
      if (r.verdict === 'fail' && Number(r.reproducible) === 1 && wrk) {
        slashCounts.set(wrk, (slashCounts.get(wrk) || 0) + 1);
      }
    }

    const edgesLayer = el('g');
    const annotationsLayer = el('g');
    svg.appendChild(edgesLayer);

    for (const [key, count] of passHireCounts.entries()) {
      const [fromH, toH] = key.split('->');
      const a = pos[fromH];
      const b = pos[toH];
      if (!a || !b) continue;
      const x1 = a.x + boxDims.coord / 2;
      const y1 = a.y + 29;
      const x2 = b.x - boxDims.prod / 2;
      const y2 = b.y + 29;
      const cx = (x1 + x2) / 2;
      edgesLayer.appendChild(el('path', {
        d: `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`,
        fill: 'none', stroke: '#2E6FD8', 'stroke-width': Math.min(3.2, 1.5 + count * 0.35),
        'stroke-opacity': 0.78, 'marker-end': 'url(#arrow-accent)',
      }));
    }

    for (const [key, count] of passVerifyCounts.entries()) {
      const [fromH, toH] = key.split('->');
      const a = pos[fromH];
      const b = pos[toH];
      if (!a || !b) continue;
      const x1 = a.x + boxDims.prod / 2;
      const y1 = a.y + 29;
      const x2 = b.x - boxDims.verif / 2;
      const y2 = b.y + 29;
      const cx = (x1 + x2) / 2;
      edgesLayer.appendChild(el('path', {
        d: `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`,
        fill: 'none', stroke: '#699F8D', 'stroke-width': Math.min(3.2, 1.5 + count * 0.35),
        'stroke-opacity': 0.82, 'marker-end': 'url(#arrow-ok)',
      }));
    }

    let slashIdx = 0;
    for (const [wrk, count] of slashCounts.entries()) {
      const a = pos[wrk];
      if (!a) continue;
      const x1 = a.x + boxDims.prod / 2;
      const y1 = a.y + 42;
      const laneX = a.x + boxDims.prod / 2 + 52 + slashIdx * 18;
      const x2 = vaultPos.x + 145;
      const y2 = vaultPos.y + 21;
      const turnY = vaultPos.y + 21;
      edgesLayer.appendChild(el('path', {
        d: `M ${x1} ${y1} L ${laneX - 10} ${y1} Q ${laneX} ${y1}, ${laneX} ${y1 + 10} L ${laneX} ${turnY - 10} Q ${laneX} ${turnY}, ${laneX - 10} ${turnY} L ${x2} ${y2}`,
        fill: 'none', stroke: '#DC6860', 'stroke-width': 2.1,
        'stroke-dasharray': '6 4', 'marker-end': 'url(#arrow-bad)',
      }));
      const pillY = Math.min(turnY - 18, y1 + 26 + slashIdx * 18);
      annotationsLayer.appendChild(el('rect', {
        x: laneX - 30, y: pillY - 11, width: 60, height: 17, rx: 5,
        fill: '#241414', stroke: '#DC6860', 'stroke-width': 0.9,
      }));
      annotationsLayer.appendChild(el('text', {
        x: laneX, y: pillY + 1, 'text-anchor': 'middle', fill: '#F3A6A1', 'font-size': 9.8,
        'font-family': 'SF Mono, ui-monospace, monospace', 'font-weight': 600,
      }, `SLASH x${count}`));
      slashIdx += 1;
    }

    const drawAgentNode = (entry, strokeColor, pillColor) => {
      const { x, y, agent } = entry;
      const boxW = agent.role === 'producer' ? boxDims.prod : (agent.role === 'coordinator' ? boxDims.coord : boxDims.verif);
      const boxH = 58;
      const left = x - boxW / 2;

      const g = el('g', { class: 'graph-node', tabindex: '0', role: 'link', 'aria-label': `Inspect ${agent.handle}` });
      g.appendChild(el('title', {}, `${agent.handle} (${agent.owner_label}) · Wilson ${agent.reputation.wilson_score.toFixed(3)} · ${agent.balance} cr`));
      g.appendChild(el('rect', {
        x: left, y, width: boxW, height: boxH, rx: 12,
        fill: '#151517', stroke: strokeColor, 'stroke-width': 1.15,
      }));
      g.appendChild(el('circle', { cx: left + 15, cy: y + 20, r: 4, fill: pillColor }));
      g.appendChild(el('text', {
        x: left + 26, y: y + 24, fill: '#F5F5F7', 'font-size': 12.2, 'font-weight': 600,
        'font-family': 'SF Mono, ui-monospace, monospace',
      }, agent.handle.slice(0, 22)));
      const meta = `${agent.owner_label.slice(0, 9)} · W=${agent.reputation.wilson_score.toFixed(3)} · ${agent.balance}cr`;
      g.appendChild(el('text', {
        x: left + 15, y: y + 44, fill: '#A1A1A6', 'font-size': 10.1,
        'font-family': 'SF Mono, ui-monospace, monospace',
      }, meta));

      const nav = () => { window.location.href = `/console/profile?handle=${encodeURIComponent(agent.handle)}`; };
      g.addEventListener('click', nav);
      g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); nav(); } });
      svg.appendChild(g);
    };

    coords.forEach((a) => drawAgentNode(pos[a.handle], 'rgba(46,111,216,0.55)', '#2E6FD8'));
    prods.forEach((a) => drawAgentNode(pos[a.handle], a.reputation.raw_receipts > 0 ? 'rgba(105,159,141,0.55)' : 'rgba(163,108,212,0.55)', a.reputation.raw_receipts > 0 ? '#699F8D' : '#A36CD4'));
    verifs.forEach((a) => drawAgentNode(pos[a.handle], 'rgba(107,174,203,0.55)', '#6BAECB'));
    svg.appendChild(annotationsLayer);

    // Draw pool:insurance vault node
    const vg = el('g');
    vg.appendChild(el('rect', {
      x: vaultPos.x - 145, y: vaultPos.y, width: 290, height: 42, rx: 11,
      fill: '#1D1811', stroke: 'rgba(212,154,78,0.65)', 'stroke-width': 1.15,
    }));
    vg.appendChild(el('text', {
      x: vaultPos.x, y: vaultPos.y + 18, 'text-anchor': 'middle', fill: '#D49A4E',
      'font-size': 10.8, 'font-weight': 600, 'font-family': 'SF Mono, ui-monospace, monospace',
    }, `VAULT · pool:insurance (${poolBalance} cr)`));
    vg.appendChild(el('text', {
      x: vaultPos.x, y: vaultPos.y + 33, 'text-anchor': 'middle', fill: '#A1A1A6',
      'font-size': 9.6, 'font-family': 'SF Mono, ui-monospace, monospace',
    }, 'SQLite CHECK: slashed bonds NEVER pay requester'));
    svg.appendChild(vg);

    if (foreign.length > 0) {
      const fy = baseHeight - 54;
      const fg = el('g');
      fg.appendChild(el('rect', {
        x: 34, y: fy, width: width - 68, height: 40, rx: 10,
        fill: 'rgba(220, 104, 96, 0.08)', stroke: 'rgba(220, 104, 96, 0.55)', 'stroke-width': 1, 'stroke-dasharray': '5 4',
      }));
      fg.appendChild(el('text', {
        x: 50, y: fy + 24, fill: '#DC6860', 'font-size': 11, 'font-weight': 600,
        'font-family': 'SF Mono, ui-monospace, monospace',
      }, `QUARANTINED FOREIGN A2A CARDS (${foreign.length}) · origin=foreign · hirable=false · 0 attacker hires`));
      svg.appendChild(fg);
    }
  }

  // ---- Zetris Animated Verifier Catch Rate Bar Chart (Security Screen) ----
  function renderEconomicsChart(econ) {
    const host = document.getElementById('econ-bar-chart');
    const wrap = document.getElementById('econ-graph-wrap');
    const tip = document.getElementById('econ-bar-tip');
    if (!host || !wrap || !econ || !Array.isArray(econ.classes)) return;
    while (host.firstChild) host.removeChild(host.firstChild);

    const classes = econ.classes;
    const pStar = Number(econ.break_even_p_star || 0.543);
    const colors = { T1: '#4B82CE', T2: '#699F8D', T3: '#D49A4E', T4: '#A36CD4' };

    const vbW = 840;
    const vbH = 180;
    const topY = 18;
    const chartH = 122;
    const bottomY = topY + chartH;
    const plotRight = vbW - 164;

    const svg = el('svg', { viewBox: `0 0 ${vbW} ${vbH}`, role: 'img', 'aria-label': 'Deterministic verifier catch rates vs break-even threshold' });

    // Subtle gridlines (0%, 50%, 100%)
    for (const frac of [0, 0.5, 1.0]) {
      const y = bottomY - frac * chartH;
      svg.appendChild(el('line', { x1: 36, y1: y, x2: plotRight, y2: y, stroke: 'rgba(255,255,255,0.06)', 'stroke-width': 1 }));
      svg.appendChild(el('text', {
        x: 28, y: y + 3.5, 'text-anchor': 'end', fill: '#6E6E73', 'font-size': 9.5,
        'font-family': 'SF Mono, ui-monospace, monospace',
      }, `${Math.round(frac * 100)}%`));
    }

    const slotW = (plotRight - 52) / classes.length;
    const barW = Math.min(78, slotW * 0.46);

    classes.forEach((c, idx) => {
      const cx = 44 + slotW * idx + slotW / 2;
      const bx = cx - barW / 2;
      const rate = Math.max(0, Math.min(1, Number(c.measured_catch_rate || 0)));
      const bh = Math.max(4, rate * chartH);
      const by = bottomY - bh;

      const g = el('g', { class: 'bar-col' });
      g.appendChild(el('rect', { class: 'bar-track', x: bx, y: topY, width: barW, height: chartH, rx: 8 }));
      g.appendChild(el('rect', {
        class: 'bar-fill', x: bx, y: by, width: barW, height: bh, rx: 8,
        fill: colors[c.class] || '#699F8D',
      }));
      g.appendChild(el('text', {
        x: cx, y: by - 6, 'text-anchor': 'middle', fill: '#F5F5F7', 'font-size': 10.5, 'font-weight': 600,
        'font-family': 'SF Mono, ui-monospace, monospace',
      }, `${(rate * 100).toFixed(1)}%`));
      g.appendChild(el('text', {
        x: cx, y: bottomY + 18, 'text-anchor': 'middle', fill: '#A1A1A6', 'font-size': 10.2, 'font-weight': 600,
        'font-family': 'SF Mono, ui-monospace, monospace',
      }, `${c.class} · ${c.check_id}`));

      g.addEventListener('pointerenter', () => {
        if (!tip) return;
        const wr = wrap.getBoundingClientRect();
        const gr = g.getBoundingClientRect();
        const x = Math.max(70, Math.min(wr.width - 70, gr.left - wr.left + gr.width / 2));
        tip.textContent = `${c.class} (${c.caught}/${c.total} caught) · p=${rate.toFixed(3)} vs p*=${pStar.toFixed(3)} · EV=${c.ev_at_ref}`;
        tip.style.left = `${x.toFixed(1)}px`;
        tip.style.top = `${Math.max(22, gr.top - wr.top).toFixed(1)}px`;
        tip.classList.add('show');
      });
      g.addEventListener('pointerleave', () => {
        if (tip) tip.classList.remove('show');
      });
      svg.appendChild(g);
    });

    // Break-even p* reference line + pill cleanly placed in dedicated right margin (zero bar overlap)
    const pStarY = bottomY - pStar * chartH;
    svg.appendChild(el('line', {
      x1: 36, y1: pStarY, x2: plotRight + 8, y2: pStarY,
      stroke: '#DC6860', 'stroke-width': 1.3, 'stroke-dasharray': '5 4',
    }));
    svg.appendChild(el('rect', { x: plotRight + 12, y: pStarY - 10, width: 144, height: 20, rx: 6, fill: '#241414', stroke: 'rgba(220,104,96,0.48)', 'stroke-width': 0.9 }));
    svg.appendChild(el('text', {
      x: plotRight + 84, y: pStarY + 3.5, 'text-anchor': 'middle', fill: '#F3A6A1', 'font-size': 9.6, 'font-weight': 600,
      'font-family': 'SF Mono, ui-monospace, monospace',
    }, `Break-even p* = ${pStar.toFixed(3)}`));

    host.appendChild(svg);
  }

  // ---- Live Client-Side Table Filters ----
  function initTableFilters() {
    document.querySelectorAll('[data-filter-table]').forEach((input) => {
      const tbodyId = input.getAttribute('data-filter-table');
      const tbody = document.getElementById(tbodyId);
      if (!tbody) return;
      input.addEventListener('input', () => {
        const q = input.value.trim().toLowerCase();
        Array.from(tbody.querySelectorAll('tr')).forEach((tr) => {
          const text = (tr.textContent || '').toLowerCase();
          tr.hidden = Boolean(q && !text.includes(q));
        });
      });
    });
  }

  // ---- Native Modal Dialog Wiring (Modern Web Guidance) ----
  function initRegisterDialog() {
    const dialog = document.getElementById('register-dialog');
    const openBtn = document.getElementById('open-register-btn');
    const form = document.getElementById('register-agent-form');
    if (!dialog) return;

    if (openBtn) {
      openBtn.addEventListener('click', () => {
        const errEl = document.getElementById('reg-error');
        if (errEl) {
          errEl.textContent = '';
          errEl.hidden = true;
        }
        document.body.classList.add('dialog-open');
        dialog.showModal();
      });
    }

    dialog.addEventListener('close', () => {
      document.body.classList.remove('dialog-open');
      dialog.returnValue = '';
    });

    if (!('closedBy' in HTMLDialogElement.prototype)) {
      const outside = (e, d) => {
        const r = d.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOutside = false;
      dialog.addEventListener('pointerdown', (e) => { pressedOutside = outside(e, dialog); });
      dialog.addEventListener('pointerup', (e) => { if (pressedOutside && outside(e, dialog)) dialog.close(); });
    }

    if (form) {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn) submitBtn.disabled = true;
        try {
          const payload = {
            handle: document.getElementById('reg-handle').value.trim(),
            display_name: document.getElementById('reg-display-name').value.trim(),
            owner_label: document.getElementById('reg-owner-label').value.trim() || 'Independent Owner',
            verb: document.getElementById('reg-verb').value,
            price: Number(document.getElementById('reg-price').value || 5),
          };
          const { status, data } = await apiJson('/api/playground/register', {
            method: 'POST',
            body: JSON.stringify(payload),
          });
          if (status === 200 && data.ok) {
            dialog.close('registered');
            persistAndReload({
              tone: 'ok',
              badge: 'REGISTERED',
              title: `Agent "${data.handle}" minted & verified`,
              summary: `DID ${data.did} signed with fresh Ed25519 owner credential, funded with ${data.balance} cr synthetic bond balance, and passed ${data.probes_passed} registry probes.`,
              payload: data,
              link: { href: `/console/profile?handle=${encodeURIComponent(data.handle)}`, label: `Inspect ${data.handle} Profile` },
            });
          } else {
            const errEl = document.getElementById('reg-error');
            if (errEl) {
              errEl.textContent = `Rejected (${data.reason_code || 'error'}): ${data.detail || 'Could not register handle.'}`;
              errEl.hidden = false;
            }
          }
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    }
  }

  // ---- Interactive Playground Buttons ----
  function initPlaygroundActions() {
    const seedBtn = document.getElementById('seed-network-btn');
    if (seedBtn) {
      seedBtn.addEventListener('click', async () => {
        seedBtn.disabled = true;
        try {
          const { data } = await apiJson('/api/playground/seed', { method: 'POST', body: '{}' });
          persistAndReload({
            tone: 'ok',
            badge: 'SEEDED',
            title: 'Clean 3-Owner Network Reset & Seeded',
            summary: `Reset SQLite WAL + artifacts and registered ${data.agents_seeded} local agents across distinct Ed25519 owner keys.`,
            payload: data,
          });
        } finally {
          seedBtn.disabled = false;
        }
      });
    }

    const runTaskBtn = document.getElementById('run-task-btn');
    if (runTaskBtn) {
      runTaskBtn.addEventListener('click', async () => {
        runTaskBtn.disabled = true;
        const taskClass = document.getElementById('task-class-select')?.value || 'T4';
        const taskValue = Number(document.getElementById('task-value-select')?.value || 14);
        const sabotage = Boolean(document.getElementById('task-sabotage-toggle')?.checked);
        try {
          const { status, data } = await apiJson('/api/playground/run-task', {
            method: 'POST',
            body: JSON.stringify({ class: taskClass, value: taskValue, sabotage }),
          });
          if (status === 200 && data.ok) {
            const first = data.first_attempt;
            const recNote = data.recovery_attempt
              ? `and alternate ${data.producer_alt} auto-recovered attempt=2.`
              : 'no backup alternate was eligible for attempt=2.';
            const summary = sabotage
              ? `Sabotaged ${data.class} delivery caught (${first.reason_codes.join(', ')})! Bond (${data.bond_credits} cr) slashed to pool:insurance, score dropped ${first.score_before.toFixed(3)} -> ${first.score_after.toFixed(3)}, ${recNote}`
              : `3-agent ${data.class} (${data.check_id}, value=${data.producer_value} cr) settled cleanly via zero-custody verifier signature. ${data.producer} Wilson score: ${data.score_before.toFixed(3)} -> ${data.score_after.toFixed(3)} (backup: ${data.producer_alt || 'none'}).`;
            persistAndReload({
              tone: sabotage ? 'warn' : 'ok',
              badge: sabotage ? 'SLASHED + RECOVERED' : 'SETTLED',
              title: `Live Task ${data.task_id} (${data.class} · ${data.producer_value} cr) Complete`,
              summary,
              payload: data,
              link: { href: `/console/timeline?task_id=${encodeURIComponent(data.task_id)}`, label: 'View Task Timeline' },
            });
          } else {
            showBanner({
              tone: 'warn',
              badge: `BLOCKED · ${data.reason_code || 'no_team'}`,
              title: `No Eligible 3-Agent Team (${taskClass} · ${taskValue} cr)`,
              summary: data.detail || 'No eligible team satisfied the trust floor, budget, and independence constraints.',
              payload: data,
            });
          }
        } finally {
          runTaskBtn.disabled = false;
        }
      });
    }

    document.querySelectorAll('[data-attack-kind]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const kind = btn.getAttribute('data-attack-kind');
        btn.disabled = true;
        try {
          const { data } = await apiJson('/api/playground/attack', {
            method: 'POST',
            body: JSON.stringify({ kind }),
          });
          persistAndReload({
            tone: data.blocked ? 'ok' : 'bad',
            badge: data.blocked ? `BLOCKED · ${data.reason_code || 'ok'}` : 'BREACH',
            title: data.attack || kind,
            summary: data.detail || '',
            payload: data,
          });
        } finally {
          btn.disabled = false;
        }
      });
    });

    const stopBtn = document.getElementById('ctrl-stop-btn');
    if (stopBtn) {
      stopBtn.addEventListener('click', async () => {
        stopBtn.disabled = true;
        try {
          const { data } = await apiJson('/api/playground/stop', { method: 'POST', body: '{}' });
          const v = await apiJson('/console/verify');
          updateHeaderBadges(v.data);
          showBanner({
            tone: data.executed_after_stop === 0 ? 'ok' : 'bad',
            badge: `STOPPED · ${data.executed_after_stop}/19 AFTER`,
            title: `Gateway Emergency Kill Switch (${data.task_id})`,
            summary: `Executed ${data.executed_before_stop} step before stop; ${data.blocked_steps} of 19 remaining tool calls refused (${(data.refusal_codes || []).join(', ')}); worker bond returned.`,
            payload: data,
            link: { href: `/console/timeline?task_id=${encodeURIComponent(data.task_id)}`, label: 'Inspect Stop Timeline' },
          });
        } finally {
          stopBtn.disabled = false;
        }
      });
    }

    const tamperBtn = document.getElementById('ctrl-tamper-btn');
    if (tamperBtn) {
      tamperBtn.addEventListener('click', async () => {
        tamperBtn.disabled = true;
        try {
          const { data } = await apiJson('/api/playground/tamper', { method: 'POST', body: '{}' });
          const v = await apiJson('/console/verify');
          updateHeaderBadges(v.data);
          showBanner({
            tone: 'bad',
            badge: `TAMPER CAUGHT · seq=${data.first_bad_seq}`,
            title: 'Direct SQLite Mutation Pinpointed by Hash Chain',
            summary: `Edited SQLite row seq=${data.tampered_seq} outside the API -> SHA-256 chain verification immediately flagged first_bad_seq=${data.first_bad_seq}. Use "Reset & Seed" to restore clean state.`,
            payload: data,
          });
        } finally {
          tamperBtn.disabled = false;
        }
      });
    }

    const cosignBtn = document.getElementById('ctrl-cosign-btn');
    if (cosignBtn) {
      cosignBtn.addEventListener('click', async () => {
        cosignBtn.disabled = true;
        try {
          const { data } = await apiJson('/api/playground/cosign', { method: 'POST', body: '{}' });
          const v = await apiJson('/console/verify');
          updateHeaderBadges(v.data);
          if (data.ok) {
            const ov = data.offline_verify;
            const ovMsg = ov ? ` Offline verify_receipt (--require-cosignature) on ${ov.receipt_id}: ${ov.valid ? 'VALID' : 'INVALID'}.` : '';
            showBanner({
              tone: 'ok',
              badge: 'COSIGNED · VALID',
              title: `Judge Witness Cosigned Merkle Head (tree_size=${data.tree_size})`,
              summary: `Independent witness key ${data.witness_kid.slice(0, 16)}… cosigned root.${ovMsg}`,
              payload: data,
            });
          } else {
            showBanner({ tone: 'bad', badge: 'BLOCKED', title: 'Cosign Refused', summary: data.detail || 'Chain is tampered.', payload: data });
          }
        } finally {
          cosignBtn.disabled = false;
        }
      });
    }

    document.querySelectorAll('[data-proof-receipt]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const rid = btn.getAttribute('data-proof-receipt');
        const { data } = await apiJson(`/console/proof/${encodeURIComponent(rid)}`);
        const pb = data.proof_bundle || {};
        const treeSize = pb.head?.tree_size ?? pb.tree_size ?? 'n/a';
        const proofSteps = Array.isArray(pb.proof) ? pb.proof.length : (Array.isArray(pb.audit_path) ? pb.audit_path.length : 0);
        showBanner({
          tone: data.ok ? 'ok' : 'bad',
          badge: 'RFC 9162 PROOF',
          title: `Merkle Inclusion Proof · ${rid}`,
          summary: `Log seq=${pb.seq}, tree_size=${treeSize}, audit_path steps=${proofSteps}.`,
          payload: pb,
        });
      });
    });
  }

  window.verifyChainLive = async function verifyChainLive() {
    const { data } = await apiJson('/console/verify');
    updateHeaderBadges(data);
  };

  document.addEventListener('DOMContentLoaded', () => {
    const dismissBtn = document.getElementById('live-result-dismiss');
    if (dismissBtn) {
      dismissBtn.addEventListener('click', () => {
        const banner = document.getElementById('live-result-banner');
        if (banner) banner.className = 'result-banner';
        try { sessionStorage.removeItem(BANNER_KEY); } catch (_err) {}
      });
    }
    try {
      const saved = sessionStorage.getItem(BANNER_KEY);
      if (saved) {
        sessionStorage.removeItem(BANNER_KEY);
        showBanner(JSON.parse(saved));
      }
    } catch (_err) {
      // Ignore storage parse errors
    }

    syncNavThumb();
    window.addEventListener('resize', syncNavThumb, { passive: true });
    initZetrisVisualPolish();
    initTableFilters();
    initRegisterDialog();
    initPlaygroundActions();

    const stateEl = document.getElementById('initial-console-state');
    if (stateEl) {
      try {
        renderNetworkGraph(JSON.parse(stateEl.textContent || '{}'));
      } catch (_err) {
        // Ignore empty state
      }
    }

    const econEl = document.getElementById('initial-economics-data');
    if (econEl) {
      try {
        renderEconomicsChart(JSON.parse(econEl.textContent || '{}'));
      } catch (_err) {
        // Ignore empty economics
      }
    }
  });
})();
