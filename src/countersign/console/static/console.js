(() => {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const BANNER_KEY = 'countersign_last_banner';
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

  const MISSION_META = {
    T4: { title: 'Audit MCP Skill Package', check: 'skill_audit.v1', badge: 'violet' },
    T1: { title: 'Reconcile 480 Q4 Invoices', check: 'invoice_recon.v1', badge: 'accent' },
    T2: { title: 'Extract 10 Purchase Orders', check: 'po_extract.v1', badge: 'ok' },
    T3: { title: 'Verify Q4 Executive Brief', check: 'cited_summary.v1', badge: 'warn' },
  };

  let currentState = null;
  let currentFeedFilter = 'all';

  function svgEl(tag, attrs = {}, text = '') {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    if (text) node.textContent = text;
    return node;
  }

  function h(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') node.className = String(v);
      else if (k === 'text') node.textContent = String(v);
      else if (k === 'onclick' && typeof v === 'function') node.addEventListener('click', v);
      else if (k === 'hidden' && v === true) node.hidden = true;
      else node.setAttribute(k, String(v));
    }
    const list = Array.isArray(children) ? children : [children];
    for (const c of list) {
      if (c === null || c === undefined || c === false) continue;
      node.append(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return node;
  }

  function initials(handle) {
    const parts = String(handle || 'AG').replace(/[^a-zA-Z0-9]+/g, ' ').trim().split(/\s+/);
    if (parts.length >= 2) return (parts[0][0] + parts[1].slice(0, 2)).toUpperCase().slice(0, 3);
    return String(handle || 'AG').slice(0, 2).toUpperCase();
  }

  function persistAndReload(bannerObj) {
    try { sessionStorage.setItem(BANNER_KEY, JSON.stringify(bannerObj)); } catch (_e) {}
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
    pillEl.replaceChildren(h('span', { class: 'status-dot' }), h('span', { text: labelText }));
  }

  function updateHeaderBadges(verifyData) {
    const chainChip = document.getElementById('header-chain-chip');
    const cosignChip = document.getElementById('header-cosign-chip');
    if (chainChip && verifyData) {
      setStatusPill(
        chainChip,
        verifyData.ok ? 'ok' : 'bad',
        verifyData.ok ? `CHAIN VALID · size=${verifyData.tree_size}` : `TAMPER AT seq=${verifyData.first_bad_seq}`
      );
    }
    if (cosignChip && verifyData) {
      setStatusPill(cosignChip, verifyData.cosigned ? 'ok' : 'warn', verifyData.cosigned ? 'COSIGNED' : 'NO WITNESS COSIGN');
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
    if (pre && verifyData) pre.textContent = JSON.stringify(verifyData, null, 2);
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
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_e) {
      data = { ok: false, detail: text || `HTTP ${res.status}` };
    }
    return { status: res.status, data };
  }

  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_e) {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = 'Copied ✓';
      setTimeout(() => { btn.textContent = prev; }, 1200);
    }
  }

  // ---- Refresh Live Network State In-Place (Zero Page Reload!) ----
  async function refreshLiveNetworkState() {
    const [{ data: st }, { data: ver }] = await Promise.all([
      apiJson('/console/state'),
      apiJson('/console/verify'),
    ]);
    if (ver) updateHeaderBadges(ver);
    if (!st || !st.ok) return;
    currentState = st;

    const allAgents = st.agents || [];
    const verifiedAgents = allAgents.filter((a) => a.origin === 'local');
    const quarantinedCount = allAgents.length - verifiedAgents.length;

    const pulseText = (el, nextText) => {
      if (!el) return;
      if (el.textContent !== nextText) {
        el.textContent = nextText;
        if (!reducedMotion.matches) {
          el.classList.remove('kpi-pulse');
          void el.offsetWidth;
          el.classList.add('kpi-pulse');
          setTimeout(() => el.classList.remove('kpi-pulse'), 240);
        }
      }
    };

    const agEl = document.getElementById('kpi-agents-count');
    pulseText(agEl, String(verifiedAgents.length));
    const tkEl = document.getElementById('kpi-tasks-sub');
    if (tkEl) {
      tkEl.textContent = `${(st.tasks || []).length} missions · ${(st.receipts || []).length} receipts${quarantinedCount ? ` · ${quarantinedCount} quarantined` : ''}`;
    }
    const plEl = document.getElementById('kpi-pool-balance');
    pulseText(plEl, `${st.pool_insurance || 0} cr`);
    const lbEl = document.getElementById('kpi-ledger-badge');
    if (lbEl) {
      lbEl.className = `kpi-badge ${st.ledger_sum === 0 ? 'ok' : 'bad'}`;
      lbEl.textContent = `sum=${st.ledger_sum}`;
    }

    renderNetworkGraph(st, 'trust-network-svg');
    renderSocialFeed(st);
    renderAgentMarketplace(st);
    renderAgentRegistryTable(st);
    renderLeaderboard(st);
  }

  // ---- Zetris Gliding Pill Navigation Thumb ----
  function syncNavThumb(instant = false) {
    const nav = document.getElementById('nav-seg');
    const thumb = document.getElementById('nav-thumb');
    if (!nav || !thumb) return;
    const active = nav.querySelector('.nav-tab.active');
    if (!active) { thumb.style.opacity = '0'; return; }
    const w = active.offsetWidth;
    const x = active.offsetLeft;
    if (!w) return;
    if (instant) thumb.style.transition = 'none';
    thumb.style.opacity = '1';
    thumb.style.width = `${w}px`;
    thumb.style.transform = `translate3d(${x}px, 0, 0)`;
    if (instant) {
      void thumb.offsetWidth;
      thumb.style.transition = '';
    }
  }

  // ---- Zetris Ambient Sheen + Cursor-Only Card Perimeter Spotlight ----
  function initZetrisVisualPolish() {
    if (reducedMotion.matches) return;
    if (window.matchMedia && !window.matchMedia('(hover: hover) and (pointer: fine)').matches) return;

    const glowEl = document.querySelector('.glow');
    if (glowEl) {
      window.addEventListener('pointermove', (e) => {
        glowEl.style.setProperty('--mx', `${e.clientX}px`);
        glowEl.style.setProperty('--my', `${e.clientY}px`);
      }, { passive: true });
    }

    const states = [];
    let rafId = null;
    let lastTs = 0;

    document.querySelectorAll('.hbg-card').forEach((card) => {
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
          st.curX = x; st.curY = y; st.initialized = true;
          spot.style.transform = `translate3d(${(x - 88).toFixed(1)}px,${(y - 88).toFixed(1)}px,0)`;
        }
        spot.style.opacity = '0.72';
        if (!rafId) { lastTs = performance.now(); rafId = requestAnimationFrame(step); }
      };
      card.addEventListener('pointerenter', (e) => updateTarget(e, true), { passive: true });
      card.addEventListener('pointermove', (e) => updateTarget(e, false), { passive: true });
      card.addEventListener('pointerleave', () => { spot.style.opacity = '0'; }, { passive: true });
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

  // ---- Apple Fluid Slide-Over Inspector Sheet ----
  function openSheet(title, nodes) {
    const scrim = document.getElementById('inspector-scrim');
    const sheet = document.getElementById('inspector-sheet');
    const titleEl = document.getElementById('inspector-title');
    const bodyEl = document.getElementById('inspector-body');
    if (!scrim || !sheet || !bodyEl) return;
    titleEl.textContent = title;
    bodyEl.replaceChildren(...nodes);
    scrim.classList.add('open');
    sheet.classList.add('open');
    sheet.setAttribute('aria-hidden', 'false');
    document.body.classList.add('sheet-open');
  }

  function closeSheet() {
    const scrim = document.getElementById('inspector-scrim');
    const sheet = document.getElementById('inspector-sheet');
    if (!scrim || !sheet) return;
    scrim.classList.remove('open');
    sheet.classList.remove('open');
    sheet.setAttribute('aria-hidden', 'true');
    document.body.classList.remove('sheet-open');
  }

  function openAgentDossier(agent) {
    if (!agent) return;
    const roleClass = agent.role === 'coordinator' ? 'role-coordinator' : (agent.role === 'verifier' ? 'role-verifier' : (agent.reputation.raw_receipts > 0 ? 'role-producer' : 'role-probation'));
    const wilsonPct = Math.round((agent.reputation.wilson_score || 0) * 100);
    const ringOff = (106.81 * (1 - (agent.reputation.wilson_score || 0))).toFixed(2);

    const header = h('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:0.85rem;' }, [
      h('div', { style: 'display:flex;align-items:center;gap:0.75rem;min-width:0;' }, [
        h('div', { class: `avatar ${roleClass}`, text: initials(agent.handle) }),
        h('div', {}, [
          h('div', { style: 'font-family:var(--display);font-size:1.12rem;font-weight:600;', text: agent.handle }),
          h('div', { class: 'subtitle', text: `${agent.owner_label} · ${agent.role} · ${agent.origin}` }),
        ]),
      ]),
      (() => {
        const ring = h('div', { class: 'kpi-ring' });
        const s = svgEl('svg', { viewBox: '0 0 42 42' });
        s.append(
          svgEl('circle', { cx: 21, cy: 21, r: 17, fill: 'none', stroke: 'rgba(255,255,255,0.08)', 'stroke-width': 3.5 }),
          svgEl('circle', { cx: 21, cy: 21, r: 17, fill: 'none', stroke: '#699F8D', 'stroke-width': 3.5, 'stroke-linecap': 'round', 'stroke-dasharray': '106.81', 'stroke-dashoffset': ringOff })
        );
        ring.append(s, h('span', { class: 'kpi-ring-txt', text: `${wilsonPct}%` }));
        return ring;
      })(),
    ]);

    const kvGrid = h('div', { class: 'sheet-kv-grid' }, [
      h('div', { class: 'sheet-kv' }, [h('span', { text: 'Wilson 95% LB' }), h('strong', { text: agent.reputation.wilson_score.toFixed(3) })]),
      h('div', { class: 'sheet-kv' }, [h('span', { text: 'Bond Balance' }), h('strong', { text: `${agent.balance} cr` })]),
      h('div', { class: 'sheet-kv' }, [h('span', { text: 'Receipts (raw / eff)' }), h('strong', { text: `${agent.reputation.raw_receipts} / ${agent.reputation.effective_n.toFixed(1)}` })]),
      h('div', { class: 'sheet-kv' }, [h('span', { text: 'Distinct Owners' }), h('strong', { text: `${agent.reputation.distinct_owners} (share ${agent.reputation.max_owner_share.toFixed(2)})` })]),
    ]);

    const didCopyBtn = h('button', { type: 'button', class: 'btn sm', text: 'Copy DID' });
    didCopyBtn.addEventListener('click', () => copyText(agent.did, didCopyBtn));
    const didBox = h('div', { class: 'sheet-kv' }, [
      h('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;' }, [
        h('span', { text: 'Cryptographic Identity (did:key)' }),
        didCopyBtn,
      ]),
      h('strong', { style: 'font-size:0.73rem;', text: agent.did }),
    ]);

    const caps = agent.capabilities && agent.capabilities.length ? agent.capabilities : ['T1', 'T2', 'T3', 'T4'];
    const capRow = h('div', {}, [
      h('div', { class: 'kicker', text: 'Verified Capabilities & Standing' }),
      h('div', { class: 'cap-chips', style: 'margin-top:6px;' }, [
        h('span', { class: `badge ${agent.hirable ? 'ok' : 'bad'}`, text: agent.hirable ? 'Hirable' : 'Quarantined' }),
        h('span', { class: 'badge accent', text: `Reviews: ${agent.reputation.reviews_attached} (wt 0.0)` }),
        ...caps.map((c) => h('span', { class: 'chip violet', text: `${c} · ${(MISSION_META[c] || {}).check || c}` })),
      ]),
    ]);

    const histNodes = (agent.key_history || []).map((kh) =>
      h('div', { class: 'proof-hash-row', text: `seq #${kh.from_seq} · ${kh.status.toUpperCase()} · ${kh.kid}` })
    );
    const histSection = h('div', {}, [
      h('div', { class: 'kicker', text: `Handle Key History (${histNodes.length})` }),
      h('div', { class: 'proof-hash-list', style: 'margin-top:6px;' }, histNodes.length ? histNodes : [h('div', { class: 'subtitle', text: 'Foreign / unverified external card.' })]),
    ]);

    const agentReceipts = (currentState.receipts || []).filter((r) => r.worker_handle === agent.handle).slice(0, 4);
    const recentReceiptsSection = h('div', {}, [
      h('div', { class: 'kicker', text: `Recent Signed Receipts (${agentReceipts.length})` }),
      h('div', { class: 'proof-hash-list', style: 'margin-top:6px;' }, agentReceipts.length
        ? agentReceipts.map((r) => {
            const btn = h('button', {
              type: 'button',
              class: 'proof-hash-row',
              style: 'width:100%;text-align:left;cursor:pointer;display:flex;justify-content:space-between;align-items:center;',
            }, [
              h('span', { text: `${r.id} · ${r.class} · ${r.verdict.toUpperCase()} · ${r.value_credits} cr` }),
              h('span', { class: `chip ${r.verdict === 'pass' ? 'ok' : 'bad'}`, text: 'Proof →' }),
            ]);
            btn.addEventListener('click', () => openReceiptCertificate(r.id));
            return btn;
          })
        : [h('div', { class: 'subtitle', text: 'No settled receipts yet.' })]
      ),
    ]);

    const actions = h('div', { style: 'display:flex;gap:0.55rem;flex-wrap:wrap;padding-top:0.5rem;border-top:0.5px solid var(--sep-subtle);' }, [
      h('a', { class: 'btn primary', href: `/console/profile?handle=${encodeURIComponent(agent.handle)}`, text: 'Open Full Profile →' }),
      h('button', { type: 'button', class: 'btn', text: 'Close', onclick: closeSheet }),
    ]);

    openSheet(`Agent Dossier · ${agent.handle}`, [header, kvGrid, didBox, capRow, recentReceiptsSection, histSection, actions]);
  }

  async function openReceiptCertificate(receiptId, prefetchedProofData = null) {
    openSheet(`Receipt Certificate · ${receiptId}`, [h('div', { class: 'subtitle', text: 'Loading signed receipt and RFC 9162 Merkle inclusion proof…' })]);
    const [{ data: rData }, pRes] = await Promise.all([
      apiJson(`/receipts/${encodeURIComponent(receiptId)}`),
      prefetchedProofData ? Promise.resolve({ data: prefetchedProofData }) : apiJson(`/console/proof/${encodeURIComponent(receiptId)}`),
    ]);
    const pData = pRes.data || {};
    if (!rData || !rData.ok) {
      openSheet(`Receipt · ${receiptId}`, [h('div', { class: 'chip bad', text: 'Receipt not found in log.' })]);
      return;
    }
    const r = rData.receipt;
    const pb = (pData && pData.proof_bundle) || {};
    const isSeeded = Boolean(pData.seeded || pb.seeded);
    const treeSize = pb.head?.tree_size ?? pb.tree_size ?? 'n/a';
    const proofSteps = Array.isArray(pb.proof) ? pb.proof : [];
    const passed = r.verdict === 'pass' && !r.overturned;

    const topBadge = h('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:0.5rem;flex-wrap:wrap;' }, [
      h('span', { class: `badge ${passed ? 'ok' : 'bad'}`, text: passed ? 'COUNTERSIGNED PASS' : `FAIL · ${r.reason_codes}` }),
      h('div', { style: 'display:flex;gap:0.35rem;flex-wrap:wrap;' }, [
        isSeeded ? h('span', { class: 'chip muted', text: 'Baseline Seed Receipt' }) : h('span', { class: 'chip ok', text: 'RFC 9162 Verified' }),
        h('span', { class: 'chip violet', text: `${r.class} · attempt=${r.attempt}` }),
      ]),
    ]);

    const kv = h('div', { class: 'sheet-kv-grid' }, [
      h('div', { class: 'sheet-kv' }, [h('span', { text: 'Requester' }), h('strong', { text: r.requester_handle || r.requester.slice(0, 14) })]),
      h('div', { class: 'sheet-kv' }, [h('span', { text: 'Bonded Worker' }), h('strong', { text: r.worker_handle || r.worker.slice(0, 14) })]),
      h('div', { class: 'sheet-kv' }, [h('span', { text: '3rd-Owner Verifier' }), h('strong', { text: r.verifier_handle || r.verifier.slice(0, 14) })]),
      h('div', { class: 'sheet-kv' }, [h('span', { text: 'Payout / Bond' }), h('strong', { text: `${r.value_credits} cr / ${r.bond_credits} cr` })]),
    ]);

    const hashes = h('div', { class: 'proof-hash-list' }, [
      h('div', { class: 'proof-hash-row', text: `input_hash:   ${r.input_hash}` }),
      h('div', { class: 'proof-hash-row', text: `output_hash:  ${r.output_hash}` }),
      h('div', { class: 'proof-hash-row', text: `delivery_sig: ${String(r.delivery_sig || '').slice(0, 48)}…` }),
      h('div', { class: 'proof-hash-row', text: `verdict_sig:  ${String(r.verdict_sig || '').slice(0, 48)}…` }),
    ]);

    const merkleBox = h('div', {}, [
      h('div', {
        class: 'kicker',
        text: isSeeded
          ? `Baseline Historical Receipt (active tree_size=${treeSize})`
          : `RFC 9162 Merkle Inclusion Proof (seq #${pb.seq ?? r.log_seq} · tree_size=${treeSize} · ${proofSteps.length} steps)`,
      }),
      isSeeded
        ? h('div', { class: 'subtitle', style: 'margin-top:6px;', text: pb.note || 'Seeded bootstrap baseline receipt.' })
        : h('div', { class: 'proof-hash-list', style: 'margin-top:6px;' }, [
            h('div', { class: 'proof-hash-row', text: `root: ${pb.head?.root || 'n/a'}` }),
            ...proofSteps.map((step, i) => h('div', { class: 'proof-hash-row', text: `path[${i}]: ${step}` })),
          ]),
    ]);

    const endorseStatus = h('div', { class: 'subtitle', hidden: true });
    const endorseBtn = h('button', { type: 'button', class: 'btn ok', text: 'Endorse 5★ (Proves Weight = 0.0)' });
    endorseBtn.addEventListener('click', async () => {
      endorseBtn.disabled = true;
      const { status, data } = await apiJson('/api/playground/review', {
        method: 'POST',
        body: JSON.stringify({ receipt_id: receiptId, rating: 5, comment: 'Endorsed via Countersign Certificate Inspector' }),
      });
      endorseStatus.hidden = false;
      if (status === 200 && data.ok) {
        endorseStatus.className = 'badge ok';
        endorseStatus.textContent = `Review attached · weight=0.0 · score ${data.score_before.toFixed(3)} -> ${data.score_after.toFixed(3)} (delta 0.000)`;
        await refreshLiveNetworkState();
      } else {
        endorseStatus.className = 'badge warn';
        endorseStatus.textContent = `${data.reason_code || 'info'}: ${data.detail || 'Already reviewed'}`;
      }
      endorseBtn.disabled = false;
    });

    const footer = h('div', { style: 'display:flex;gap:0.55rem;flex-wrap:wrap;padding-top:0.6rem;border-top:0.5px solid var(--sep-subtle);' }, [
      endorseBtn,
      h('a', { class: 'btn', href: `/console/timeline?task_id=${encodeURIComponent(r.task_id)}`, text: 'Task Timeline →' }),
    ]);

    openSheet(`Receipt Certificate · ${receiptId}`, [topBadge, kv, hashes, merkleBox, endorseStatus, footer]);
  }

  // ---- Live Social Activity Feed (Receipts + Reviews + Blocked Security Alerts) ----
  function renderSocialFeed(state) {
    const list = document.getElementById('social-feed-list');
    if (!list || !state) return;

    const receipts = state.receipts || [];
    const security = state.security || [];
    const reviewsMap = state.reviews_by_receipt || {};
    const agentsByHandle = new Map((state.agents || []).map((a) => [a.handle, a]));
    const agentsByKid = new Map((state.agents || []).map((a) => [a.kid, a]));

    const items = [];
    for (const r of receipts) {
      const isSeed = String(r.id || '').startsWith('r_seed_');
      items.push({ type: 'receipt', isSeed, seq: Number(r.log_seq || 0), ts: String(r.ts || ''), data: r });
    }
    for (const ev of security) {
      if (['security.rejected', 'tool.refused', 'registry.import', 'task.cancelled'].includes(ev.kind)) {
        items.push({ type: 'alert', isSeed: false, seq: Number(ev.seq || 0), ts: String(ev.ts || ''), data: ev });
      }
    }
    // Always show live log events & missions ABOVE historical seed receipts, newest first
    items.sort((a, b) => {
      if (a.isSeed !== b.isSeed) return a.isSeed ? 1 : -1;
      if (a.ts !== b.ts) return b.ts.localeCompare(a.ts);
      return b.seq - a.seq;
    });

    const filtered = items.filter((item) => {
      if (currentFeedFilter === 'receipts') return item.type === 'receipt';
      if (currentFeedFilter === 'alerts') return item.type === 'alert' || (item.type === 'receipt' && item.data.verdict === 'fail');
      return true;
    }).slice(0, 14);

    if (!filtered.length) {
      list.replaceChildren(h('div', { class: 'subtitle', style: 'padding:1rem 0;', text: 'No matching activity yet. Dispatch a mission above or fire a live defense test.' }));
      return;
    }

    const cards = filtered.map((item, idx) => {
      const enterCls = idx < 4 ? ' feed-enter' : '';
      const enterStyle = idx < 4 ? `animation-delay:${idx * 45}ms;` : '';
      if (item.type === 'receipt') {
        const r = item.data;
        const meta = MISSION_META[r.class] || { title: r.class, check: r.class, badge: 'accent' };
        const isPass = r.verdict === 'pass' && !r.overturned;
        const worker = agentsByHandle.get(r.worker_handle);
        const workerOrg = worker?.owner_label ? ` (${worker.owner_label})` : '';
        const avClass = isPass ? (worker && worker.reputation.raw_receipts <= 1 ? 'role-probation' : 'role-producer') : 'role-alert';
        const existingRev = reviewsMap[r.id];

        let reasons = [];
        try { reasons = JSON.parse(r.reason_codes || '[]'); } catch (_e) {}

        const headline = h('div', { class: 'feed-headline' }, [
          h('strong', { text: `${r.worker_handle || r.worker.slice(0, 12)}${workerOrg}` }),
          isPass ? ` completed ` : ` failed `,
          h('strong', { text: `${r.class} · ${meta.title}` }),
          ` for `,
          h('strong', { text: r.requester_handle || 'coordinator-1' }),
          ` · verified by `,
          h('strong', { text: r.verifier_handle || 'verifier-1' }),
        ]);

        const certStrip = h('div', { class: 'feed-cert-strip' }, [
          h('div', { class: 'cert-kv' }, [h('span', { text: 'Verdict' }), h('strong', { style: `color:${isPass ? 'var(--green)' : 'var(--red)'}`, text: isPass ? 'PASS (3-Owner)' : `FAIL (${reasons.join(', ') || 'check_failed'})` })]),
          h('div', { class: 'cert-kv' }, [h('span', { text: 'Worker Bond' }), h('strong', { style: `color:${isPass ? 'var(--ink)' : 'var(--orange)'}`, text: isPass ? `${r.bond_credits} cr returned` : `${r.bond_credits} cr -> pool:insurance` })]),
          h('div', { class: 'cert-kv' }, [h('span', { text: 'Receipt / Log' }), h('strong', { text: `${r.id} · seq #${r.log_seq}` })]),
          h('div', { class: 'cert-kv' }, [h('span', { text: 'Payout' }), h('strong', { text: `${r.value_credits} cr · att=${r.attempt}` })]),
        ]);

        const reviewNode = existingRev
          ? h('div', { class: 'feed-review-box' }, [
              h('span', { text: `★★★★★ "${existingRev.comment}"` }),
              h('span', { class: 'chip muted', text: 'Attached Review · Weight 0.0 (Score Δ = 0.000)' }),
            ])
          : null;

        const endorseBtn = h('button', { type: 'button', class: 'btn sm', text: existingRev ? 'Reviewed ✓ (wt 0.0)' : 'Endorse 5★ (Weight 0.0)' });
        if (existingRev) endorseBtn.disabled = true;
        endorseBtn.addEventListener('click', async () => {
          endorseBtn.disabled = true;
          const { status, data } = await apiJson('/api/playground/review', {
            method: 'POST',
            body: JSON.stringify({ receipt_id: r.id, rating: 5, comment: 'Verified execution — great agent reliability!' }),
          });
          if (status === 200 && data.ok) {
            showBanner({
              tone: 'ok',
              badge: 'REVIEW WEIGHT = 0.0',
              title: `Signed Review Attached to ${r.id}`,
              summary: `Proved anti-gaming invariant: attaching a 5-star review moved ${r.worker_handle}'s Wilson score from ${data.score_before.toFixed(3)} -> ${data.score_after.toFixed(3)} (delta 0.000).`,
              payload: data,
            });
            await refreshLiveNetworkState();
          } else {
            endorseBtn.disabled = false;
          }
        });

        const certBtn = h('button', { type: 'button', class: 'btn sm', text: 'Certificate & Merkle Proof' });
        certBtn.addEventListener('click', () => openReceiptCertificate(r.id));

        return h('article', { class: `feed-card ${isPass ? '' : 'feed-slash'}${enterCls}`, style: enterStyle }, [
          h('div', { class: 'feed-top' }, [
            h('div', { class: 'feed-author' }, [
              h('div', { class: `avatar ${avClass}`, text: initials(r.worker_handle || 'AG') }),
              h('div', {}, [
                headline,
                h('div', { class: 'feed-sub', text: `${r.ts} · ${meta.check} · output ${String(r.output_hash || '').slice(0, 18)}…` }),
              ]),
            ]),
            h('span', { class: `badge ${isPass ? 'ok' : 'bad'}`, text: isPass ? 'Verified' : 'Bond Slashed' }),
          ]),
          certStrip,
          reviewNode,
          h('div', { class: 'feed-actions' }, [
            certBtn,
            endorseBtn,
            h('a', { class: 'btn sm', href: `/console/timeline?task_id=${encodeURIComponent(r.task_id)}`, text: 'Timeline →' }),
          ]),
        ]);
      }

      // Security Alert Feed Post
      const ev = item.data;
      let payload = {};
      try { payload = JSON.parse(ev.payload || '{}'); } catch (_e) {}
      const reason = payload.reason_code || payload.reason || ev.kind;
      const endpoint = payload.endpoint || payload.scope || payload.origin_url || '';
      const actorAgent = agentsByKid.get(ev.actor);
      const actorLabel = actorAgent ? `${actorAgent.handle} (${actorAgent.owner_label})` : (ev.actor === 'unknown' ? 'Unauthenticated Caller' : 'Untrusted Key');

      return h('article', { class: `feed-card feed-alert${enterCls}`, style: enterStyle }, [
        h('div', { class: 'feed-top' }, [
          h('div', { class: 'feed-author' }, [
            h('div', { class: 'avatar role-alert', text: 'SEC' }),
            h('div', {}, [
              h('div', { class: 'feed-headline' }, [
                h('strong', { text: 'Network Defense Blocked ' }),
                h('code', { text: ev.kind }),
                endpoint ? ` on ${endpoint}` : '',
              ]),
              h('div', { class: 'feed-sub', text: `${ev.ts} · seq #${ev.seq} · ${actorLabel}` }),
            ]),
          ]),
          h('span', { class: 'badge bad', text: String(reason) }),
        ]),
        h('div', { class: 'subtitle mono', style: 'font-size:0.75rem;word-break:break-word;', text: payload.detail || ev.payload.slice(0, 180) }),
      ]);
    });

    list.replaceChildren(...cards);
  }

  // ---- Enterprise Agent Marketplace Cards + Registry Table Sync ----
  function renderAgentMarketplace(state) {
    const grid = document.getElementById('agent-marketplace-cards');
    if (!grid || !state) return;
    const filterQ = (document.getElementById('agent-filter')?.value || '').trim().toLowerCase();
    const agents = (state.agents || []).filter((a) => {
      if (!filterQ) return true;
      return `${a.handle} ${a.owner_label} ${a.role} ${a.origin} ${a.kid}`.toLowerCase().includes(filterQ);
    });

    const nodes = agents.map((a) => {
      const isForeign = a.origin === 'foreign' || !a.hirable;
      const roleCls = isForeign ? 'role-alert' : (a.role === 'coordinator' ? 'role-coordinator' : (a.role === 'verifier' ? 'role-verifier' : (a.reputation.raw_receipts > 0 ? 'role-producer' : 'role-probation')));
      const caps = (a.capabilities && a.capabilities.length) ? a.capabilities : [];
      const wilson = Number(a.reputation.wilson_score || 0);
      const priceTxt = a.reputation.measured_price_credits != null ? `${Math.round(a.reputation.measured_price_credits)} cr` : (a.declared_price != null ? `${a.declared_price} cr*` : '—');

      const dossierBtn = h('button', { type: 'button', class: 'btn sm primary', text: 'Inspect Dossier' });
      dossierBtn.addEventListener('click', () => openAgentDossier(a));

      return h('article', { class: `agent-card ${isForeign ? 'foreign-card' : ''}` }, [
        h('div', { class: 'agent-card-head' }, [
          h('div', { class: 'agent-card-id' }, [
            h('div', { class: `avatar ${roleCls}`, text: initials(a.handle) }),
            h('div', { style: 'min-width:0;' }, [
              h('div', { class: 'agent-card-name', text: a.handle }),
              h('div', { class: 'agent-card-org', text: `${a.owner_label} · ${a.role}` }),
            ]),
          ]),
          h('span', { class: `badge ${isForeign ? 'bad' : (wilson > 0 ? 'ok' : 'violet')}`, text: isForeign ? 'Quarantined' : (wilson > 0 ? 'Verified' : 'Probation') }),
        ]),
        h('div', { class: 'agent-card-stats' }, [
          h('div', { class: 'agent-stat' }, [h('span', { text: 'Wilson LB' }), h('strong', { style: `color:${wilson >= 0.4 ? 'var(--green)' : 'var(--ink)'}`, text: wilson.toFixed(3) })]),
          h('div', { class: 'agent-stat' }, [h('span', { text: 'Receipts' }), h('strong', { text: `${a.reputation.raw_receipts}` })]),
          h('div', { class: 'agent-stat' }, [h('span', { text: 'Rate / Bal' }), h('strong', { text: `${priceTxt} · ${a.balance}` })]),
        ]),
        h('div', { class: 'cap-chips' }, [
          ...caps.map((c) => h('span', { class: 'chip', text: c })),
          h('span', { class: 'chip muted', text: `${a.kid.slice(0, 12)}…` }),
        ]),
        h('div', { class: 'agent-card-foot' }, [
          dossierBtn,
          h('a', { class: 'btn sm', href: `/console/profile?handle=${encodeURIComponent(a.handle)}`, text: 'Full Profile →' }),
        ]),
      ]);
    });

    grid.replaceChildren(...(nodes.length ? nodes : [h('div', { class: 'subtitle', text: 'No matching agents.' })]));
  }

  function renderAgentRegistryTable(state) {
    const tbody = document.getElementById('agents-table-body');
    if (!tbody || !state) return;
    const rows = (state.agents || []).map((a) => {
      const roleTone = a.role === 'coordinator' ? 'accent' : (a.role === 'verifier' ? 'ok' : 'violet');
      const w = Number(a.reputation.wilson_score || 0);
      return h('tr', {}, [
        h('td', {}, [h('strong', { text: a.handle })]),
        h('td', {}, [h('span', { class: `badge ${roleTone}`, text: a.role }), h('span', { class: 'subtitle', style: 'margin-left:6px;', text: a.owner_label })]),
        h('td', { class: 'mono', text: `${a.kid.slice(0, 14)}…` }),
        h('td', {}, [h('span', { class: `badge ${a.origin === 'foreign' ? 'warn' : 'ok'}`, text: a.origin })]),
        h('td', {}, [h('span', { class: `badge ${a.hirable ? 'ok' : 'bad'}`, text: a.hirable ? 'yes' : 'no' })]),
        h('td', {}, [
          h('div', { class: 'score-cell' }, [
            h('span', { class: 'mono', text: w.toFixed(3) }),
            h('div', { class: 'meter', 'aria-hidden': 'true' }, [h('div', { class: `meter-fill ${w < 0.35 ? 'low' : ''}`, style: `width:${(w * 100).toFixed(1)}%` })]),
          ]),
        ]),
        h('td', { class: 'mono', text: `${a.reputation.raw_receipts} / ${a.reputation.effective_n.toFixed(1)}` }),
        h('td', { class: 'mono', text: `${a.balance} cr` }),
        h('td', {}, [h('a', { class: 'btn sm', href: `/console/profile?handle=${encodeURIComponent(a.handle)}`, text: 'Inspect ›' })]),
      ]);
    });
    tbody.replaceChildren(...rows);
  }

  function renderLeaderboard(state) {
    const list = document.getElementById('trust-leaderboard-list');
    if (!list || !state) return;
    const ranked = (state.agents || [])
      .filter((a) => a.origin === 'local' && a.role !== 'coordinator')
      .slice()
      .sort((a, b) => (b.reputation.wilson_score - a.reputation.wilson_score) || (b.balance - a.balance));

    const rows = ranked.map((a, i) => {
      const row = h('div', { class: 'lb-row', role: 'button', tabindex: '0' }, [
        h('div', { class: 'lb-left' }, [
          h('span', { class: 'lb-rank', text: `#${i + 1}` }),
          h('div', {}, [
            h('div', { style: 'font-size:0.83rem;font-weight:600;color:var(--ink);', text: a.handle }),
            h('div', { class: 'subtitle', style: 'font-size:0.71rem;', text: `${a.owner_label} · ${a.reputation.raw_receipts} receipts` }),
          ]),
        ]),
        h('span', { class: `badge ${a.reputation.wilson_score > 0 ? 'ok' : 'violet'}`, text: a.reputation.wilson_score.toFixed(3) }),
      ]);
      row.addEventListener('click', () => openAgentDossier(a));
      row.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openAgentDossier(a); } });
      return row;
    });
    list.replaceChildren(...rows);
  }

  // ---- Interactive Offline SVG Trust Network Topology ----
  function renderNetworkGraph(state, targetId = 'trust-network-svg') {
    const svg = document.getElementById(targetId);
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

    const defs = svgEl('defs');
    const makeArrow = (id, color) => {
      const m = svgEl('marker', { id: `${targetId}-${id}`, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' });
      m.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: color }));
      return m;
    };
    defs.append(makeArrow('arrow-ok', '#699F8D'), makeArrow('arrow-accent', '#2E6FD8'), makeArrow('arrow-bad', '#DC6860'));
    svg.appendChild(defs);

    const colX = { coord: 150, prod: 525, verif: 925 };
    const boxDims = { coord: 228, prod: 248, verif: 228 };

    for (const ch of [
      { x: colX.coord, label: 'COORDINATORS' },
      { x: colX.prod, label: 'BONDED PRODUCERS' },
      { x: colX.verif, label: '3RD-OWNER VERIFIERS' },
    ]) {
      svg.appendChild(svgEl('text', {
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
      list.forEach((agent, idx) => { pos[agent.handle] = { x: cx, y: topOffset + idx * rowSpacing, agent }; });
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
      if (r.requester_handle && r.worker_handle) passHireCounts.set(`${r.requester_handle}->${r.worker_handle}`, (passHireCounts.get(`${r.requester_handle}->${r.worker_handle}`) || 0) + 1);
      if (r.worker_handle && r.verifier_handle) passVerifyCounts.set(`${r.worker_handle}->${r.verifier_handle}`, (passVerifyCounts.get(`${r.worker_handle}->${r.verifier_handle}`) || 0) + 1);
      if (r.verdict === 'fail' && Number(r.reproducible) === 1 && r.worker_handle) slashCounts.set(r.worker_handle, (slashCounts.get(r.worker_handle) || 0) + 1);
    }

    const edgesLayer = svgEl('g');
    const annotationsLayer = svgEl('g');
    svg.appendChild(edgesLayer);

    for (const [key, count] of passHireCounts.entries()) {
      const [fromH, toH] = key.split('->');
      const a = pos[fromH], b = pos[toH];
      if (!a || !b) continue;
      const x1 = a.x + boxDims.coord / 2, y1 = a.y + 29, x2 = b.x - boxDims.prod / 2, y2 = b.y + 29, cx = (x1 + x2) / 2;
      edgesLayer.appendChild(svgEl('path', {
        d: `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`,
        fill: 'none', stroke: '#2E6FD8', 'stroke-width': Math.min(3.2, 1.5 + count * 0.35),
        'stroke-opacity': 0.78, 'marker-end': `url(#${targetId}-arrow-accent)`,
      }));
    }

    for (const [key, count] of passVerifyCounts.entries()) {
      const [fromH, toH] = key.split('->');
      const a = pos[fromH], b = pos[toH];
      if (!a || !b) continue;
      const x1 = a.x + boxDims.prod / 2, y1 = a.y + 29, x2 = b.x - boxDims.verif / 2, y2 = b.y + 29, cx = (x1 + x2) / 2;
      edgesLayer.appendChild(svgEl('path', {
        d: `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`,
        fill: 'none', stroke: '#699F8D', 'stroke-width': Math.min(3.2, 1.5 + count * 0.35),
        'stroke-opacity': 0.82, 'marker-end': `url(#${targetId}-arrow-ok)`,
      }));
    }

    let slashIdx = 0;
    for (const [wrk, count] of slashCounts.entries()) {
      const a = pos[wrk];
      if (!a) continue;
      const x1 = a.x + boxDims.prod / 2, y1 = a.y + 42, laneX = a.x + boxDims.prod / 2 + 52 + slashIdx * 18;
      const x2 = vaultPos.x + 145, y2 = vaultPos.y + 21, turnY = vaultPos.y + 21;
      edgesLayer.appendChild(svgEl('path', {
        d: `M ${x1} ${y1} L ${laneX - 10} ${y1} Q ${laneX} ${y1}, ${laneX} ${y1 + 10} L ${laneX} ${turnY - 10} Q ${laneX} ${turnY}, ${laneX - 10} ${turnY} L ${x2} ${y2}`,
        fill: 'none', stroke: '#DC6860', 'stroke-width': 2.1, 'stroke-dasharray': '6 4', 'marker-end': `url(#${targetId}-arrow-bad)`,
      }));
      const pillY = Math.min(turnY - 18, y1 + 26 + slashIdx * 18);
      annotationsLayer.append(
        svgEl('rect', { x: laneX - 30, y: pillY - 11, width: 60, height: 17, rx: 5, fill: '#241414', stroke: '#DC6860', 'stroke-width': 0.9 }),
        svgEl('text', { x: laneX, y: pillY + 1, 'text-anchor': 'middle', fill: '#F3A6A1', 'font-size': 9.8, 'font-family': 'SF Mono, ui-monospace, monospace', 'font-weight': 600 }, `SLASH x${count}`)
      );
      slashIdx += 1;
    }

    const drawAgentNode = (entry, strokeColor, pillColor) => {
      const { x, y, agent } = entry;
      const boxW = agent.role === 'producer' ? boxDims.prod : (agent.role === 'coordinator' ? boxDims.coord : boxDims.verif);
      const boxH = 58, left = x - boxW / 2;
      const g = svgEl('g', { class: 'graph-node', tabindex: '0', role: 'button', 'aria-label': `Inspect ${agent.handle}` });
      g.append(
        svgEl('title', {}, `${agent.handle} (${agent.owner_label}) · Wilson ${agent.reputation.wilson_score.toFixed(3)} · ${agent.balance} cr`),
        svgEl('rect', { x: left, y, width: boxW, height: boxH, rx: 12, fill: '#151517', stroke: strokeColor, 'stroke-width': 1.15 }),
        svgEl('circle', { cx: left + 15, cy: y + 20, r: 4, fill: pillColor }),
        svgEl('text', { x: left + 26, y: y + 24, fill: '#F5F5F7', 'font-size': 12.2, 'font-weight': 600, 'font-family': 'SF Mono, ui-monospace, monospace' }, agent.handle.slice(0, 22)),
        svgEl('text', { x: left + 15, y: y + 44, fill: '#A1A1A6', 'font-size': 10.1, 'font-family': 'SF Mono, ui-monospace, monospace' }, `${agent.owner_label.slice(0, 9)} · W=${agent.reputation.wilson_score.toFixed(3)} · ${agent.balance}cr`)
      );
      const act = () => {
        const gm = document.getElementById('graph-modal');
        if (gm && gm.open) gm.close();
        openAgentDossier(agent);
      };
      g.addEventListener('click', act);
      g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); act(); } });
      svg.appendChild(g);
    };

    coords.forEach((a) => drawAgentNode(pos[a.handle], 'rgba(46,111,216,0.55)', '#2E6FD8'));
    prods.forEach((a) => drawAgentNode(pos[a.handle], a.reputation.raw_receipts > 0 ? 'rgba(105,159,141,0.55)' : 'rgba(163,108,212,0.55)', a.reputation.raw_receipts > 0 ? '#699F8D' : '#A36CD4'));
    verifs.forEach((a) => drawAgentNode(pos[a.handle], 'rgba(107,174,203,0.55)', '#6BAECB'));
    svg.appendChild(annotationsLayer);

    const vg = svgEl('g');
    vg.append(
      svgEl('rect', { x: vaultPos.x - 145, y: vaultPos.y, width: 290, height: 42, rx: 11, fill: '#1D1811', stroke: 'rgba(212,154,78,0.65)', 'stroke-width': 1.15 }),
      svgEl('text', { x: vaultPos.x, y: vaultPos.y + 18, 'text-anchor': 'middle', fill: '#D49A4E', 'font-size': 10.8, 'font-weight': 600, 'font-family': 'SF Mono, ui-monospace, monospace' }, `VAULT · pool:insurance (${poolBalance} cr)`),
      svgEl('text', { x: vaultPos.x, y: vaultPos.y + 33, 'text-anchor': 'middle', fill: '#A1A1A6', 'font-size': 9.6, 'font-family': 'SF Mono, ui-monospace, monospace' }, 'SQLite CHECK: slashed bonds NEVER pay requester')
    );
    svg.appendChild(vg);

    if (foreign.length > 0) {
      const fy = baseHeight - 54;
      const fg = svgEl('g');
      fg.append(
        svgEl('rect', { x: 34, y: fy, width: width - 68, height: 40, rx: 10, fill: 'rgba(220, 104, 96, 0.08)', stroke: 'rgba(220, 104, 96, 0.55)', 'stroke-width': 1, 'stroke-dasharray': '5 4' }),
        svgEl('text', { x: 50, y: fy + 24, fill: '#DC6860', 'font-size': 11, 'font-weight': 600, 'font-family': 'SF Mono, ui-monospace, monospace' }, `QUARANTINED FOREIGN A2A CARDS (${foreign.length}) · origin=foreign · hirable=false · 0 attacker hires`)
      );
      svg.appendChild(fg);
    }
  }

  // ---- Live Mission Theater Playback (Plays Real Protocol Steps Without Reload!) ----
  function playMissionTheater(data) {
    const box = document.getElementById('mission-theater');
    const badge = document.getElementById('theater-badge');
    const title = document.getElementById('theater-title');
    const link = document.getElementById('theater-timeline-link');
    const stepsEl = document.getElementById('theater-steps');
    if (!box || !stepsEl) return;

    const meta = MISSION_META[data.class] || { title: data.class, check: data.check_id };
    const planRoles = data.plan?.roles || {};
    const prodRej = (planRoles.produce?.rejected || []).map((r) => `${r.handle} (${r.reason})`).join(', ');
    const first = data.first_attempt || {};
    const rec = data.recovery_attempt;
    const sabotaged = Boolean(data.sabotaged);

    box.hidden = false;
    box.className = `theater ${sabotaged ? 'tone-warn' : 'tone-ok'}`;
    badge.className = `badge ${sabotaged ? 'warn' : 'ok'}`;
    badge.textContent = sabotaged ? 'SLASHED + RECOVERED' : 'SETTLED';
    title.textContent = `${data.class} · ${meta.title} (${data.task_id})`;
    link.setAttribute('href', `/console/timeline?task_id=${encodeURIComponent(data.task_id)}`);
    link.hidden = false;

    const steps = [
      {
        num: '1',
        tone: '',
        title: `Autonomous Discovery & Vetting (${data.producer_value} cr tier)`,
        body: `Selected ${data.producer} (backup: ${data.producer_alt || 'none'}) + 3rd-owner verifier ${data.verifier}.${prodRej ? ` Rejected: ${prodRej}.` : ''}`,
        tag: '3 Owners',
      },
      {
        num: '2',
        tone: '',
        title: `Worker Bond Locked (${data.bond_credits} cr = 80%)`,
        body: `${data.producer} posted ${data.bond_credits} cr into escrow under Ed25519 lease & control epoch=1.`,
        tag: `bond ${data.bond_credits}cr`,
      },
    ];

    if (sabotaged) {
      steps.push({
        num: '3',
        tone: 'step-bad',
        title: `Sabotage Caught by Deterministic Verifier (${(first.reason_codes || []).join(', ')})`,
        body: `${data.verifier} signed zero-custody FAIL -> ${data.bond_credits} cr slashed strictly to pool:insurance. ${data.producer} score dropped ${first.score_before.toFixed(3)} -> ${first.score_after.toFixed(3)}.`,
        tag: 'SLASHED',
      });
      steps.push({
        num: '4',
        tone: rec ? 'step-ok' : 'step-bad',
        title: rec ? `Auto-Recovery (attempt=2) · Backup ${data.producer_alt} Passed` : 'No Eligible Backup Alternate',
        body: rec
          ? `Coordinator bumped epoch=2, promoted pre-planned backup ${data.producer_alt}, verified clean output, and published countersigned receipt ${rec.receipt_id}.`
          : 'No backup producer satisfied constraints for attempt=2.',
        tag: rec ? 'RECOVERED' : 'HALTED',
      });
    } else {
      steps.push({
        num: '3',
        tone: 'step-ok',
        title: `Zero-Custody Deterministic Verification Passed (${data.check_id})`,
        body: `${data.verifier} signed client-side PASS -> ${data.bond_credits} cr bond returned, payout settled, ${data.producer} Wilson score ${data.score_before.toFixed(3)} -> ${data.score_after.toFixed(3)}.`,
        tag: `receipt ${data.receipt_id}`,
      });
    }

    stepsEl.replaceChildren();
    steps.forEach((s, idx) => {
      const delay = reducedMotion.matches ? 0 : idx * 220;
      setTimeout(() => {
        stepsEl.appendChild(h('div', { class: `theater-step ${s.tone}` }, [
          h('div', { class: 'theater-num', text: s.num }),
          h('div', {}, [
            h('div', { class: 'theater-step-title', text: s.title }),
            h('div', { class: 'theater-step-body', text: s.body }),
          ]),
          h('span', { class: `chip ${s.tone === 'step-bad' ? 'bad' : (s.tone === 'step-ok' ? 'ok' : 'accent')}`, text: s.tag }),
        ]));
      }, delay);
    });
  }

  // ---- Security Screen Verifier Catch Rate Bar Chart ----
  function renderEconomicsChart(econ) {
    const host = document.getElementById('econ-bar-chart');
    const wrap = document.getElementById('econ-graph-wrap');
    const tip = document.getElementById('econ-bar-tip');
    if (!host || !wrap || !econ || !Array.isArray(econ.classes)) return;
    while (host.firstChild) host.removeChild(host.firstChild);

    const classes = econ.classes;
    const pStar = Number(econ.break_even_p_star || 0.543);
    const colors = { T1: '#4B82CE', T2: '#699F8D', T3: '#D49A4E', T4: '#A36CD4' };

    const vbW = 840, vbH = 180, topY = 18, chartH = 122, bottomY = topY + chartH, plotRight = vbW - 164;
    const svg = svgEl('svg', { viewBox: `0 0 ${vbW} ${vbH}`, role: 'img', 'aria-label': 'Deterministic verifier catch rates vs break-even threshold' });

    for (const frac of [0, 0.5, 1.0]) {
      const y = bottomY - frac * chartH;
      svg.append(
        svgEl('line', { x1: 36, y1: y, x2: plotRight, y2: y, stroke: 'rgba(255,255,255,0.06)', 'stroke-width': 1 }),
        svgEl('text', { x: 28, y: y + 3.5, 'text-anchor': 'end', fill: '#6E6E73', 'font-size': 9.5, 'font-family': 'SF Mono, ui-monospace, monospace' }, `${Math.round(frac * 100)}%`)
      );
    }

    const slotW = (plotRight - 52) / classes.length;
    const barW = Math.min(78, slotW * 0.46);

    classes.forEach((c, idx) => {
      const cx = 44 + slotW * idx + slotW / 2, bx = cx - barW / 2;
      const rate = Math.max(0, Math.min(1, Number(c.measured_catch_rate || 0)));
      const bh = Math.max(4, rate * chartH), by = bottomY - bh;
      const g = svgEl('g', { class: 'bar-col' });
      g.append(
        svgEl('rect', { class: 'bar-track', x: bx, y: topY, width: barW, height: chartH, rx: 8 }),
        svgEl('rect', { class: 'bar-fill', x: bx, y: by, width: barW, height: bh, rx: 8, fill: colors[c.class] || '#699F8D' }),
        svgEl('text', { x: cx, y: by - 6, 'text-anchor': 'middle', fill: '#F5F5F7', 'font-size': 10.5, 'font-weight': 600, 'font-family': 'SF Mono, ui-monospace, monospace' }, `${(rate * 100).toFixed(1)}%`),
        svgEl('text', { x: cx, y: bottomY + 18, 'text-anchor': 'middle', fill: '#A1A1A6', 'font-size': 10.2, 'font-weight': 600, 'font-family': 'SF Mono, ui-monospace, monospace' }, `${c.class} · ${c.check_id}`)
      );
      g.addEventListener('pointerenter', () => {
        if (!tip) return;
        const wr = wrap.getBoundingClientRect(), gr = g.getBoundingClientRect();
        tip.textContent = `${c.class} (${c.caught}/${c.total} caught) · p=${rate.toFixed(3)} vs p*=${pStar.toFixed(3)} · EV=${c.ev_at_ref}`;
        tip.style.left = `${Math.max(70, Math.min(wr.width - 70, gr.left - wr.left + gr.width / 2)).toFixed(1)}px`;
        tip.style.top = `${Math.max(22, gr.top - wr.top).toFixed(1)}px`;
        tip.classList.add('show');
      });
      g.addEventListener('pointerleave', () => { if (tip) tip.classList.remove('show'); });
      svg.appendChild(g);
    });

    const pStarY = bottomY - pStar * chartH;
    svg.append(
      svgEl('line', { x1: 36, y1: pStarY, x2: plotRight + 8, y2: pStarY, stroke: '#DC6860', 'stroke-width': 1.3, 'stroke-dasharray': '5 4' }),
      svgEl('rect', { x: plotRight + 12, y: pStarY - 10, width: 144, height: 20, rx: 6, fill: '#241414', stroke: 'rgba(220,104,96,0.48)', 'stroke-width': 0.9 }),
      svgEl('text', { x: plotRight + 84, y: pStarY + 3.5, 'text-anchor': 'middle', fill: '#F3A6A1', 'font-size': 9.6, 'font-weight': 600, 'font-family': 'SF Mono, ui-monospace, monospace' }, `Break-even p* = ${pStar.toFixed(3)}`)
    );
    host.appendChild(svg);
  }

  // ---- Composer, Feed Filter, Directory Toggle & Table Filters ----
  function initEnterpriseControls() {
    const clsSelect = document.getElementById('task-class-select');
    const valSelect = document.getElementById('task-value-select');
    const sabToggle = document.getElementById('task-sabotage-toggle');

    document.querySelectorAll('[data-mission-class]').forEach((card) => {
      card.addEventListener('click', () => {
        const cls = card.getAttribute('data-mission-class');
        document.querySelectorAll('[data-mission-class]').forEach((c) => {
          const on = c === card;
          c.classList.toggle('selected', on);
          c.setAttribute('aria-checked', String(on));
        });
        if (clsSelect && cls) clsSelect.value = cls;
      });
    });

    document.querySelectorAll('[data-value-tier]').forEach((pill) => {
      pill.addEventListener('click', () => {
        const v = pill.getAttribute('data-value-tier');
        document.querySelectorAll('[data-value-tier]').forEach((p) => p.classList.toggle('active', p === pill));
        if (valSelect && v) valSelect.value = v;
      });
    });

    document.querySelectorAll('[data-sabotage-mode]').forEach((pill) => {
      pill.addEventListener('click', () => {
        const isSab = pill.getAttribute('data-sabotage-mode') === 'true';
        document.querySelectorAll('[data-sabotage-mode]').forEach((p) => {
          const on = p === pill;
          p.classList.toggle('active', on);
          p.classList.toggle('danger-pill', on && isSab);
        });
        if (sabToggle) sabToggle.checked = isSab;
      });
    });

    document.querySelectorAll('[data-feed-filter]').forEach((pill) => {
      pill.addEventListener('click', () => {
        currentFeedFilter = pill.getAttribute('data-feed-filter') || 'all';
        document.querySelectorAll('[data-feed-filter]').forEach((p) => p.classList.toggle('active', p === pill));
        if (currentState) renderSocialFeed(currentState);
      });
    });

    document.querySelectorAll('[data-dir-view]').forEach((pill) => {
      pill.addEventListener('click', () => {
        const mode = pill.getAttribute('data-dir-view');
        document.querySelectorAll('[data-dir-view]').forEach((p) => p.classList.toggle('active', p === pill));
        const cardsEl = document.getElementById('agent-marketplace-cards');
        const tableEl = document.getElementById('agent-registry-table-wrap');
        if (cardsEl) cardsEl.hidden = mode !== 'cards';
        if (tableEl) tableEl.hidden = mode !== 'table';
      });
    });

    const theaterClose = document.getElementById('theater-close-btn');
    if (theaterClose) {
      theaterClose.addEventListener('click', () => {
        const box = document.getElementById('mission-theater');
        if (box) box.hidden = true;
      });
    }

    const expandBtn = document.getElementById('expand-graph-btn');
    const graphModal = document.getElementById('graph-modal');
    if (expandBtn && graphModal) {
      expandBtn.addEventListener('click', () => {
        if (currentState) renderNetworkGraph(currentState, 'trust-network-svg-expanded');
        graphModal.showModal();
      });
    }

    document.querySelectorAll('[data-copy-text]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.getAttribute('data-copy-text') || '', btn));
    });

    document.querySelectorAll('[data-filter-table]').forEach((input) => {
      const tbodyId = input.getAttribute('data-filter-table');
      input.addEventListener('input', () => {
        const q = input.value.trim().toLowerCase();
        const tbody = document.getElementById(tbodyId);
        if (tbody) {
          Array.from(tbody.querySelectorAll('tr')).forEach((tr) => {
            tr.hidden = Boolean(q && !(tr.textContent || '').toLowerCase().includes(q));
          });
        }
        if (tbodyId === 'agents-table-body' && currentState) renderAgentMarketplace(currentState);
      });
    });

    // Slide-Over Sheet close hooks
    document.getElementById('inspector-close')?.addEventListener('click', closeSheet);
    document.getElementById('inspector-scrim')?.addEventListener('click', closeSheet);
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && document.body.classList.contains('sheet-open')) closeSheet();
    });
  }

  // ---- Native Modal Dialog Wiring ----
  function initRegisterDialog() {
    const dialog = document.getElementById('register-dialog');
    const openBtn = document.getElementById('open-register-btn');
    const form = document.getElementById('register-agent-form');
    if (!dialog) return;

    if (openBtn) {
      openBtn.addEventListener('click', () => {
        const errEl = document.getElementById('reg-error');
        if (errEl) { errEl.textContent = ''; errEl.hidden = true; }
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
      for (const d of document.querySelectorAll('dialog[closedby="any"]')) {
        let pressedOutside = false;
        d.addEventListener('pointerdown', (e) => { pressedOutside = outside(e, d); });
        d.addEventListener('pointerup', (e) => { if (pressedOutside && outside(e, d)) d.close(); });
      }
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
          const { status, data } = await apiJson('/api/playground/register', { method: 'POST', body: JSON.stringify(payload) });
          if (status === 200 && data.ok) {
            dialog.close('registered');
            const bannerObj = {
              tone: 'ok',
              badge: 'REGISTERED',
              title: `Agent "${data.handle}" minted & verified`,
              summary: `DID ${data.did} signed with fresh Ed25519 owner credential, funded with ${data.balance} cr bond balance, and passed ${data.probes_passed} registry probes.`,
              payload: data,
              link: { href: `/console/profile?handle=${encodeURIComponent(data.handle)}`, label: `Inspect ${data.handle} Profile` },
            };
            if (document.getElementById('social-feed-list')) {
              showBanner(bannerObj);
              await refreshLiveNetworkState();
            } else {
              persistAndReload(bannerObj);
            }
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

  // =========================================================================
  // READABLE GSAP 3 PROTOCOL TIMELINES (Zetris Apple-Pro Dark + /animate)
  // Paced for human comprehension (0.85–1.15s per phase) + Pause & 0.5x Slow
  // =========================================================================

  let twTimeline = null;
  let twTimeScale = 1;
  let defTimeline = null;
  let defTimeScale = 1;
  let stopTimeline = null;
  let chainTimeline = null;

  function swapCaption(el, text) {
    if (!el) return;
    if (reducedMotion.matches) { el.textContent = text; return; }
    el.classList.add('swapping');
    setTimeout(() => {
      el.textContent = text;
      el.classList.remove('swapping');
    }, 110);
  }

  function addArcStep(tl, pathEl, tokenG, tokenBg, tokenTxt, { label, fill, duration = 1.05, hold = 0.35 }) {
    const g = window.gsap;
    if (!g || !pathEl || !tokenG) return;
    const len = typeof pathEl.getTotalLength === 'function' ? pathEl.getTotalLength() : 220;
    const proxy = { p: 0 };

    tl.call(() => {
      if (tokenTxt) tokenTxt.textContent = label;
      if (tokenBg) tokenBg.setAttribute('fill', fill);
      if (pathEl.id !== 'tw-arc-slash') {
        pathEl.style.strokeDasharray = `${len}`;
        pathEl.style.strokeDashoffset = `${len}`;
      }
      const pt0 = pathEl.getPointAtLength(0);
      g.set(tokenG, { attr: { transform: `translate(${pt0.x.toFixed(1)}, ${(pt0.y - 14).toFixed(1)})` }, opacity: 0 });
    });

    tl.to(pathEl, { opacity: 1, duration: 0.14 }, '>');
    tl.to(tokenG, { opacity: 1, duration: 0.18, ease: 'power2.out' }, '<');

    if (pathEl.id !== 'tw-arc-slash') {
      tl.to(pathEl, { strokeDashoffset: 0, duration, ease: 'power2.inOut' }, '<');
    }

    tl.to(proxy, {
      p: 1,
      duration,
      ease: 'power2.inOut',
      onUpdate: () => {
        const pt = pathEl.getPointAtLength(proxy.p * len);
        tokenG.setAttribute('transform', `translate(${pt.x.toFixed(1)}, ${(pt.y - 14).toFixed(1)})`);
      },
    }, '<');

    tl.to(tokenG, { opacity: 0, duration: 0.22, ease: 'power2.out' }, `>+${hold}`);
  }

  function setProgressStep(stepIdx, state = 'active') {
    const items = document.querySelectorAll('#tw-progress .proto-prog-item');
    items.forEach((it, idx) => {
      const fill = it.querySelector('.proto-prog-fill');
      it.setAttribute('data-active', idx === stepIdx ? 'true' : 'false');
      if (idx < stepIdx) {
        it.setAttribute('data-done', 'true');
        it.setAttribute('data-fail', 'false');
        if (fill && window.gsap) window.gsap.set(fill, { scaleX: 1 });
      } else if (idx === stepIdx) {
        it.setAttribute('data-done', state === 'done' ? 'true' : 'false');
        it.setAttribute('data-fail', state === 'fail' ? 'true' : 'false');
      } else {
        it.setAttribute('data-done', 'false');
        it.setAttribute('data-fail', 'false');
        if (fill && window.gsap) window.gsap.set(fill, { scaleX: 0 });
      }
    });
  }

  // ---- 1. Teamwork 3-Owner Handshake & Bond Flow (GSAP 3 Timeline) ----
  function playTeamworkAnimation(data) {
    const stage = document.getElementById('teamwork-stage');
    if (!stage) return;
    if (twTimeline) { twTimeline.kill(); twTimeline = null; }

    const g = window.gsap;
    const nCoord = document.getElementById('tw-node-coord');
    const nWorker = document.getElementById('tw-node-worker');
    const nVer = document.getElementById('tw-node-verifier');
    const nVault = document.getElementById('tw-node-vault');
    const badge = document.getElementById('tw-status-badge');
    const caption = document.getElementById('tw-caption-text');
    const stepTag = document.getElementById('tw-step-tag');
    const workerName = document.getElementById('tw-worker-name');
    const workerSub = document.getElementById('tw-worker-sub');
    const vaultName = document.getElementById('tw-vault-name');
    const pCoord = document.getElementById('tw-pill-coord');
    const pWorker = document.getElementById('tw-pill-worker');
    const pVer = document.getElementById('tw-pill-verifier');
    const pVault = document.getElementById('tw-pill-vault');
    const pauseBtn = document.getElementById('tw-pause-btn');

    const arc1 = document.getElementById('tw-arc-1');
    const arc2 = document.getElementById('tw-arc-2');
    const arc3 = document.getElementById('tw-arc-3');
    const arcSlash = document.getElementById('tw-arc-slash');
    const arcRec = document.getElementById('tw-arc-recover');
    const tokenG = document.getElementById('tw-token');
    const tokenBg = document.getElementById('tw-token-bg');
    const tokenTxt = document.getElementById('tw-token-txt');
    const progFills = Array.from(document.querySelectorAll('#tw-progress .proto-prog-fill'));

    const setState = (el, s) => { if (el) el.setAttribute('data-state', s); };
    const setDot = (idx, stroke, fill = '#151517') => {
      const d = document.getElementById(`tw-dot-${idx}`);
      if (d) { d.setAttribute('stroke', stroke); d.setAttribute('fill', fill); }
    };

    [nCoord, nWorker, nVer, nVault].forEach((n) => setState(n, 'idle'));
    [0, 1, 2, 3].forEach((i) => setDot(i, '#6E6E73', '#151517'));
    [arc1, arc2, arc3, arcSlash, arcRec, tokenG].forEach((el) => { if (el && g) g.set(el, { opacity: 0 }); });
    progFills.forEach((f) => { if (g) g.set(f, { scaleX: 0 }); });

    const cls = data.class || 'T4';
    const prod = data.producer || 'producer-1';
    const ver = data.verifier || 'verifier-1';
    const bond = data.bond_credits ?? 11;
    const sabotaged = Boolean(data.sabotaged);
    const rec = data.recovery_attempt;
    const checkName = (MISSION_META[cls] || {}).check || cls;

    if (workerName) workerName.textContent = prod;
    if (workerSub) workerSub.textContent = `${bond} cr Bond Lock`;
    if (vaultName) vaultName.textContent = '3-Owner Receipt';
    if (pCoord) pCoord.textContent = 'Lease Signed';
    if (pWorker) pWorker.textContent = 'Locking Bond…';
    if (pVer) pVer.textContent = 'Armed';
    if (pVault) pVault.textContent = 'Listening';

    if (reducedMotion.matches || !g) {
      if (!sabotaged) {
        [nCoord, nWorker, nVer, nVault].forEach((n) => setState(n, 'pass'));
        if (badge) { badge.className = 'badge ok'; badge.textContent = 'TEAMWORK SETTLED'; }
        if (caption) caption.textContent = `Settled: ${prod} paid ${data.value_credits || 14} cr, ${bond} cr bond returned, and receipt sealed.`;
      } else {
        setState(nCoord, 'pass'); setState(nWorker, 'pass'); setState(nVer, 'pass'); setState(nVault, 'recovered');
        if (badge) { badge.className = 'badge warn'; badge.textContent = 'SLASHED + RECOVERED'; }
        if (caption) caption.textContent = `Sabotage caught: ${prod} slashed (${bond} cr -> pool:insurance); ${rec?.producer || 'producer-2'} recovered attempt=2.`;
      }
      return;
    }

    if (pauseBtn) { pauseBtn.disabled = false; pauseBtn.textContent = 'Pause'; }

    const tl = g.timeline({
      onComplete: () => {
        if (pauseBtn) { pauseBtn.disabled = true; pauseBtn.textContent = 'Pause'; }
      },
    });
    tl.timeScale(twTimeScale);
    twTimeline = tl;

    // PHASE 1: Discovery & 80% Bond Lock
    tl.call(() => {
      setProgressStep(0, 'active');
      setState(nCoord, 'active'); setDot(0, '#2E6FD8', '#142038');
      if (badge) { badge.className = 'badge accent'; badge.textContent = `STEP 1 · ${cls} LEASE`; }
      if (stepTag) { stepTag.className = 'chip accent'; stepTag.textContent = '1 / 4'; }
      swapCaption(caption, `Coordinator (Owner A) verifies 3 independent owners and issues a signed ${cls} lease to ${prod}.`);
    });
    if (progFills[0]) tl.to(progFills[0], { scaleX: 1, duration: 1.05, ease: 'none' }, '<');
    addArcStep(tl, arc1, tokenG, tokenBg, tokenTxt, { label: `LEASE · ${bond} cr BOND`, fill: '#2E6FD8', duration: 1.05, hold: 0.35 });

    // PHASE 2: Worker Locks Bond & Delivers Signed Output
    tl.call(() => {
      setProgressStep(1, 'active');
      setState(nCoord, 'pass'); setDot(0, '#699F8D', '#12211C');
      setState(nWorker, 'active'); setDot(1, '#2E6FD8', '#142038');
      if (pWorker) pWorker.textContent = `Bond Locked (${bond} cr)`;
      if (badge) { badge.className = 'badge accent'; badge.textContent = 'STEP 2 · BOND LOCKED'; }
      if (stepTag) { stepTag.className = 'chip accent'; stepTag.textContent = '2 / 4'; }
      swapCaption(caption, `${prod} locks ${bond} cr (80% worker bond) and submits its signed ${cls} output to independent verifier ${ver}.`);
    });
    if (progFills[1]) tl.to(progFills[1], { scaleX: 1, duration: 1.1, ease: 'none' }, '<');
    addArcStep(tl, arc2, tokenG, tokenBg, tokenTxt, {
      label: sabotaged ? 'TAMPERED OUTPUT' : 'SIGNED DELIVERY',
      fill: sabotaged ? '#D49A4E' : '#2E6FD8',
      duration: 1.1,
      hold: 0.35,
    });

    // PHASE 3: Deterministic Verification Hold
    tl.call(() => {
      setProgressStep(2, 'active');
      setState(nVer, 'active'); setDot(2, '#2E6FD8', '#142038');
      if (pVer) pVer.textContent = `Running ${checkName}`;
      if (badge) { badge.className = 'badge accent'; badge.textContent = 'STEP 3 · VERIFYING'; }
      if (stepTag) { stepTag.className = 'chip accent'; stepTag.textContent = '3 / 4'; }
      swapCaption(caption, `${ver} (Owner C) executes deterministic verifier ${checkName} locally — zero LLM judgment, zero key custody.`);
    });
    if (progFills[2]) tl.to(progFills[2], { scaleX: 1, duration: 1.0, ease: 'none' }, '<');
    tl.to(nVer, { scale: 1.025, duration: 0.45, yoyo: true, repeat: 1, ease: 'power2.inOut' }, '<');

    if (!sabotaged) {
      tl.call(() => {
        setProgressStep(3, 'done');
        setState(nWorker, 'pass'); setDot(1, '#699F8D', '#12211C');
        setState(nVer, 'pass'); setDot(2, '#699F8D', '#12211C');
        if (pVer) pVer.textContent = 'PASS (Deterministic)';
        if (badge) { badge.className = 'badge ok'; badge.textContent = 'STEP 4 · SETTLING'; }
        if (stepTag) { stepTag.className = 'chip ok'; stepTag.textContent = '4 / 4'; }
        swapCaption(caption, `Deterministic check passed! Countersigning 3-owner receipt into RFC 9162 log and returning ${prod}'s ${bond} cr bond.`);
      });
      if (progFills[3]) tl.to(progFills[3], { scaleX: 1, duration: 1.05, ease: 'none' }, '<');
      addArcStep(tl, arc3, tokenG, tokenBg, tokenTxt, { label: 'PASS · 3-OWNER SIG', fill: '#699F8D', duration: 1.05, hold: 0.35 });
      tl.call(() => {
        setState(nVault, 'pass'); setDot(3, '#699F8D', '#12211C');
        if (pWorker) pWorker.textContent = `Bond Returned (${bond} cr)`;
        if (pVault) pVault.textContent = data.receipt_id ? `${data.receipt_id}` : 'Settled · sum=0';
        if (badge) { badge.className = 'badge ok'; badge.textContent = 'TEAMWORK SETTLED'; }
        if (stepTag) { stepTag.className = 'chip ok'; stepTag.textContent = 'Complete ✓'; }
        swapCaption(caption, `Complete: ${prod} paid ${data.value_credits || 14} cr, ${bond} cr bond returned, and receipt committed to RFC 9162 log.`);
      });
      return;
    }

    // Sabotage -> Slash -> Failover
    tl.call(() => {
      setProgressStep(2, 'fail');
      setState(nVer, 'slashed'); setDot(2, '#DC6860', '#241414');
      setState(nWorker, 'slashed'); setDot(1, '#DC6860', '#241414');
      if (pVer) pVer.textContent = `CAUGHT (${(data.reason_codes || ['claim_missing'])[0]})`;
      if (pWorker) pWorker.textContent = `SLASHED -${bond} cr`;
      if (badge) { badge.className = 'badge bad'; badge.textContent = 'SABOTAGE CAUGHT'; }
      if (stepTag) { stepTag.className = 'chip bad'; stepTag.textContent = 'Slashing Bond'; }
      swapCaption(caption, `Sabotage caught by ${ver}! Slashing ${bond} cr bond strictly into pool:insurance (SQLite CHECK blocks paying requester).`);
    });
    addArcStep(tl, arcSlash, tokenG, tokenBg, tokenTxt, { label: `SLASH ${bond} cr -> pool:insurance`, fill: '#DC6860', duration: 1.15, hold: 0.45 });

    tl.call(() => {
      setState(nVault, 'slashed'); setDot(3, '#DC6860', '#241414');
      if (vaultName) vaultName.textContent = 'pool:insurance';
      if (pVault) pVault.textContent = `+${bond} cr Slashed`;
    });

    if (rec) {
      const altProd = rec.producer || 'producer-2';
      tl.call(() => {
        setProgressStep(3, 'active');
        if (workerName) workerName.textContent = `${altProd} (Alt)`;
        if (badge) { badge.className = 'badge warn'; badge.textContent = 'STEP 4 · AUTO-FAILOVER'; }
        if (stepTag) { stepTag.className = 'chip warn'; stepTag.textContent = 'attempt=2'; }
        swapCaption(caption, `Coordinator bumps epoch=2 and automatically promotes backup ${altProd} (Owner D) for attempt=2.`);
      }, null, '+=0.35');

      if (progFills[3]) tl.to(progFills[3], { scaleX: 1, duration: 2.3, ease: 'none' }, '<');
      addArcStep(tl, arcRec, tokenG, tokenBg, tokenTxt, { label: `FAILOVER -> ${altProd}`, fill: '#D49A4E', duration: 0.9, hold: 0.2 });

      tl.call(() => {
        setState(nWorker, 'recovered'); setDot(1, '#D49A4E', '#241C11');
        if (pWorker) pWorker.textContent = `${altProd} Delivering…`;
      });
      addArcStep(tl, arc2, tokenG, tokenBg, tokenTxt, { label: 'CLEAN RE-DELIVERY', fill: '#699F8D', duration: 0.85, hold: 0.2 });

      tl.call(() => {
        setState(nVer, 'pass'); setDot(2, '#699F8D', '#12211C');
        if (pVer) pVer.textContent = 'att=2 PASS ✓';
      });
      addArcStep(tl, arc3, tokenG, tokenBg, tokenTxt, { label: 'RECOVERED RECEIPT', fill: '#699F8D', duration: 0.85, hold: 0.25 });

      tl.call(() => {
        setProgressStep(3, 'done');
        setState(nWorker, 'pass'); setDot(1, '#699F8D', '#12211C');
        setState(nVault, 'recovered'); setDot(3, '#D49A4E', '#241C11');
        if (pWorker) pWorker.textContent = 'Recovered PASS ✓';
        if (pVault) pVault.textContent = `pool +${bond} · att=2 PASS`;
        if (badge) { badge.className = 'badge warn'; badge.textContent = 'SLASHED + RECOVERED'; }
        if (stepTag) { stepTag.className = 'chip ok'; stepTag.textContent = 'Recovered ✓'; }
        swapCaption(caption, `Complete: ${prod} slashed (${bond} cr -> pool:insurance), and independent alternate ${altProd} settled attempt=2 cleanly.`);
      });
    }
  }

  // ---- 2. Live Attack Defense Shield Pipeline (GSAP 3 Timeline) ----
  const ATTACK_GATE_MAP = {
    impersonation_replay: { gate: 1, title: 'I1 · Nonce Replay', pkt: 'REPLAYED SIG', fallbackCode: 'replay_detected' },
    impersonation_handle: { gate: 2, title: 'I3 · Handle Hijack', pkt: 'ROGUE HANDLE', fallbackCode: 'handle_taken' },
    impersonation_rotation: { gate: 2, title: 'I5 · Forged Rotation', pkt: 'FORGED ROTATION', fallbackCode: 'rotation_not_countersigned' },
    foreign_a2a: { gate: 2, title: 'I6 · Foreign $1 Bot', pkt: 'FOREIGN A2A', fallbackCode: 'unverified_card' },
    fake_reviews: { gate: 3, title: 'R1/R4 · 25 Fake Reviews', pkt: '25x 5★ SPAM', fallbackCode: 'weight=0.0' },
    bad_work_t4: { gate: 3, title: 'W5 · Backdoored Skill', pkt: 'BAD AST AUDIT', fallbackCode: 'claim_missing' },
    prompt_injection: { gate: 4, title: 'H04 · Prompt Exfil', pkt: 'POST evil.example', fallbackCode: 'scope_not_held' },
  };

  function playAttackDefenseAnimation(kind, result = {}) {
    return new Promise((resolve) => {
      const stage = document.getElementById('attack-defense-stage');
      if (!stage) { resolve(); return; }
      if (defTimeline) { defTimeline.kill(); defTimeline = null; }

      const g = window.gsap;
      const badge = document.getElementById('def-status-badge');
      const caption = document.getElementById('def-caption-text');
      const reasonPill = document.getElementById('def-reason-pill');
      const srcTitle = document.getElementById('def-src-title');
      const srcStamp = document.getElementById('def-src-stamp');
      const coreStamp = document.getElementById('def-core-stamp');
      const beam = document.getElementById('def-beam');
      const token = document.getElementById('def-token');
      const tokenTxt = document.getElementById('def-token-txt');
      const shock = document.getElementById('def-shockwave');
      const pauseBtn = document.getElementById('def-pause-btn');

      const meta = ATTACK_GATE_MAP[kind] || { gate: 1, title: kind, pkt: 'ATTACK', fallbackCode: 'rejected' };
      const code = result.reason_code || meta.fallbackCode;
      const gateX = [80, 240, 400, 560, 720];

      for (let i = 1; i <= 4; i++) {
        const gt = document.getElementById(`def-gate-${i}`);
        const st = document.getElementById(`def-stamp-${i}`);
        const dt = document.getElementById(`def-dot-${i}`);
        if (gt) gt.setAttribute('data-state', 'idle');
        if (st) st.textContent = 'Armed';
        if (dt) { dt.setAttribute('stroke', '#6E6E73'); dt.setAttribute('fill', '#151517'); }
      }
      if (srcTitle) srcTitle.textContent = meta.title;
      if (srcStamp) srcStamp.textContent = 'Firing payload…';
      if (tokenTxt) tokenTxt.textContent = meta.pkt;
      if (badge) { badge.className = 'badge warn'; badge.textContent = `INTERCEPTING · ${meta.title}`; }
      if (reasonPill) { reasonPill.className = 'chip warn'; reasonPill.textContent = 'Inspecting…'; }
      swapCaption(caption, `Inbound ${meta.title} enters the single RFC 9421 verification pipeline…`);

      if (reducedMotion.matches || !g) {
        for (let i = 1; i < meta.gate; i++) {
          document.getElementById(`def-gate-${i}`)?.setAttribute('data-state', 'passed');
          const st = document.getElementById(`def-stamp-${i}`);
          if (st) st.textContent = 'Passed →';
        }
        document.getElementById(`def-gate-${meta.gate}`)?.setAttribute('data-state', 'blocked');
        const bs = document.getElementById(`def-stamp-${meta.gate}`);
        if (bs) bs.textContent = `BLOCKED · ${code}`;
        if (srcStamp) srcStamp.textContent = 'Deflected ✕';
        if (badge) { badge.className = 'badge ok'; badge.textContent = `BLOCKED · ${code}`; }
        if (reasonPill) { reasonPill.className = 'chip ok'; reasonPill.textContent = String(code); }
        if (caption) caption.textContent = `${meta.title} stopped at Gate ${meta.gate} (${code}). ${result.detail || ''}`;
        resolve();
        return;
      }

      if (pauseBtn) { pauseBtn.disabled = false; pauseBtn.textContent = 'Pause'; }
      g.set(beam, { attr: { x2: 80 }, opacity: 0.9 });
      g.set(token, { attr: { transform: 'translate(80, 22)' }, opacity: 0 });
      g.set(shock, { attr: { cx: gateX[meta.gate], r: 8 }, opacity: 0 });

      const tl = g.timeline({
        onComplete: () => {
          if (pauseBtn) { pauseBtn.disabled = true; pauseBtn.textContent = 'Pause'; }
          resolve();
        },
      });
      tl.timeScale(defTimeScale);
      defTimeline = tl;

      tl.to(token, { opacity: 1, duration: 0.22, ease: 'power2.out' });

      for (let i = 1; i <= meta.gate; i++) {
        const fromX = gateX[i - 1];
        const toX = gateX[i];
        const isBlock = i === meta.gate;
        const hopProxy = { x: fromX };
        const hopDur = isBlock ? 0.78 : 0.62;

        tl.to(hopProxy, {
          x: toX,
          duration: hopDur,
          ease: isBlock ? 'power2.inOut' : 'power1.inOut',
          onUpdate: () => {
            token.setAttribute('transform', `translate(${hopProxy.x.toFixed(1)}, 22)`);
            beam.setAttribute('x2', hopProxy.x.toFixed(1));
          },
        });

        if (!isBlock) {
          tl.call(() => {
            document.getElementById(`def-gate-${i}`)?.setAttribute('data-state', 'passed');
            const st = document.getElementById(`def-stamp-${i}`);
            if (st) st.textContent = 'Passed →';
            const dt = document.getElementById(`def-dot-${i}`);
            if (dt) { dt.setAttribute('stroke', '#2E6FD8'); dt.setAttribute('fill', '#142038'); }
          });
        } else {
          tl.call(() => {
            document.getElementById(`def-gate-${i}`)?.setAttribute('data-state', 'blocked');
            const st = document.getElementById(`def-stamp-${i}`);
            if (st) st.textContent = `BLOCKED · ${code}`;
            const dt = document.getElementById(`def-dot-${i}`);
            if (dt) { dt.setAttribute('stroke', '#DC6860'); dt.setAttribute('fill', '#241414'); }
            if (srcStamp) srcStamp.textContent = 'Deflected ✕';
            if (coreStamp) coreStamp.textContent = 'Protected · 0 Breaches';
            if (badge) { badge.className = 'badge ok'; badge.textContent = `BLOCKED · ${code}`; }
            if (reasonPill) { reasonPill.className = 'chip ok'; reasonPill.textContent = String(code); }
            swapCaption(caption, `${meta.title} intercepted at Gate ${meta.gate} with reason_code=${code}. ${result.detail || 'Zero trust or ledger impact.'}`);
          });

          const deflectProxy = { t: 0 };
          tl.fromTo(
            shock,
            { attr: { r: 8 }, opacity: 0.85 },
            { attr: { r: 34 }, opacity: 0, duration: 0.72, ease: 'power3.out' }
          );
          tl.to(deflectProxy, {
            t: 1,
            duration: 0.62,
            ease: 'power2.out',
            onUpdate: () => {
              const dx = toX - deflectProxy.t * 28;
              const dy = 22 + deflectProxy.t * 42;
              token.setAttribute('transform', `translate(${dx.toFixed(1)}, ${dy.toFixed(1)})`);
              token.setAttribute('opacity', String(Math.max(0, 1 - deflectProxy.t * 1.15).toFixed(2)));
            },
          }, '<');
          tl.to(beam, { opacity: 0.25, duration: 0.45 }, '<+0.15');
        }
      }
    });
  }

  async function refreshSecurityTelemetryRow() {
    const tbody = document.getElementById('security-events-body');
    const [{ data: st }, { data: ver }] = await Promise.all([
      apiJson('/console/state'),
      apiJson('/console/verify'),
    ]);
    if (ver) updateHeaderBadges(ver);
    if (!st || !st.ok) return;
    const plEl = document.getElementById('kpi-pool-balance');
    if (plEl) plEl.textContent = `${st.pool_insurance || 0} cr`;
    const agEl = document.getElementById('kpi-agents-count');
    const verifiedAgents = (st.agents || []).filter((a) => a.origin === 'local');
    if (agEl) agEl.textContent = String(verifiedAgents.length);
    if (tbody) {
      const rows = (st.security || []).map((ev) => {
        const isBad = String(ev.kind).includes('rejected') || String(ev.kind).includes('refused') || String(ev.kind).includes('cancelled');
        return h('tr', {}, [
          h('td', { class: 'mono', text: String(ev.seq) }),
          h('td', {}, [h('span', { class: `badge ${isBad ? 'bad' : 'warn'}`, text: ev.kind })]),
          h('td', { class: 'mono', text: String(ev.actor || '').slice(0, 14) }),
          h('td', { class: 'payload-cell' }, [h('code', { text: String(ev.payload || '') })]),
        ]);
      });
      tbody.replaceChildren(...rows);
    }
  }

  // ---- 3. Human Control GSAP Animations (20-Step Lease Cutoff + SHA-256 Chain) ----
  function playStopConveyorAnimation(data) {
    return new Promise((resolve) => {
      const conveyor = document.getElementById('stop-conveyor');
      if (!conveyor) { resolve(); return; }
      if (stopTimeline) { stopTimeline.kill(); stopTimeline = null; }

      const g = window.gsap;
      const barrier = document.getElementById('gw-barrier');
      const statusEl = document.getElementById('stop-conveyor-status');
      const bondPill = document.getElementById('stop-bond-pill');
      const cells = Array.from(conveyor.querySelectorAll('.step-cell'));
      const afterCount = data.executed_after_stop ?? 0;
      const codes = (data.refusal_codes || ['lease_revoked', 'stale_epoch']).join(', ');

      cells.forEach((c) => c.setAttribute('data-step-state', 'idle'));
      if (barrier) { barrier.setAttribute('data-revoked', 'false'); barrier.textContent = 'GATE · ep=1'; }
      if (bondPill) { bondPill.className = 'chip accent'; bondPill.textContent = 'Bond Locked (11 cr)'; }
      if (statusEl) statusEl.textContent = 'Step 1 of 20 executing under valid lease (epoch=1)…';

      if (reducedMotion.matches || !g) {
        if (cells[0]) cells[0].setAttribute('data-step-state', 'exec');
        if (barrier) { barrier.setAttribute('data-revoked', 'true'); barrier.textContent = 'REVOKED · ep=2'; }
        cells.slice(1).forEach((c) => c.setAttribute('data-step-state', 'refused'));
        if (statusEl) statusEl.textContent = `Gateway enforced stop: ${data.executed_before_stop ?? 1} executed · ${afterCount}/19 after (${codes}).`;
        if (bondPill) { bondPill.className = 'chip ok'; bondPill.textContent = 'Bond Returned Intact ✓'; }
        resolve();
        return;
      }

      const tl = g.timeline({ onComplete: resolve });
      stopTimeline = tl;

      tl.call(() => {
        if (cells[0]) cells[0].setAttribute('data-step-state', 'exec');
      }, null, '+=0.35');
      if (cells[0]) tl.fromTo(cells[0], { scale: 0.92 }, { scale: 1.08, duration: 0.28, yoyo: true, repeat: 1, ease: 'power2.out' });

      tl.call(() => {
        if (barrier) { barrier.setAttribute('data-revoked', 'true'); barrier.textContent = 'REVOKED · ep=2'; }
        if (statusEl) statusEl.textContent = 'Human Stop fired — lease revoked & epoch bumped 1 -> 2. Blocking steps 2–20…';
      }, null, '+=0.35');
      if (barrier) {
        tl.fromTo(barrier, { scaleY: 0.82 }, { scaleY: 1.06, duration: 0.32, ease: 'back.out(2)' })
          .to(barrier, { scaleY: 1, duration: 0.2, ease: 'power2.out' });
      }

      const blockedCells = cells.slice(1);
      blockedCells.forEach((cell, idx) => {
        tl.call(() => {
          cell.setAttribute('data-step-state', 'refused');
        }, null, idx === 0 ? '+=0.15' : '+=0.065');
      });

      tl.call(() => {
        if (statusEl) statusEl.textContent = `Gateway enforced stop: ${data.executed_before_stop ?? 1} executed before stop · ${afterCount}/19 after (${codes}).`;
        if (bondPill) { bondPill.className = 'chip ok'; bondPill.textContent = 'Bond Returned Intact ✓'; }
      }, null, '+=0.15');
      if (bondPill) tl.fromTo(bondPill, { scale: 0.94 }, { scale: 1.05, duration: 0.25, yoyo: true, repeat: 1, ease: 'power2.out' });
    });
  }

  function playChainAnimation(mode, verifyData = {}) {
    return new Promise((resolve) => {
      const strip = document.getElementById('chain-strip');
      if (!strip) { resolve(); return; }
      if (chainTimeline) { chainTimeline.kill(); chainTimeline = null; }

      const g = window.gsap;
      const blocks = Array.from(strip.querySelectorAll('.chain-block'));
      const statusEl = document.getElementById('chain-stage-status');
      const rootBadge = document.getElementById('chain-root-badge');
      const seal = document.getElementById('witness-seal-pill');
      const stepChain = document.getElementById('step-chain-status');
      const stepCosign = document.getElementById('step-cosign-status');

      if (verifyData.tree_size && blocks[5]) {
        blocks[5].replaceChildren(h('strong', { text: `#${verifyData.tree_size}` }), 'head');
      }

      if (mode === 'tamper') {
        const badSeq = Number(verifyData.first_bad_seq || 16);
        const headSeq = Math.max(Number(verifyData.tree_size || badSeq + 3), badSeq + 3);
        const preSeq = Math.max(2, Math.floor(badSeq / 2));
        const post1 = Math.min(headSeq - 2, badSeq + Math.max(1, Math.floor((headSeq - badSeq) / 3)));
        const post2 = Math.min(headSeq - 1, badSeq + Math.max(2, Math.floor(((headSeq - badSeq) * 2) / 3)));
        const labels = [
          ['#1', 'genesis'],
          [`#${preSeq}`, 'verified'],
          [`#${badSeq}`, 'TAMPERED'],
          [`#${post1}`, 'broken'],
          [`#${post2}`, 'broken'],
          [`#${headSeq}`, 'broken'],
        ];
        const applyBlock = (i) => {
          if (labels[i]) blocks[i].replaceChildren(h('strong', { text: labels[i][0] }), labels[i][1]);
          blocks[i].setAttribute('data-chain-state', i < 2 ? 'verified' : (i === 2 ? 'tampered' : 'broken'));
        };
        if (reducedMotion.matches || !g) {
          blocks.forEach((_, i) => applyBlock(i));
          if (statusEl) statusEl.textContent = `SHA-256 chain fracture pinpointed at exact edited row seq=${badSeq}!`;
          if (rootBadge) { rootBadge.className = 'chip bad'; rootBadge.textContent = `TAMPER AT seq=${badSeq}`; }
          if (stepChain) { stepChain.className = 'bad'; stepChain.textContent = '3 · SHA-256 Chain Tampered'; }
          resolve();
          return;
        }
        const tl = g.timeline({ onComplete: resolve });
        chainTimeline = tl;
        blocks.forEach((blk, i) => {
          tl.call(() => applyBlock(i), null, i * 0.09);
          if (i === 2) {
            tl.fromTo(
              blk,
              { y: 0, rotation: 0, scale: 0.96 },
              { y: -5, rotation: -2, scale: 1.04, duration: 0.32, ease: 'back.out(1.8)' },
              i * 0.09
            ).to(blk, { scale: 1, duration: 0.2, ease: 'power2.out' });
          }
        });
        tl.call(() => {
          if (statusEl) statusEl.textContent = `SHA-256 chain fracture pinpointed at exact edited row seq=${badSeq}!`;
          if (rootBadge) { rootBadge.className = 'chip bad'; rootBadge.textContent = `TAMPER AT seq=${badSeq}`; }
          if (stepChain) { stepChain.className = 'bad'; stepChain.textContent = '3 · SHA-256 Chain Tampered'; }
        });
        return;
      }

      if (mode === 'cosign') {
        const finishCosign = () => {
          if (seal) { seal.setAttribute('data-sealed', 'true'); seal.textContent = 'Witness Cosigned ✓'; }
          if (statusEl) statusEl.textContent = `Independent judge witness cosigned Merkle root (tree_size=${verifyData.tree_size || '?'}) · Offline verify VALID.`;
          if (rootBadge) { rootBadge.className = 'chip ok'; rootBadge.textContent = 'COSIGNED VALID'; }
          if (stepCosign) { stepCosign.className = 'done'; stepCosign.textContent = '4 · Witness Cosigned'; }
        };
        if (reducedMotion.matches || !g) {
          blocks.forEach((b, i) => b.setAttribute('data-chain-state', i === blocks.length - 1 ? 'cosigned' : 'verified'));
          finishCosign();
          resolve();
          return;
        }
        const tl = g.timeline({ onComplete: resolve });
        chainTimeline = tl;
        blocks.forEach((blk, i) => {
          tl.call(() => blk.setAttribute('data-chain-state', i === blocks.length - 1 ? 'cosigned' : 'verified'), null, i === 0 ? 0 : '+=0.11');
          tl.fromTo(blk, { y: 0 }, { y: -3, duration: 0.18, yoyo: true, repeat: 1, ease: 'power2.out' }, '<');
        });
        tl.call(finishCosign);
        if (seal) tl.fromTo(seal, { scale: 0.92 }, { scale: 1.07, duration: 0.3, ease: 'back.out(1.8)' }).to(seal, { scale: 1, duration: 0.2 });
        return;
      }

      if (verifyData.ok === false) {
        playChainAnimation('tamper', verifyData).then(resolve);
        return;
      }
      if (reducedMotion.matches || !g) {
        blocks.forEach((b) => b.setAttribute('data-chain-state', 'verified'));
        if (statusEl) statusEl.textContent = `SHA-256 hash chain verified across ${verifyData.tree_size || '?'} signed events.`;
        if (rootBadge) { rootBadge.className = 'chip ok'; rootBadge.textContent = 'CHAIN VALID'; }
        resolve();
        return;
      }
      const tl = g.timeline({ onComplete: resolve });
      chainTimeline = tl;
      blocks.forEach((blk, i) => {
        tl.call(() => blk.setAttribute('data-chain-state', 'verified'), null, i === 0 ? 0 : '+=0.11');
        tl.fromTo(blk, { y: 0 }, { y: -3, duration: 0.18, yoyo: true, repeat: 1, ease: 'power2.out' }, '<');
      });
      tl.call(() => {
        if (statusEl) statusEl.textContent = `SHA-256 hash chain verified across ${verifyData.tree_size || '?'} signed events (0 mutations).`;
        if (rootBadge) { rootBadge.className = 'chip ok'; rootBadge.textContent = 'CHAIN VALID'; }
      });
    });
  }

  function initAnimatedStages() {
    const prevHonest = document.getElementById('tw-preview-honest');
    if (prevHonest) {
      prevHonest.addEventListener('click', () => {
        playTeamworkAnimation({ class: 'T4', producer: 'producer-1', verifier: 'verifier-1', bond_credits: 11, value_credits: 14, sabotaged: false });
      });
    }
    const prevSlash = document.getElementById('tw-preview-slash');
    if (prevSlash) {
      prevSlash.addEventListener('click', () => {
        playTeamworkAnimation({
          class: 'T4',
          producer: 'producer-1',
          verifier: 'verifier-1',
          bond_credits: 11,
          value_credits: 14,
          sabotaged: true,
          reason_codes: ['claim_missing'],
          recovery_attempt: { producer: 'producer-2', verdict: 'pass' },
        });
      });
    }
    const twPause = document.getElementById('tw-pause-btn');
    if (twPause) {
      twPause.addEventListener('click', () => {
        if (!twTimeline) return;
        const paused = twTimeline.paused();
        twTimeline.paused(!paused);
        twPause.textContent = paused ? 'Pause' : 'Resume';
      });
    }
    const twSlow = document.getElementById('tw-slow-btn');
    if (twSlow) {
      twSlow.addEventListener('click', () => {
        twTimeScale = twTimeScale === 1 ? 0.5 : 1;
        twSlow.setAttribute('aria-pressed', String(twTimeScale === 0.5));
        twSlow.className = twTimeScale === 0.5 ? 'btn sm primary' : 'btn sm';
        if (twTimeline) twTimeline.timeScale(twTimeScale);
      });
    }

    const sweepBtn = document.getElementById('def-sweep-btn');
    if (sweepBtn) {
      sweepBtn.addEventListener('click', async () => {
        sweepBtn.disabled = true;
        try {
          await playAttackDefenseAnimation('impersonation_replay', { reason_code: 'replay_detected', detail: 'Atomic (kid, nonce) ledger rejected duplicate request.' });
          await playAttackDefenseAnimation('impersonation_handle', { reason_code: 'handle_taken', detail: 'Pinned handle key history rejected rogue owner.' });
          await playAttackDefenseAnimation('prompt_injection', { reason_code: 'scope_not_held', detail: 'Gateway blocked undeclared tool.http.post:evil.example.' });
        } finally {
          sweepBtn.disabled = false;
        }
      });
    }
    const defPause = document.getElementById('def-pause-btn');
    if (defPause) {
      defPause.addEventListener('click', () => {
        if (!defTimeline) return;
        const paused = defTimeline.paused();
        defTimeline.paused(!paused);
        defPause.textContent = paused ? 'Pause' : 'Resume';
      });
    }
    const defSlow = document.getElementById('def-slow-btn');
    if (defSlow) {
      defSlow.addEventListener('click', () => {
        defTimeScale = defTimeScale === 1 ? 0.5 : 1;
        defSlow.setAttribute('aria-pressed', String(defTimeScale === 0.5));
        defSlow.className = defTimeScale === 0.5 ? 'btn sm primary' : 'btn sm';
        if (defTimeline) defTimeline.timeScale(defTimeScale);
      });
    }

    const holdBtn = document.getElementById('hold-stop-trigger');
    const holdLabel = document.getElementById('hold-stop-label');
    if (holdBtn) {
      let holdTimer = null;
      const startHold = () => {
        if (holdBtn.disabled || holdTimer) return;
        holdBtn.classList.add('holding');
        if (holdLabel) holdLabel.textContent = 'Holding… Keep Pressed';
        holdTimer = setTimeout(() => {
          holdTimer = null;
          holdBtn.classList.remove('holding');
          if (holdLabel) holdLabel.textContent = 'Kill Fired!';
          document.getElementById('ctrl-stop-btn')?.click();
          setTimeout(() => { if (holdLabel) holdLabel.textContent = 'Hold 1.2s to Kill Lease'; }, 1400);
        }, 1200);
      };
      const cancelHold = () => {
        if (holdTimer) {
          clearTimeout(holdTimer);
          holdTimer = null;
          holdBtn.classList.remove('holding');
          if (holdLabel) holdLabel.textContent = 'Hold 1.2s to Kill Lease';
        }
      };
      holdBtn.addEventListener('pointerdown', startHold);
      holdBtn.addEventListener('pointerup', cancelHold);
      holdBtn.addEventListener('pointerleave', cancelHold);
      holdBtn.addEventListener('pointercancel', cancelHold);
      holdBtn.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          document.getElementById('ctrl-stop-btn')?.click();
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
        const prevLabel = runTaskBtn.textContent;
        runTaskBtn.textContent = 'Dispatching…';
        const taskClass = document.getElementById('task-class-select')?.value || 'T4';
        const taskValue = Number(document.getElementById('task-value-select')?.value || 14);
        const sabotage = Boolean(document.getElementById('task-sabotage-toggle')?.checked);
        try {
          const { status, data } = await apiJson('/api/playground/run-task', {
            method: 'POST',
            body: JSON.stringify({ class: taskClass, value: taskValue, sabotage }),
          });
          if (status === 200 && data.ok) {
            playTeamworkAnimation(data);
            playMissionTheater(data);
            await refreshLiveNetworkState();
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
          runTaskBtn.textContent = prevLabel;
          runTaskBtn.disabled = false;
        }
      });
    }

    document.querySelectorAll('[data-attack-kind]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const kind = btn.getAttribute('data-attack-kind');
        const isInline = btn.getAttribute('data-inline-attack') === 'true';
        btn.disabled = true;
        try {
          const { data } = await apiJson('/api/playground/attack', { method: 'POST', body: JSON.stringify({ kind }) });
          const bannerObj = {
            tone: data.blocked ? 'ok' : 'bad',
            badge: data.blocked ? `BLOCKED · ${data.reason_code || 'ok'}` : 'BREACH',
            title: data.attack || kind,
            summary: data.detail || '',
            payload: data,
          };
          if (document.getElementById('attack-defense-stage')) {
            showBanner(bannerObj);
            await playAttackDefenseAnimation(kind, data);
            await refreshSecurityTelemetryRow();
          } else if (isInline && document.getElementById('social-feed-list')) {
            showBanner(bannerObj);
            await refreshLiveNetworkState();
          } else {
            persistAndReload(bannerObj);
          }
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
          await playStopConveyorAnimation(data);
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
          await playChainAnimation('tamper', { ...v.data, first_bad_seq: data.first_bad_seq });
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
            await playChainAnimation('cosign', v.data);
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
          badge: data.seeded ? 'BASELINE RECEIPT' : 'RFC 9162 PROOF',
          title: `Merkle Inclusion Proof · ${rid}`,
          summary: data.seeded
            ? (pb.note || 'Seeded bootstrap baseline receipt.')
            : `Log seq=${pb.seq}, tree_size=${treeSize}, audit_path steps=${proofSteps}.`,
          payload: pb,
        });
        openReceiptCertificate(rid, data);
      });
    });
  }

  window.verifyChainLive = async function verifyChainLive() {
    const { data } = await apiJson('/console/verify');
    updateHeaderBadges(data);
    await playChainAnimation('verify', data);
  };

  document.addEventListener('DOMContentLoaded', () => {
    const dismissBtn = document.getElementById('live-result-dismiss');
    if (dismissBtn) {
      dismissBtn.addEventListener('click', () => {
        const banner = document.getElementById('live-result-banner');
        if (banner) banner.className = 'result-banner';
        try { sessionStorage.removeItem(BANNER_KEY); } catch (_e) {}
      });
    }
    try {
      const saved = sessionStorage.getItem(BANNER_KEY);
      if (saved) {
        sessionStorage.removeItem(BANNER_KEY);
        showBanner(JSON.parse(saved));
      }
    } catch (_e) {}

    syncNavThumb(true);
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => syncNavThumb(true));
    }
    window.addEventListener('resize', () => syncNavThumb(false), { passive: true });
    initZetrisVisualPolish();
    initEnterpriseControls();
    initRegisterDialog();
    initAnimatedStages();
    initPlaygroundActions();

    const stateEl = document.getElementById('initial-console-state');
    if (stateEl) {
      try {
        currentState = JSON.parse(stateEl.textContent || '{}');
        renderNetworkGraph(currentState, 'trust-network-svg');
        renderSocialFeed(currentState);
        renderAgentMarketplace(currentState);
        renderLeaderboard(currentState);
      } catch (_e) {}
    }

    const econEl = document.getElementById('initial-economics-data');
    if (econEl) {
      try { renderEconomicsChart(JSON.parse(econEl.textContent || '{}')); } catch (_e) {}
    }
  });
})();
