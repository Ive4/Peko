import {
  DEFAULT_EXTENSION_ID,
  buildInstallCommand,
  classifyNativeError,
  extractHostFromUrl,
  formatBytes,
  formatDelay,
} from '../shared/domain.js';
import { icon, renderPekoMascot, renderPekoWordmark } from '../shared/brand.js';
import { resolveLanguage, t } from '../shared/i18n.js';

const state = {
  loading: true,
  busy: false,
  testingGroup: null,
  activeTab: 'site', // 'site' | 'proxies' | 'rules'
  scope: 'domain-suffix', // 'domain-suffix' | 'domain' | 'ip-cidr'
  policyQuery: '',
  ruleQuery: '',
  showAddRule: false,
  newRuleType: 'domain-suffix',
  newRulePayload: '',
  newRulePolicy: 'DIRECT',
  expandedSubHosts: null, // auto-set on first load if > 0
  expandedConnections: false,
  expandedGroups: new Set(),
  prefs: {
    autoReloadOnRuleChange: true,
    themeOverride: 'sync',
    languageOverride: 'sync',
  },
  tab: null,
  inspect: null,
  errorCode: null,
  errorMessage: null,
  toast: null,
  toastTimer: null,
  copiedTimer: null,
  copiedKey: null,
};

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function sendMessage(type, payload = {}) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ type, payload }, (response) => {
      if (chrome.runtime.lastError) {
        const msg = chrome.runtime.lastError.message || 'Extension messaging failed';
        const err = new Error(msg);
        err.code = classifyNativeError(msg);
        reject(err);
        return;
      }
      if (!response?.ok) {
        const msg = response?.error || 'Request failed';
        const err = new Error(msg);
        err.code = response?.code || classifyNativeError(msg);
        reject(err);
        return;
      }
      resolve(response.data);
    });
  });
}

function currentLang() {
  const pekoLang = state.inspect?.peko?.theme?.language;
  const uiLang = chrome?.i18n?.getUILanguage ? chrome.i18n.getUILanguage() : navigator.language;
  return resolveLanguage(state.prefs.languageOverride, pekoLang, uiLang);
}

function applyThemeAndAccent() {
  const pekoTheme = state.inspect?.peko?.theme;
  const pref = state.prefs.themeOverride;
  let isDark = false;
  if (pref === 'dark') {
    isDark = true;
  } else if (pref === 'light') {
    isDark = false;
  } else if (pekoTheme) {
    if (pekoTheme.theme_mode === 'dark') isDark = true;
    else if (pekoTheme.theme_mode === 'light') isDark = false;
    else isDark = window.matchMedia?.('(prefers-color-scheme: dark)')?.matches ?? pekoTheme.dark;
  } else {
    isDark = window.matchMedia?.('(prefers-color-scheme: dark)')?.matches ?? false;
  }

  document.documentElement.dataset.theme = isDark ? 'dark' : 'light';
  const accent = typeof pekoTheme?.accent_index === 'number' ? pekoTheme.accent_index : 0;
  document.documentElement.dataset.accent = String(Math.max(0, Math.min(5, accent)));
  document.documentElement.lang = currentLang();
}

function showToast(message, isError = false) {
  clearTimeout(state.toastTimer);
  state.toast = { message, isError };
  render();
  state.toastTimer = setTimeout(() => {
    state.toast = null;
    render();
  }, 2600);
}

async function copyText(key, text) {
  try {
    await navigator.clipboard.writeText(text);
    state.copiedKey = key;
    clearTimeout(state.copiedTimer);
    state.copiedTimer = setTimeout(() => {
      state.copiedKey = null;
      render();
    }, 1400);
    render();
  } catch {
    // Clipboard unavailable in restricted contexts.
  }
}

function mascotState() {
  if (state.errorCode === 'host_not_found') return { status: 'idle', variant: 0 };
  if (state.errorCode || !state.inspect?.connected) return { status: 'error', variant: 0 };
  const peko = state.inspect.peko;
  if (!peko) return { status: 'idle', variant: 0 };
  if (peko.protected) return { status: 'guard', variant: 0 };
  if (!peko.running) return { status: 'idle', variant: 0 };
  const sel = peko.proxy_selection || {};
  if (sel.tun) return { status: 'tun', variant: 0 };
  let variant = 0;
  if (sel.system_proxy && sel.pac) variant = 3;
  else if (sel.system_proxy) variant = 1;
  else if (sel.pac) variant = 2;
  return { status: 'proxy', variant };
}

function takeoverBadge(lang) {
  if (state.errorCode || !state.inspect?.connected) {
    return { cls: '', label: t(lang, 'takeoverOffline') };
  }
  const peko = state.inspect.peko;
  if (peko.protected) return { cls: 'is-guard', label: t(lang, 'takeoverGuard') };
  if (!peko.running) return { cls: '', label: t(lang, 'takeoverStopped') };
  const sel = peko.proxy_selection || {};
  if (sel.tun) return { cls: 'is-tun', label: t(lang, 'takeoverTun') };
  if (sel.pac) return { cls: 'is-pac', label: t(lang, 'takeoverPac') };
  if (sel.system_proxy) return { cls: 'is-system', label: t(lang, 'takeoverSystem') };
  return { cls: '', label: t(lang, 'takeoverLocal') };
}

function defaultProxyPolicy() {
  const groups = state.inspect?.groups || [];
  const preferred = groups.find((g) => g.name !== 'GLOBAL') || groups[0];
  if (preferred) return preferred.name;
  const policies = state.inspect?.policies || [];
  return (
    policies.find((p) => !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'GLOBAL'].includes(p)) ||
    null
  );
}

function syncDefaultScopeForSite(site) {
  if (!site) return;
  if (site.is_ip) {
    state.scope = 'ip-cidr';
    return;
  }
  if (state.scope === 'ip-cidr') {
    state.scope = 'domain-suffix';
  }
  const activeCustom = site.matching_custom_rules?.find((r) => r.enabled);
  if (activeCustom) {
    if (activeCustom.kind === 'DOMAIN') state.scope = 'domain';
    else if (activeCustom.kind === 'DOMAIN-SUFFIX') state.scope = 'domain-suffix';
  }
}

function scopePayloadForSite(site) {
  if (!site) return '';
  if (state.scope === 'ip-cidr') return site.host;
  if (state.scope === 'domain') return site.host;
  return site.root_domain;
}

function findExactScopeRule(site) {
  if (!site) return null;
  const payload = scopePayloadForSite(site).toLowerCase();
  const wantKind =
    state.scope === 'ip-cidr'
      ? site.host.includes(':')
        ? 'IP-CIDR6'
        : 'IP-CIDR'
      : state.scope === 'domain'
        ? 'DOMAIN'
        : 'DOMAIN-SUFFIX';
  return (
    (site.matching_custom_rules || []).find((rule) => {
      const rulePayload = rule.payload.replace(/\/\d+$/, '').toLowerCase();
      return rule.kind.toUpperCase() === wantKind && rulePayload === payload;
    }) ||
    site.matching_custom_rules?.[0] ||
    null
  );
}

async function refreshInspect(preserveState = true) {
  state.loading = true;
  if (!preserveState) {
    state.errorCode = null;
    state.errorMessage = null;
  }
  render();
  try {
    const res = await sendMessage('get_active_inspect');
    state.tab = res.tab || null;
    state.inspect = res.inspect || null;
    if (!state.inspect?.connected) {
      state.errorCode = 'peko_not_running';
      state.errorMessage = null;
    } else {
      state.errorCode = null;
      state.errorMessage = null;
      syncDefaultScopeForSite(state.inspect.site);
      if (state.expandedSubHosts === null) {
        state.expandedSubHosts = (state.inspect.sub_hosts?.length || 0) > 0;
      }
      if (!state.newRulePayload && state.inspect.site?.root_domain) {
        state.newRulePayload = state.inspect.site.root_domain;
      }
      if (!state.inspect.policies?.includes(state.newRulePolicy)) {
        state.newRulePolicy = defaultProxyPolicy() || 'DIRECT';
      }
    }
  } catch (error) {
    state.errorCode = error?.code || classifyNativeError(error?.message);
    state.errorMessage = error?.message || String(error);
  } finally {
    state.loading = false;
    applyThemeAndAccent();
    render();
  }
}

async function runMutation(fn, successMessage, reloadIfEnabled = false) {
  if (state.busy) return;
  const lang = currentLang();
  state.busy = true;
  render();
  try {
    const result = await fn();
    if (reloadIfEnabled && state.prefs.autoReloadOnRuleChange && state.tab?.inspectable) {
      await sendMessage('reload_active_tab').catch(() => {});
    }
    await refreshInspect(true);
    if (typeof successMessage === 'function') {
      showToast(successMessage(result));
    } else if (successMessage) {
      showToast(successMessage);
    }
  } catch (error) {
    showToast(`${t(lang, 'toastErrorPrefix')}${error?.message || error}`, true);
  } finally {
    state.busy = false;
    render();
  }
}

function renderVerdictPill(lang, verdict) {
  const map = {
    proxy: { cls: 'is-proxy', key: 'verdictProxy' },
    direct: { cls: 'is-direct', key: 'verdictDirect' },
    reject: { cls: 'is-reject', key: 'verdictReject' },
    unknown: { cls: 'is-unknown', key: 'verdictUnknown' },
  };
  const info = map[verdict] || map.unknown;
  return `<span class="verdict-pill ${info.cls}"><span class="vdot"></span>${esc(t(lang, info.key))}</span>`;
}

function renderEvidenceLabel(lang, site) {
  switch (site.evidence_source) {
    case 'live':
      return `<span class="evidence-badge"><span class="live-dot"></span>${esc(t(lang, 'evidenceLive'))}</span>`;
    case 'history':
      return `<span class="evidence-badge">${esc(t(lang, 'evidenceHistory'))}</span>`;
    case 'rule_exact':
      return `<span class="evidence-badge">${esc(t(lang, 'evidenceRuleExact'))}</span>`;
    case 'rule_approx':
      return `<span class="evidence-badge">${esc(t(lang, 'evidenceRuleApprox'))}</span>`;
    case 'mode':
      return `<span class="evidence-badge">${esc(t(lang, 'evidenceMode'))}</span>`;
    default:
      return `<span class="evidence-badge">${esc(t(lang, 'evidenceStopped'))}</span>`;
  }
}

function lookupOutboundDelay(outbound) {
  if (!outbound || !state.inspect?.groups) return null;
  for (const g of state.inspect.groups) {
    if (g.name === outbound && g.delay) return g.delay;
    for (const m of g.members || []) {
      if (m.name === outbound && m.delay) return m.delay;
    }
  }
  return null;
}

function renderHeader(lang) {
  const mascot = mascotState();
  const takeover = takeoverBadge(lang);
  const peko = state.inspect?.peko;
  const connected = Boolean(state.inspect?.connected);
  const protectedLock = Boolean(peko?.protected);
  const mode = peko?.mode || 'rule';
  const showTabs = connected && !state.errorCode;
  const ruleCount = state.inspect?.custom_rules?.length || 0;
  const groupCount = state.inspect?.groups?.length || 0;

  return `
    <header class="app-header">
      <div class="header-top">
        <div class="brand-cluster">
          ${renderPekoMascot(mascot.status, mascot.variant)}
          ${renderPekoWordmark()}
          <span class="takeover-pill ${takeover.cls}">
            <span class="dot"></span>
            <span>${esc(takeover.label)}</span>
          </span>
        </div>
        <div class="header-controls">
          ${
            connected
              ? `<div class="segmented" role="group" aria-label="Peko mode">
                  ${['rule', 'global', 'direct']
                    .map((m) => {
                      const labelKey =
                        m === 'rule' ? 'modeRule' : m === 'global' ? 'modeGlobal' : 'modeDirect';
                      return `<button type="button"
                        class="segmented-btn ${mode === m ? 'is-active' : ''}"
                        data-action="set-mode"
                        data-mode="${m}"
                        ${protectedLock || state.busy ? 'disabled' : ''}>${esc(t(lang, labelKey))}</button>`;
                    })
                    .join('')}
                </div>`
              : ''
          }
          <button type="button"
            class="icon-btn ${state.loading ? 'is-spinning' : ''}"
            data-action="refresh"
            title="${esc(t(lang, 'refreshTitle'))}"
            aria-label="${esc(t(lang, 'refreshTitle'))}">
            ${icon('refresh')}
          </button>
        </div>
      </div>
      ${
        showTabs
          ? `<nav class="tab-strip" role="tablist">
              <button type="button" role="tab" aria-selected="${state.activeTab === 'site'}"
                class="tab-btn ${state.activeTab === 'site' ? 'is-active' : ''}"
                data-action="switch-tab" data-tab="site">
                ${esc(t(lang, 'tabSite'))}
              </button>
              <button type="button" role="tab" aria-selected="${state.activeTab === 'proxies'}"
                class="tab-btn ${state.activeTab === 'proxies' ? 'is-active' : ''}"
                data-action="switch-tab" data-tab="proxies">
                ${esc(t(lang, 'tabProxies'))}
                ${groupCount > 0 ? `<span class="tab-count tabular">${groupCount}</span>` : ''}
              </button>
              <button type="button" role="tab" aria-selected="${state.activeTab === 'rules'}"
                class="tab-btn ${state.activeTab === 'rules' ? 'is-active' : ''}"
                data-action="switch-tab" data-tab="rules">
                ${esc(t(lang, 'tabRules'))}
                ${ruleCount > 0 ? `<span class="tab-count tabular">${ruleCount}</span>` : ''}
              </button>
            </nav>`
          : ''
      }
    </header>
  `;
}

function renderOnboardingOrOffline(lang) {
  if (state.errorCode === 'host_not_found') {
    const extId = chrome?.runtime?.id || DEFAULT_EXTENSION_ID;
    const cmd = buildInstallCommand(extId);
    const copied = state.copiedKey === 'install_cmd';
    return `
      <section class="card state-card">
        <div class="state-hero">
          <div class="state-mascot">${renderPekoMascot('idle', 0)}</div>
          <div>
            <h2 class="state-title">${esc(t(lang, 'hostMissingTitle'))}</h2>
            <p class="state-desc">${esc(t(lang, 'hostMissingBody'))}</p>
          </div>
        </div>
        <div class="cmd-box">
          <code class="cmd-text mono">${esc(cmd)}</code>
          <button type="button" class="mini-btn" data-action="copy-cmd" data-copy="${esc(cmd)}">
            ${esc(copied ? t(lang, 'copied') : t(lang, 'copyCommand'))}
          </button>
        </div>
        <div class="state-actions">
          <button type="button" class="primary-btn" data-action="refresh">
            ${icon('refresh')}
            <span>${esc(t(lang, 'retryConnect'))}</span>
          </button>
        </div>
        <div class="muted-note">${esc(t(lang, 'hostMissingTip', { flag: '__FLAG__' })).replace('__FLAG__', '<code class="mono nowrap inline-code">--extension-id</code>')}</div>
      </section>
    `;
  }

  return `
    <section class="card state-card">
      <div class="state-hero">
        <div class="state-mascot">${renderPekoMascot('error', 0)}</div>
        <div>
          <h2 class="state-title">${esc(t(lang, 'offlineTitle'))}</h2>
          <p class="state-desc">${esc(t(lang, 'offlineBody'))}</p>
        </div>
      </div>
      ${
        state.errorMessage && state.errorCode !== 'peko_not_running'
          ? `<div class="inline-notice is-info">${esc(state.errorMessage)}</div>`
          : ''
      }
      <div class="state-actions">
        <button type="button" class="primary-btn" data-action="refresh">
          ${icon('refresh')}
          <span>${esc(t(lang, 'retry'))}</span>
        </button>
      </div>
    </section>
  `;
}

function renderSiteTab(lang) {
  const peko = state.inspect.peko;
  const site = state.inspect.site;
  const protectedLock = Boolean(peko.protected);
  const subHosts = state.inspect.sub_hosts || [];
  const failedSet = new Set(state.tab?.failedHosts || []);

  const parts = [];

  if (protectedLock) {
    parts.push(`
      <div class="guard-banner">
        <span class="guard-dot"></span>
        <div class="guard-text">
          <div class="guard-title">${esc(t(lang, 'guardTitle'))}</div>
          <div class="guard-body">${esc(t(lang, 'guardBody'))}</div>
        </div>
      </div>
    `);
  }

  if (!peko.running) {
    parts.push(`
      <section class="card state-card">
        <div class="state-hero">
          <div class="state-mascot">${renderPekoMascot('idle', 0)}</div>
          <div>
            <h2 class="state-title">${esc(t(lang, 'coreStoppedTitle'))}</h2>
            <p class="state-desc">${esc(t(lang, 'coreStoppedBody'))}</p>
          </div>
        </div>
        <div class="state-actions">
          <button type="button" class="primary-btn" data-action="start-core" ${protectedLock || state.busy ? 'disabled' : ''}>
            ${icon('power')}
            <span>${esc(state.busy ? t(lang, 'startingCore') : t(lang, 'startCore'))}</span>
          </button>
        </div>
      </section>
    `);
  }

  if (!site) {
    parts.push(`
      <section class="card state-card">
        <h2 class="state-title">${esc(t(lang, 'nonWebTitle'))}</h2>
        <p class="state-desc">${esc(t(lang, 'nonWebBody'))}</p>
      </section>
    `);
    return parts.join('');
  }

  // Hero Site Verdict Card
  const favUrl = state.tab?.favIconUrl || '';
  const hasFavicon = /^https?:\/\//i.test(favUrl);
  const delayMs = lookupOutboundDelay(site.effective_outbound);
  const delayText = formatDelay(delayMs);
  const delayClass = delayMs ? (delayMs <= 220 ? 'is-good' : delayMs >= 600 ? 'is-slow' : '') : '';
  const chains =
    site.effective_chains && site.effective_chains.length > 0
      ? site.effective_chains
      : site.effective_policy
        ? [site.effective_policy]
        : [];
  const ruleDisplay = site.effective_rule
    ? site.effective_rule_payload
      ? `${site.effective_rule}, ${site.effective_rule_payload}`
      : site.effective_rule
    : '—';
  const matchedCustom = site.matching_custom_rules?.some((r) => r.enabled);
  const trafficSummary =
    site.live_count > 0
      ? t(lang, 'liveTrafficSummary', {
          count: site.live_count,
          up: formatBytes(site.live_upload),
          down: formatBytes(site.live_download),
        })
      : t(lang, 'noLiveConnections');

  const outboundTarget = site.effective_outbound || site.effective_policy || '';
  const showChains =
    chains.length > 1 || (chains.length === 1 && chains[0] !== outboundTarget);

  parts.push(`
    <section class="card">
      <div class="site-identity">
        <div class="site-favicon-wrap" data-favicon-wrap>
          ${
            hasFavicon
              ? `<img class="site-favicon" src="${esc(favUrl)}" alt="" data-favicon-img />`
              : icon('globe')
          }
        </div>
        <div class="site-title-col">
          <div class="site-host-row">
            <span class="site-host mono truncate" title="${esc(site.host)}">${esc(site.host)}</span>
          </div>
          <div class="site-meta-row">
            <button type="button" class="copy-chip" data-action="copy-host" data-copy="${esc(site.root_domain)}" title="${esc(t(lang, 'copyDomainTitle'))}">
              <span class="mono truncate">${esc(site.root_domain)}</span>
              ${icon(state.copiedKey === 'host' ? 'check' : 'copy')}
            </button>
            <span class="tabular">${esc(trafficSummary)}</span>
          </div>
        </div>
      </div>

      <div class="verdict-panel">
        <div class="verdict-main">
          <div class="verdict-left">
            ${renderVerdictPill(lang, site.verdict)}
            <span class="outbound-name truncate" title="${esc(outboundTarget)}">
              ${esc(outboundTarget || '—')}
            </span>
          </div>
          ${delayText ? `<span class="delay-badge tabular ${delayClass}">${esc(delayText)}</span>` : ''}
        </div>

        ${
          showChains
            ? `<div class="chain-row" aria-label="${esc(t(lang, 'routeChainLabel'))}">
                ${chains
                  .map((step, index) => {
                    const isLeaf = index === chains.length - 1;
                    const arrow = index > 0 ? `<span class="chain-sep">${icon('arrowRight')}</span>` : '';
                    return `<span class="chain-link">${arrow}<span class="chain-step ${isLeaf ? 'is-leaf' : ''} truncate" title="${esc(step)}">${esc(step)}</span></span>`;
                  })
                  .join('')}
              </div>`
            : ''
        }

        <div class="evidence-row">
          ${renderEvidenceLabel(lang, site)}
          <span class="rule-chip" title="${esc(ruleDisplay)}">
            ${matchedCustom ? `<span class="custom-tag">${esc(t(lang, 'badgeCustom'))}</span>` : ''}
            <span class="mono truncate">${esc(ruleDisplay)}</span>
          </span>
        </div>
      </div>

      ${
        site.pac_bypassed
          ? `<div class="inline-notice">${icon('alert')}<span>${esc(t(lang, 'pacBypassNotice'))}</span></div>`
          : ''
      }
      ${
        site.certainty_note
          ? `<div class="inline-notice is-info"><span>${esc(site.certainty_note)}${
              site.intervening_opaque?.length
                ? ` (${esc(t(lang, 'approxHintPrefix'))}${esc(site.intervening_opaque.slice(0, 3).join(', '))})`
                : ''
            }</span></div>`
          : ''
      }
    </section>
  `);

  // Dynamic Site Rule Adjuster Card
  const scopePayload = scopePayloadForSite(site);
  const currentOverride = findExactScopeRule(site);
  const activePolicy = currentOverride?.enabled ? currentOverride.policy : null;
  const proxyPolicy = defaultProxyPolicy();
  const isDirectActive = activePolicy === 'DIRECT';
  const isRejectActive = activePolicy === 'REJECT' || activePolicy === 'REJECT-DROP';
  const isDefaultActive = !currentOverride;
  const isProxyActive = Boolean(activePolicy && !isDirectActive && !isRejectActive);

  const query = state.policyQuery.trim().toLowerCase();
  const groupMap = new Map((state.inspect.groups || []).map((g) => [g.name, g]));
  const orderedPolicies = [];
  const seenPolicies = new Set();

  // Groups first in Peko's active order, then DIRECT/REJECT, then remaining policies.
  for (const g of state.inspect.groups || []) {
    if (g.name !== 'GLOBAL' && !seenPolicies.has(g.name)) {
      orderedPolicies.push(g.name);
      seenPolicies.add(g.name);
    }
  }
  for (const builtin of ['DIRECT', 'REJECT']) {
    if ((state.inspect.policies || []).includes(builtin) && !seenPolicies.has(builtin)) {
      orderedPolicies.push(builtin);
      seenPolicies.add(builtin);
    }
  }
  for (const p of state.inspect.policies || []) {
    if (!seenPolicies.has(p)) {
      orderedPolicies.push(p);
      seenPolicies.add(p);
    }
  }

  const filteredPolicies = orderedPolicies.filter((policyName) => {
    if (!query) return true;
    const g = groupMap.get(policyName);
    return (
      policyName.toLowerCase().includes(query) ||
      (g?.resolved_leaf || '').toLowerCase().includes(query)
    );
  });

  parts.push(`
    <section class="card">
      <div class="card-header">
        <h2 class="card-title">${esc(t(lang, 'adjustHeading'))}</h2>
      </div>

      <div class="scope-row">
        <div class="segmented" role="group">
          ${
            site.is_ip
              ? `<button type="button" class="segmented-btn is-active" data-action="set-scope" data-scope="ip-cidr">${esc(t(lang, 'scopeIp'))}</button>`
              : `<button type="button" class="segmented-btn ${state.scope === 'domain-suffix' ? 'is-active' : ''}" data-action="set-scope" data-scope="domain-suffix">${esc(t(lang, 'scopeRoot'))}</button>
                 <button type="button" class="segmented-btn ${state.scope === 'domain' ? 'is-active' : ''}" data-action="set-scope" data-scope="domain">${esc(t(lang, 'scopeHost'))}</button>`
          }
        </div>
        <span class="scope-preview mono truncate" title="${esc(scopePayload)}">
          ${esc(state.scope === 'domain-suffix' ? `*.${scopePayload}` : scopePayload)}
        </span>
      </div>

      ${
        currentOverride
          ? `<div class="active-override-bar ${currentOverride.enabled ? '' : 'is-paused'}">
              <span class="override-label truncate" title="${esc(currentOverride.rule)}">
                ${esc(t(lang, 'activeOverridePrefix'))}<span class="mono">${esc(currentOverride.policy)}</span>
                ${!currentOverride.enabled ? ` (${esc(t(lang, 'badgePaused'))})` : ''}
              </span>
              <div class="override-actions">
                <button type="button" class="mini-btn"
                  data-action="toggle-rule"
                  data-rule-id="${esc(currentOverride.id)}"
                  data-enabled="${!currentOverride.enabled}"
                  ${protectedLock || state.busy ? 'disabled' : ''}>
                  ${esc(currentOverride.enabled ? t(lang, 'pauseRule') : t(lang, 'enableRule'))}
                </button>
                <button type="button" class="mini-btn is-danger"
                  data-action="remove-rule"
                  data-rule-id="${esc(currentOverride.id)}"
                  ${protectedLock || state.busy ? 'disabled' : ''}>
                  ${esc(t(lang, 'resetDefault'))}
                </button>
              </div>
            </div>`
          : ''
      }

      <div class="quick-grid">
        <button type="button"
          class="quick-btn ${isDefaultActive ? 'is-active' : ''}"
          data-action="quick-default"
          ${isDefaultActive || protectedLock || state.busy ? 'disabled' : ''}>
          ${esc(t(lang, 'quickDefault'))}
        </button>
        <button type="button"
          class="quick-btn is-direct ${isDirectActive ? 'is-active' : ''}"
          data-action="apply-site-policy"
          data-policy="DIRECT"
          ${protectedLock || state.busy ? 'disabled' : ''}>
          ${esc(t(lang, 'quickDirect'))}
        </button>
        <button type="button"
          class="quick-btn ${isProxyActive ? 'is-active' : ''}"
          data-action="quick-proxy"
          data-policy="${esc(proxyPolicy || '')}"
          ${!proxyPolicy || protectedLock || state.busy ? 'disabled' : ''}>
          ${esc(t(lang, 'quickProxy'))}
        </button>
        <button type="button"
          class="quick-btn is-reject ${isRejectActive ? 'is-active' : ''}"
          data-action="apply-site-policy"
          data-policy="REJECT"
          ${protectedLock || state.busy ? 'disabled' : ''}>
          ${esc(t(lang, 'quickReject'))}
        </button>
      </div>

      <div class="search-field">
        <span class="search-icon">${icon('search')}</span>
        <input id="policy-search" type="search" class="text-input"
          placeholder="${esc(t(lang, 'policySearchPlaceholder'))}"
          value="${esc(state.policyQuery)}" />
      </div>

      <div class="policy-list" role="listbox">
        ${
          filteredPolicies.length > 0
            ? filteredPolicies
                .map((policyName) => {
                  const group = groupMap.get(policyName);
                  const leaf = group?.resolved_leaf && group.resolved_leaf !== policyName
                    ? group.resolved_leaf
                    : '';
                  const delay = formatDelay(group?.delay || lookupOutboundDelay(policyName));
                  const selected = activePolicy === policyName;
                  return `
                    <button type="button" class="policy-row ${selected ? 'is-selected' : ''}"
                      data-action="apply-site-policy"
                      data-policy="${esc(policyName)}"
                      ${protectedLock || state.busy ? 'disabled' : ''}>
                      <span class="policy-row-left">
                        <span class="policy-name truncate" title="${esc(policyName)}">${esc(policyName)}</span>
                        ${leaf ? `<span class="policy-leaf truncate" title="${esc(leaf)}">· ${esc(leaf)}</span>` : ''}
                      </span>
                      ${delay ? `<span class="policy-delay tabular">${esc(delay)}</span>` : ''}
                    </button>
                  `;
                })
                .join('')
            : `<div class="empty-card">${esc(t(lang, 'rulesNoMatch'))}</div>`
        }
      </div>
    </section>
  `);

  // Page Domains (Sub-hosts) Section
  parts.push(`
    <section class="card">
      <button type="button" class="collapse-toggle"
        data-action="toggle-subhosts"
        aria-expanded="${Boolean(state.expandedSubHosts)}">
        <span class="collapse-left">
          <span class="card-title">${esc(t(lang, 'subHostsTitle'))}</span>
          <span class="tab-count tabular">${subHosts.length}</span>
        </span>
        <span class="collapse-chevron">${icon('chevron')}</span>
      </button>
      ${
        state.expandedSubHosts
          ? `<div class="section-body">
              ${
                subHosts.length === 0
                  ? `<div class="muted-note">${esc(t(lang, 'subHostsEmpty'))}</div>`
                  : subHosts
                      .map((item) => {
                        const verdictCls =
                          item.verdict === 'direct'
                            ? 'is-direct'
                            : item.verdict === 'reject'
                              ? 'is-reject'
                              : item.verdict === 'proxy'
                                ? 'is-proxy'
                                : 'is-unknown';
                        const hasErr = failedSet.has(item.host);
                        const detailParts = [];
                        if (item.outbound || item.policy) detailParts.push(item.outbound || item.policy);
                        if (item.rule) {
                          detailParts.push(
                            item.rule_payload ? `${item.rule}, ${item.rule_payload}` : item.rule
                          );
                        }
                        if (item.live_count > 0) {
                          detailParts.push(`${item.live_count} · ${formatBytes(item.bytes_total)}`);
                        }
                        return `
                          <div class="subhost-row">
                            <div class="subhost-info">
                              <div class="subhost-top">
                                <span class="status-dot ${verdictCls}"></span>
                                <span class="subhost-domain mono truncate" title="${esc(item.host)}">${esc(item.host)}</span>
                                ${hasErr ? `<span class="error-tag">${esc(t(lang, 'badgeFailed'))}</span>` : ''}
                              </div>
                              <div class="subhost-sub truncate" title="${esc(detailParts.join(' · '))}">
                                ${esc(detailParts.join(' · ') || '—')}
                              </div>
                            </div>
                            <div class="subhost-actions">
                              <button type="button"
                                class="tiny-pill-btn ${item.has_custom_rule && item.verdict === 'direct' ? 'is-active' : ''}"
                                data-action="subhost-rule"
                                data-host="${esc(item.host)}"
                                data-policy="DIRECT"
                                ${protectedLock || state.busy ? 'disabled' : ''}>
                                ${esc(t(lang, 'quickDirect'))}
                              </button>
                              ${
                                proxyPolicy
                                  ? `<button type="button"
                                      class="tiny-pill-btn ${item.has_custom_rule && item.verdict === 'proxy' ? 'is-active' : ''}"
                                      data-action="subhost-rule"
                                      data-host="${esc(item.host)}"
                                      data-policy="${esc(proxyPolicy)}"
                                      ${protectedLock || state.busy ? 'disabled' : ''}>
                                      ${esc(t(lang, 'quickProxy'))}
                                    </button>`
                                  : ''
                              }
                              ${
                                item.custom_rule_id
                                  ? `<button type="button" class="tiny-pill-btn"
                                      data-action="remove-rule"
                                      data-rule-id="${esc(item.custom_rule_id)}"
                                      ${protectedLock || state.busy ? 'disabled' : ''}>
                                      ${esc(t(lang, 'resetDefault'))}
                                    </button>`
                                  : ''
                              }
                            </div>
                          </div>
                        `;
                      })
                      .join('')
              }
            </div>`
          : ''
      }
    </section>
  `);

  // Live Connections Section
  const conns = site.live_connections || [];
  parts.push(`
    <section class="card">
      <button type="button" class="collapse-toggle"
        data-action="toggle-connections"
        aria-expanded="${state.expandedConnections}">
        <span class="collapse-left">
          <span class="card-title">${esc(t(lang, 'connectionsTitle'))}</span>
          <span class="tab-count tabular">${site.live_count}</span>
        </span>
        <span class="collapse-chevron">${icon('chevron')}</span>
      </button>
      ${
        state.expandedConnections
          ? `<div class="section-body">
              ${
                conns.length === 0
                  ? `<div class="muted-note">${esc(t(lang, 'connectionsEmpty'))}</div>`
                  : `
                    ${conns
                      .map((c) => {
                        const target = `${c.host}${c.destination_port ? `:${c.destination_port}` : ''}`;
                        const meta = [
                          c.network?.toUpperCase(),
                          c.destination_ip,
                          c.outbound || c.policy,
                          `↑${formatBytes(c.upload)} ↓${formatBytes(c.download)}`,
                        ]
                          .filter(Boolean)
                          .join(' · ');
                        return `
                          <div class="conn-row">
                            <div class="conn-main">
                              <div class="conn-host mono truncate" title="${esc(target)}">${esc(target)}</div>
                              <div class="conn-meta tabular truncate" title="${esc(meta)}">${esc(meta)}</div>
                            </div>
                            <button type="button" class="icon-btn"
                              data-action="close-connection"
                              data-conn-id="${esc(c.id)}"
                              title="${esc(t(lang, 'closeOneTitle'))}"
                              ${protectedLock || state.busy ? 'disabled' : ''}>
                              ${icon('close')}
                            </button>
                          </div>
                        `;
                      })
                      .join('')}
                    <div class="form-actions">
                      <button type="button" class="mini-btn is-danger"
                        data-action="close-site-connections"
                        ${protectedLock || state.busy ? 'disabled' : ''}>
                        ${esc(t(lang, 'connectionsCloseAll'))}
                      </button>
                    </div>
                  `
              }
            </div>`
          : ''
      }
    </section>
  `);

  return parts.join('');
}

function renderProxiesTab(lang) {
  const peko = state.inspect.peko;
  const groups = state.inspect.groups || [];
  const protectedLock = Boolean(peko.protected);

  if (!peko.running || groups.length === 0) {
    return `<section class="card empty-card">${esc(t(lang, 'proxiesEmpty'))}</section>`;
  }

  const guardBanner = protectedLock
    ? `<div class="guard-banner"><span class="guard-dot"></span><div class="guard-text"><div class="guard-title">${esc(t(lang, 'guardTitle'))}</div></div></div>`
    : '';

  const cards = groups
    .map((group) => {
      const expanded = state.expandedGroups.has(group.name);
      const delay = formatDelay(group.delay);
      const isTesting = state.testingGroup === group.name;
      const nowDisplay =
        group.resolved_leaf && group.resolved_leaf !== group.now
          ? `${group.now} (${group.resolved_leaf})`
          : group.now || group.resolved_leaf || '';
      return `
        <section class="card group-card">
          <div class="group-header">
            <button type="button" class="group-title-btn"
              data-action="toggle-group"
              data-group="${esc(group.name)}"
              aria-expanded="${expanded}">
              <span class="collapse-chevron">${icon('chevron')}</span>
              <span class="group-name truncate" title="${esc(group.name)}">${esc(group.name)}</span>
              <span class="group-kind">${esc(group.selectable ? t(lang, 'groupSelectable') : group.kind || t(lang, 'groupAuto'))}</span>
            </button>
            <div class="group-summary">
              ${nowDisplay ? `<span class="group-now truncate" title="${esc(nowDisplay)}">${esc(nowDisplay)}</span>` : ''}
              ${delay ? `<span class="policy-delay tabular">${esc(delay)}</span>` : ''}
              <button type="button" class="icon-btn ${isTesting ? 'is-spinning' : ''}"
                data-action="test-group-delay"
                data-group="${esc(group.name)}"
                title="${esc(isTesting ? t(lang, 'testingDelay') : t(lang, 'testDelay'))}"
                ${state.busy || isTesting ? 'disabled' : ''}>
                ${icon('zap')}
              </button>
            </div>
          </div>
          ${
            expanded
              ? `<div class="node-grid">
                  ${(group.members || [])
                    .map((member) => {
                      const mDelay = formatDelay(member.delay);
                      return `
                        <button type="button"
                          class="node-btn ${member.selected ? 'is-selected' : ''}"
                          data-action="select-node"
                          data-group="${esc(group.name)}"
                          data-node="${esc(member.name)}"
                          ${!group.selectable || protectedLock || state.busy ? 'disabled' : ''}>
                          <span class="node-btn-name truncate" title="${esc(member.name)}">${esc(member.name)}</span>
                          ${mDelay ? `<span class="node-btn-delay tabular">${esc(mDelay)}</span>` : ''}
                        </button>
                      `;
                    })
                    .join('')}
                </div>`
              : ''
          }
        </section>
      `;
    })
    .join('');

  return `${guardBanner}${cards}`;
}

function renderRulesTab(lang) {
  const peko = state.inspect.peko;
  const protectedLock = Boolean(peko.protected);
  const rules = state.inspect.custom_rules || [];
  const policies = state.inspect.policies || ['DIRECT', 'REJECT'];
  const q = state.ruleQuery.trim().toLowerCase();

  const filtered = rules.filter(
    (r) =>
      !q ||
      r.rule.toLowerCase().includes(q) ||
      r.policy.toLowerCase().includes(q) ||
      r.payload.toLowerCase().includes(q)
  );

  return `
    ${
      protectedLock
        ? `<div class="guard-banner"><span class="guard-dot"></span><div class="guard-text"><div class="guard-title">${esc(t(lang, 'guardTitle'))}</div></div></div>`
        : ''
    }
    <div class="rules-toolbar">
      <div class="search-field">
        <span class="search-icon">${icon('search')}</span>
        <input id="rules-search" type="search" class="text-input"
          placeholder="${esc(t(lang, 'rulesSearchPlaceholder'))}"
          value="${esc(state.ruleQuery)}" />
      </div>
      <button type="button" class="primary-btn"
        data-action="toggle-add-rule"
        ${protectedLock || state.busy ? 'disabled' : ''}>
        ${icon('plus')}
        <span>${esc(t(lang, 'rulesAddBtn'))}</span>
      </button>
    </div>

    ${
      state.showAddRule
        ? `<form id="add-rule-form" class="card add-rule-form">
            <div class="form-row">
              <select id="new-rule-type" class="select-input">
                <option value="domain-suffix" ${state.newRuleType === 'domain-suffix' ? 'selected' : ''}>${esc(t(lang, 'rulesTypeDomainSuffix'))}</option>
                <option value="domain" ${state.newRuleType === 'domain' ? 'selected' : ''}>${esc(t(lang, 'rulesTypeDomain'))}</option>
                <option value="domain-keyword" ${state.newRuleType === 'domain-keyword' ? 'selected' : ''}>${esc(t(lang, 'rulesTypeKeyword'))}</option>
                <option value="ip-cidr" ${state.newRuleType === 'ip-cidr' ? 'selected' : ''}>${esc(t(lang, 'rulesTypeIp'))}</option>
              </select>
              <select id="new-rule-policy" class="select-input">
                ${policies
                  .map(
                    (p) =>
                      `<option value="${esc(p)}" ${state.newRulePolicy === p ? 'selected' : ''}>${esc(p)}</option>`
                  )
                  .join('')}
              </select>
            </div>
            <input id="new-rule-payload" type="text" class="text-input mono"
              placeholder="${esc(t(lang, 'rulesPayloadPlaceholder'))}"
              value="${esc(state.newRulePayload)}" />
            <div class="form-actions">
              <button type="button" class="secondary-btn" data-action="toggle-add-rule">
                ${esc(t(lang, 'rulesCancel'))}
              </button>
              <button type="submit" class="primary-btn" ${protectedLock || state.busy ? 'disabled' : ''}>
                ${esc(t(lang, 'rulesSave'))}
              </button>
            </div>
          </form>`
        : ''
    }

    ${
      rules.length === 0
        ? `<section class="card empty-card">${esc(t(lang, 'rulesEmpty'))}</section>`
        : filtered.length === 0
          ? `<section class="card empty-card">${esc(t(lang, 'rulesNoMatch'))}</section>`
          : filtered
              .map(
                (rule) => `
                  <div class="rule-item ${rule.enabled ? '' : 'is-disabled'}">
                    <div class="rule-item-main">
                      <div class="rule-item-top">
                        <span class="rule-kind-pill">${esc(rule.kind || 'RULE')}</span>
                        <span class="rule-payload-text mono truncate" title="${esc(rule.payload || rule.rule)}">${esc(rule.payload || rule.rule)}</span>
                      </div>
                      <div class="rule-item-sub truncate" title="${esc(rule.policy)}">→ ${esc(rule.policy)}</div>
                    </div>
                    <div class="rule-item-actions">
                      <button type="button"
                        class="switch-pill ${rule.enabled ? 'is-on' : ''}"
                        role="switch"
                        aria-checked="${rule.enabled}"
                        data-action="toggle-rule"
                        data-rule-id="${esc(rule.id)}"
                        data-enabled="${!rule.enabled}"
                        ${protectedLock || state.busy ? 'disabled' : ''}></button>
                      <button type="button" class="icon-btn"
                        data-action="remove-rule"
                        data-rule-id="${esc(rule.id)}"
                        title="${esc(t(lang, 'deleteRuleTitle'))}"
                        ${protectedLock || state.busy ? 'disabled' : ''}>
                        ${icon('trash')}
                      </button>
                    </div>
                  </div>
                `
              )
              .join('')
    }
  `;
}

function renderFooter(lang) {
  const peko = state.inspect?.peko;
  const profileName = peko?.active_profile?.name || t(lang, 'footerNoProfile');
  const portTitle = peko?.mixed_port ? t(lang, 'footerPort', { port: peko.mixed_port }) : '';
  const portShort = peko?.mixed_port ? `:${peko.mixed_port}` : '';
  const themePref = state.prefs.themeOverride;
  const themeIcon = themePref === 'dark' ? 'moon' : themePref === 'light' ? 'sun' : 'monitor';
  const themeTitle =
    themePref === 'dark'
      ? t(lang, 'themeTitleDark')
      : themePref === 'light'
        ? t(lang, 'themeTitleLight')
        : t(lang, 'themeTitleSync');

  return `
    <footer class="app-footer">
      <div class="footer-left">
        <span class="truncate" title="${esc(profileName)}">${esc(profileName)}</span>
        ${portShort ? `<span class="footer-sep">·</span><span class="mono tabular" title="${esc(portTitle)}">${esc(portShort)}</span>` : ''}
      </div>
      <div class="footer-right">
        <button type="button" class="reload-toggle" data-action="toggle-auto-reload"
          title="${esc(t(lang, 'footerAutoReload'))}">
          <span class="switch-pill is-sm ${state.prefs.autoReloadOnRuleChange ? 'is-on' : ''}"></span>
          <span>${esc(lang === 'zh-CN' ? '自动刷新' : 'Auto-reload')}</span>
        </button>
        <button type="button" class="footer-pill-btn" data-action="cycle-theme" title="${esc(themeTitle)}">
          ${icon(themeIcon)}
        </button>
        <button type="button" class="footer-pill-btn" data-action="toggle-lang" title="${esc(t(lang, 'langToggleTitle'))}">
          <span>${esc(lang === 'zh-CN' ? 'EN' : '中')}</span>
        </button>
      </div>
    </footer>
  `;
}

function render() {
  const root = document.getElementById('app');
  if (!root) return;
  const lang = currentLang();

  // Preserve search focus & caret position across incremental input renders.
  const activeEl = document.activeElement;
  const activeId = activeEl?.id || null;
  const selStart = activeEl && 'selectionStart' in activeEl ? activeEl.selectionStart : null;
  const selEnd = activeEl && 'selectionEnd' in activeEl ? activeEl.selectionEnd : null;

  let bodyHtml = '';
  if (state.loading && !state.inspect && !state.errorCode) {
    bodyHtml = `
      <div class="card" style="display:flex;flex-direction:column;gap:10px;">
        <div class="skeleton" style="width:55%;"></div>
        <div class="skeleton" style="width:100%;height:56px;"></div>
        <div class="skeleton" style="width:78%;"></div>
      </div>
    `;
  } else if (state.errorCode || !state.inspect?.connected) {
    bodyHtml = renderOnboardingOrOffline(lang);
  } else if (state.activeTab === 'proxies') {
    bodyHtml = renderProxiesTab(lang);
  } else if (state.activeTab === 'rules') {
    bodyHtml = renderRulesTab(lang);
  } else {
    bodyHtml = renderSiteTab(lang);
  }

  root.innerHTML = `
    ${renderHeader(lang)}
    <main class="app-main">${bodyHtml}</main>
    ${renderFooter(lang)}
    <div class="toast ${state.toast ? 'is-visible' : ''} ${state.toast?.isError ? 'is-error' : ''}" role="status">
      <span class="truncate">${esc(state.toast?.message || '')}</span>
    </div>
  `;

  // Wire favicon error fallback without inline handlers (MV3 CSP strict).
  const favImg = root.querySelector('[data-favicon-img]');
  if (favImg) {
    favImg.addEventListener('error', () => {
      const wrap = root.querySelector('[data-favicon-wrap]');
      if (wrap) wrap.innerHTML = icon('globe');
    });
  }

  // Restore focus after re-render.
  if (activeId) {
    const restored = document.getElementById(activeId);
    if (restored) {
      restored.focus();
      if (selStart !== null && restored.setSelectionRange) {
        try {
          restored.setSelectionRange(selStart, selEnd ?? selStart);
        } catch {
          // Non-selectable input types ignore setSelectionRange.
        }
      }
    }
  }
}

document.addEventListener('input', (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  if (target.id === 'policy-search') {
    state.policyQuery = target.value;
    render();
  } else if (target.id === 'rules-search') {
    state.ruleQuery = target.value;
    render();
  } else if (target.id === 'new-rule-payload') {
    state.newRulePayload = target.value;
  }
});

document.addEventListener('change', (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  if (target.id === 'new-rule-type') {
    state.newRuleType = target.value;
  } else if (target.id === 'new-rule-policy') {
    state.newRulePolicy = target.value;
  }
});

document.addEventListener('submit', async (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || form.id !== 'add-rule-form') return;
  event.preventDefault();
  const payload = state.newRulePayload.trim();
  if (!payload) return;
  const lang = currentLang();
  await runMutation(
    () =>
      sendMessage('set_site_rule', {
        match_type: state.newRuleType,
        payload,
        policy: state.newRulePolicy,
        close_connections: true,
      }),
    (res) =>
      res?.closed_connections > 0
        ? t(lang, 'toastRuleAppliedClosed', {
            target: payload,
            policy: state.newRulePolicy,
            closed: res.closed_connections,
          })
        : t(lang, 'toastRuleApplied', { target: payload, policy: state.newRulePolicy }),
    true
  );
  state.showAddRule = false;
  state.newRulePayload = '';
  render();
});

document.addEventListener('click', async (event) => {
  const btn = event.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.dataset.action;
  const lang = currentLang();

  switch (action) {
    case 'refresh':
      await refreshInspect(false);
      break;
    case 'switch-tab':
      state.activeTab = btn.dataset.tab || 'site';
      render();
      break;
    case 'set-scope':
      state.scope = btn.dataset.scope || 'domain-suffix';
      render();
      break;
    case 'copy-cmd':
      await copyText('install_cmd', btn.dataset.copy || '');
      break;
    case 'copy-host':
      await copyText('host', btn.dataset.copy || '');
      break;
    case 'toggle-subhosts':
      state.expandedSubHosts = !state.expandedSubHosts;
      render();
      break;
    case 'toggle-connections':
      state.expandedConnections = !state.expandedConnections;
      render();
      break;
    case 'toggle-group': {
      const name = btn.dataset.group;
      if (state.expandedGroups.has(name)) state.expandedGroups.delete(name);
      else state.expandedGroups.add(name);
      render();
      break;
    }
    case 'toggle-add-rule':
      state.showAddRule = !state.showAddRule;
      render();
      break;
    case 'set-mode': {
      const mode = btn.dataset.mode;
      const modeLabel = t(
        lang,
        mode === 'rule' ? 'modeRule' : mode === 'global' ? 'modeGlobal' : 'modeDirect'
      );
      await runMutation(
        () => sendMessage('set_mode', { mode }),
        t(lang, 'toastModeChanged', { mode: modeLabel }),
        false
      );
      break;
    }
    case 'apply-site-policy':
    case 'quick-proxy': {
      const policy = btn.dataset.policy;
      const site = state.inspect?.site;
      if (!policy || !site) break;
      const payload = scopePayloadForSite(site);
      await runMutation(
        () =>
          sendMessage('set_site_rule', {
            match_type: state.scope,
            payload,
            policy,
            close_connections: true,
          }),
        (res) =>
          res?.closed_connections > 0
            ? t(lang, 'toastRuleAppliedClosed', {
                target: payload,
                policy,
                closed: res.closed_connections,
              })
            : t(lang, 'toastRuleApplied', { target: payload, policy }),
        true
      );
      break;
    }
    case 'quick-default': {
      const site = state.inspect?.site;
      const rule = findExactScopeRule(site);
      if (!rule) break;
      const target = rule.payload || site.host;
      await runMutation(
        () => sendMessage('remove_site_rule', { rule_id: rule.id, close_connections: true }),
        t(lang, 'toastRuleRemoved', { target }),
        true
      );
      break;
    }
    case 'subhost-rule': {
      const host = btn.dataset.host;
      const policy = btn.dataset.policy;
      if (!host || !policy) break;
      await runMutation(
        () =>
          sendMessage('set_site_rule', {
            match_type: 'domain',
            payload: host,
            policy,
            close_connections: true,
          }),
        (res) =>
          res?.closed_connections > 0
            ? t(lang, 'toastRuleAppliedClosed', {
                target: host,
                policy,
                closed: res.closed_connections,
              })
            : t(lang, 'toastRuleApplied', { target: host, policy }),
        true
      );
      break;
    }
    case 'remove-rule': {
      const ruleId = btn.dataset.ruleId;
      if (!ruleId) break;
      await runMutation(
        () => sendMessage('remove_site_rule', { rule_id: ruleId, close_connections: true }),
        t(lang, 'toastRuleRemoved', { target: state.inspect?.site?.host || '' }),
        true
      );
      break;
    }
    case 'toggle-rule': {
      const ruleId = btn.dataset.ruleId;
      const enabled = btn.dataset.enabled === 'true';
      if (!ruleId) break;
      await runMutation(
        () => sendMessage('toggle_site_rule', { rule_id: ruleId, enabled, close_connections: true }),
        (res) =>
          t(lang, 'toastRuleToggled', {
            state: t(lang, enabled ? 'stateEnabled' : 'statePaused'),
            rule: res?.rule || '',
          }),
        true
      );
      break;
    }
    case 'select-node': {
      const group = btn.dataset.group;
      const node = btn.dataset.node;
      if (!group || !node) break;
      await runMutation(
        () => sendMessage('select_node', { group, node }),
        t(lang, 'toastNodeSelected', { group, node }),
        false
      );
      break;
    }
    case 'test-group-delay': {
      const group = btn.dataset.group;
      if (!group || state.testingGroup) break;
      state.testingGroup = group;
      render();
      try {
        await sendMessage('test_group_delay', { group });
        await refreshInspect(true);
        showToast(t(lang, 'toastDelayed'));
      } catch (error) {
        showToast(`${t(lang, 'toastErrorPrefix')}${error?.message || error}`, true);
      } finally {
        state.testingGroup = null;
        render();
      }
      break;
    }
    case 'close-connection': {
      const id = btn.dataset.connId;
      if (!id) break;
      await runMutation(
        () => sendMessage('close_connections', { id }),
        t(lang, 'toastClosedCount', { count: 1 }),
        false
      );
      break;
    }
    case 'close-site-connections': {
      const ids = (state.inspect?.site?.live_connections || []).map((c) => c.id);
      if (ids.length === 0) break;
      await runMutation(
        () => sendMessage('close_connections', { ids }),
        (res) => t(lang, 'toastClosedCount', { count: res?.closed ?? ids.length }),
        false
      );
      break;
    }
    case 'start-core':
      await runMutation(() => sendMessage('start_core', {}), t(lang, 'toastStarted'), false);
      break;
    case 'toggle-auto-reload': {
      const next = !state.prefs.autoReloadOnRuleChange;
      state.prefs = await sendMessage('set_prefs', { autoReloadOnRuleChange: next });
      render();
      break;
    }
    case 'cycle-theme': {
      const order = ['sync', 'light', 'dark'];
      const next = order[(order.indexOf(state.prefs.themeOverride) + 1) % order.length];
      state.prefs = await sendMessage('set_prefs', { themeOverride: next });
      applyThemeAndAccent();
      render();
      break;
    }
    case 'toggle-lang': {
      const next = currentLang() === 'zh-CN' ? 'en' : 'zh-CN';
      state.prefs = await sendMessage('set_prefs', { languageOverride: next });
      applyThemeAndAccent();
      render();
      break;
    }
  }
});

(async function init() {
  try {
    state.prefs = await sendMessage('get_prefs');
  } catch {
    // Fallback to default preferences.
  }
  applyThemeAndAccent();
  render();
  await refreshInspect(false);
})();
