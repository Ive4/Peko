import {
  DEFAULT_EXTENSION_ID,
  buildInstallCommand,
  classifyNativeError,
  formatBytes,
  formatDelay,
} from '../shared/domain.js';
import { icon } from '../shared/brand.js';
import { resolveLanguage, t } from '../shared/i18n.js';

const state = {
  loading: true,
  busy: false,
  scope: 'domain-suffix', // 'domain-suffix' | 'domain' | 'ip-cidr'
  expandedSubHosts: null,
  expandedConnections: null,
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
  }, 2400);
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
        const subHosts = state.inspect.sub_hosts || [];
        state.expandedSubHosts = subHosts.length > 0;
      }
      if (state.expandedConnections === null) {
        const site = state.inspect.site;
        state.expandedConnections = Boolean(
          (site?.live_connections || []).length > 0 || (site?.recent_history || []).length > 0
        );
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

function renderOnboardingOrOffline(lang) {
  if (state.errorCode === 'host_not_found') {
    const extId = chrome?.runtime?.id || DEFAULT_EXTENSION_ID;
    const cmd = buildInstallCommand(extId);
    const copied = state.copiedKey === 'install_cmd';
    return `
      <section class="panel state-panel">
        <h2 class="state-title">${esc(t(lang, 'hostMissingTitle'))}</h2>
        <p class="state-desc">${esc(t(lang, 'hostMissingBody'))}</p>
        <div class="cmd-box">
          <code class="cmd-text mono">${esc(cmd)}</code>
          <button type="button" class="mini-btn" data-action="copy-cmd" data-copy="${esc(cmd)}">
            ${esc(copied ? t(lang, 'copied') : t(lang, 'copyCommand'))}
          </button>
        </div>
        <div class="state-actions">
          <button type="button" class="primary-btn" data-action="reconnect">
            <span>${esc(t(lang, 'retryConnect'))}</span>
          </button>
        </div>
        <div class="muted-note">${esc(t(lang, 'hostMissingTip', { flag: '__FLAG__' })).replace('__FLAG__', '<code class="mono nowrap inline-code">--extension-id</code>')}</div>
      </section>
    `;
  }

  return `
    <section class="panel state-panel">
      <h2 class="state-title">${esc(t(lang, 'offlineTitle'))}</h2>
      <p class="state-desc">${esc(t(lang, 'offlineBody'))}</p>
      ${
        state.errorMessage && state.errorCode !== 'peko_not_running'
          ? `<div class="inline-notice is-info">${esc(state.errorMessage)}</div>`
          : ''
      }
      <div class="state-actions">
        <button type="button" class="primary-btn" data-action="reconnect">
          <span>${esc(t(lang, 'retry'))}</span>
        </button>
      </div>
    </section>
  `;
}

function renderFailurePrompt(lang, site, proxyPolicy, protectedLock) {
  const mainError = state.tab?.mainError;
  const failedSet = new Set(state.tab?.failedHosts || []);
  const mainFailed = Boolean(
    (mainError && mainError.host === site.host) || failedSet.has(site.host)
  );
  const isBlocked = site.verdict === 'reject';

  if (!mainFailed && !isBlocked) return '';

  let hintKey = 'failDirectHint';
  let primaryAction = 'quick-proxy';
  let primaryLabel = t(lang, 'switchToProxy');
  let primaryDisabled = !proxyPolicy || protectedLock || state.busy;
  let secondaryAction = null;
  let secondaryLabel = null;

  if (isBlocked) {
    hintKey = 'failRejectHint';
    secondaryAction = 'apply-site-policy';
    secondaryLabel = t(lang, 'switchToDirect');
  } else if (site.verdict === 'proxy') {
    hintKey = 'failProxyHint';
    primaryAction = 'apply-site-policy';
    primaryLabel = t(lang, 'switchToDirect');
    primaryDisabled = protectedLock || state.busy;
  }

  const errCode = mainFailed && mainError?.error ? mainError.error.replace(/^net::/, '') : '';

  return `
    <section class="alert-banner ${isBlocked ? 'is-danger' : 'is-warning'}" role="alert">
      <div class="alert-head">
        ${icon('alert')}
        <div class="alert-copy">
          <div class="alert-title">${esc(t(lang, 'failTitle'))}${errCode ? `<span class="alert-code mono">${esc(errCode)}</span>` : ''}</div>
          <div class="alert-desc">${esc(t(lang, hintKey))}</div>
        </div>
      </div>
      <div class="alert-actions">
        ${
          secondaryAction
            ? `<button type="button" class="secondary-btn"
                data-action="${secondaryAction}"
                data-policy="DIRECT"
                ${protectedLock || state.busy ? 'disabled' : ''}>
                ${esc(secondaryLabel)}
              </button>`
            : ''
        }
        <button type="button" class="primary-btn"
          data-action="${primaryAction}"
          data-policy="${primaryAction === 'quick-proxy' ? esc(proxyPolicy || '') : 'DIRECT'}"
          ${primaryDisabled ? 'disabled' : ''}>
          ${esc(primaryLabel)}
        </button>
      </div>
    </section>
  `;
}

function renderSiteView(lang) {
  const peko = state.inspect.peko;
  const site = state.inspect.site;
  const protectedLock = Boolean(peko.protected);
  const failedSet = new Set(state.tab?.failedHosts || []);

  if (!peko.running) {
    return `
      <section class="panel state-panel">
        <h2 class="state-title">${esc(t(lang, 'coreStoppedTitle'))}</h2>
        <p class="state-desc">${esc(t(lang, 'coreStoppedBody'))}</p>
        <div class="state-actions">
          <button type="button" class="primary-btn" data-action="start-core" ${protectedLock || state.busy ? 'disabled' : ''}>
            ${icon('power')}
            <span>${esc(state.busy ? t(lang, 'startingCore') : t(lang, 'startCore'))}</span>
          </button>
        </div>
      </section>
    `;
  }

  if (!site) {
    return `
      <section class="panel state-panel">
        <h2 class="state-title">${esc(t(lang, 'nonWebTitle'))}</h2>
        <p class="state-desc">${esc(t(lang, 'nonWebBody'))}</p>
      </section>
    `;
  }

  const favUrl = state.tab?.favIconUrl || '';
  const hasFavicon = /^https?:\/\//i.test(favUrl);
  const outboundTarget = site.effective_outbound || site.effective_policy || '';
  const delayMs = lookupOutboundDelay(outboundTarget);
  const delayText = formatDelay(delayMs);
  const delayClass = delayMs ? (delayMs <= 220 ? 'is-good' : delayMs >= 600 ? 'is-slow' : '') : '';
  const showOutboundName =
    outboundTarget &&
    !(site.verdict === 'direct' && outboundTarget === 'DIRECT') &&
    !(site.verdict === 'reject' && (outboundTarget === 'REJECT' || outboundTarget === 'REJECT-DROP'));

  const trafficSummary =
    site.live_count > 0
      ? t(lang, 'liveTrafficSummary', {
          count: site.live_count,
          up: formatBytes(site.live_upload),
          down: formatBytes(site.live_download),
        })
      : '';

  const showScopeToggle = !site.is_ip && site.host && site.root_domain && site.host !== site.root_domain;
  const currentOverride = findExactScopeRule(site);
  const activePolicy = currentOverride?.enabled ? currentOverride.policy : null;
  const proxyPolicy = defaultProxyPolicy();
  const isDirectActive = activePolicy === 'DIRECT';
  const isRejectActive = activePolicy === 'REJECT' || activePolicy === 'REJECT-DROP';
  const isDefaultActive = !currentOverride;
  const isProxyActive = Boolean(activePolicy && !isDirectActive && !isRejectActive);

  const subHosts = [...(state.inspect.sub_hosts || [])].sort((a, b) => {
    const af = failedSet.has(a.host) ? 0 : 1;
    const bf = failedSet.has(b.host) ? 0 : 1;
    return af - bf;
  });
  const failedSubCount = subHosts.filter((item) => failedSet.has(item.host)).length;
  const conns = site.live_connections || [];
  const recentHistory = site.recent_history || [];
  const ruleLine = [site.effective_rule, site.effective_rule_payload].filter(Boolean).join(' · ');

  const parts = [];

  if (protectedLock) {
    parts.push(`
      <div class="guard-strip">
        ${icon('shield')}
        <span>${esc(t(lang, 'guardNotice'))}</span>
      </div>
    `);
  }

  parts.push(`
    <section class="panel site-panel">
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
            ${
              showScopeToggle
                ? `<div class="scope-switch" role="group">
                    <button type="button" class="scope-btn ${state.scope === 'domain-suffix' ? 'is-active' : ''}" data-action="set-scope" data-scope="domain-suffix" title="*.${esc(site.root_domain)}">${esc(t(lang, 'scopeRoot'))}</button>
                    <button type="button" class="scope-btn ${state.scope === 'domain' ? 'is-active' : ''}" data-action="set-scope" data-scope="domain" title="${esc(site.host)}">${esc(t(lang, 'scopeHost'))}</button>
                  </div>`
                : ''
            }
          </div>
          <div class="site-status-row">
            ${renderVerdictPill(lang, site.verdict)}
            ${showOutboundName ? `<span class="outbound-name truncate" title="${esc(outboundTarget)}">${esc(outboundTarget)}</span>` : ''}
            ${delayText ? `<span class="delay-badge tabular ${delayClass}">${esc(delayText)}</span>` : ''}
            ${trafficSummary ? `<span class="traffic-inline tabular truncate">${esc(trafficSummary)}</span>` : ''}
          </div>
          ${
            ruleLine
              ? `<div class="site-rule-row">
                  <span class="site-rule-label">${esc(t(lang, 'ruleMatchedLabel'))}:</span>
                  <span class="site-rule-value mono truncate" title="${esc(ruleLine)}">${esc(ruleLine)}</span>
                </div>`
              : ''
          }
        </div>
      </div>

      ${
        site.pac_bypassed
          ? `<div class="inline-notice">${icon('alert')}<span>${esc(t(lang, 'pacBypassNotice'))}</span></div>`
          : ''
      }

      <div class="access-grid" role="group" aria-label="Site access control">
        <button type="button"
          class="access-btn ${isDefaultActive ? 'is-active' : ''}"
          data-action="quick-default"
          ${isDefaultActive || protectedLock || state.busy ? 'disabled' : ''}>
          ${esc(t(lang, 'quickDefault'))}
        </button>
        <button type="button"
          class="access-btn is-direct ${isDirectActive ? 'is-active' : ''}"
          data-action="apply-site-policy"
          data-policy="DIRECT"
          ${protectedLock || state.busy ? 'disabled' : ''}>
          ${esc(t(lang, 'quickDirect'))}
        </button>
        <button type="button"
          class="access-btn is-proxy ${isProxyActive ? 'is-active' : ''}"
          data-action="quick-proxy"
          data-policy="${esc(proxyPolicy || '')}"
          ${!proxyPolicy || protectedLock || state.busy ? 'disabled' : ''}>
          ${esc(t(lang, 'quickProxy'))}
        </button>
        <button type="button"
          class="access-btn is-reject ${isRejectActive ? 'is-active' : ''}"
          data-action="apply-site-policy"
          data-policy="REJECT"
          ${protectedLock || state.busy ? 'disabled' : ''}>
          ${esc(t(lang, 'quickReject'))}
        </button>
      </div>
    </section>
  `);

  const failurePrompt = renderFailurePrompt(lang, site, proxyPolicy, protectedLock);
  if (failurePrompt) {
    parts.push(failurePrompt);
  }

  if (subHosts.length > 0) {
    parts.push(`
      <section class="panel">
        <button type="button" class="collapse-toggle"
          data-action="toggle-subhosts"
          aria-expanded="${Boolean(state.expandedSubHosts)}">
          <span class="collapse-left">
            <span class="panel-title">${esc(t(lang, 'subHostsTitle'))}</span>
            <span class="count-pill tabular">${subHosts.length}</span>
            ${failedSubCount > 0 ? `<span class="count-pill is-warn tabular">${failedSubCount} ${esc(t(lang, 'badgeFailed'))}</span>` : ''}
          </span>
          <span class="collapse-chevron">${icon('chevron')}</span>
        </button>
        ${
          state.expandedSubHosts
            ? `<div class="section-body">
                ${subHosts
                  .map((item) => {
                    const hasErr = failedSet.has(item.host);
                    const verdictCls = hasErr
                      ? 'is-unknown'
                      : item.verdict === 'direct'
                        ? 'is-direct'
                        : item.verdict === 'reject'
                          ? 'is-reject'
                          : item.verdict === 'proxy'
                            ? 'is-proxy'
                            : 'is-unknown';
                    const routeText =
                      item.verdict === 'direct'
                        ? t(lang, 'verdictDirect')
                        : item.verdict === 'reject'
                          ? t(lang, 'verdictReject')
                          : item.outbound || item.policy || t(lang, 'verdictProxy');
                    const metaText = [
                      routeText,
                      item.bytes_total > 0 ? formatBytes(item.bytes_total) : '',
                    ]
                      .filter(Boolean)
                      .join(' · ');
                    return `
                      <div class="subhost-row ${hasErr ? 'is-failed' : ''}">
                        <div class="subhost-info">
                          <div class="subhost-top">
                            <span class="status-dot ${verdictCls}"></span>
                            <span class="subhost-domain mono truncate" title="${esc(item.host)}">${esc(item.host)}</span>
                            ${hasErr ? `<span class="error-tag">${esc(t(lang, 'badgeFailed'))}</span>` : ''}
                          </div>
                          <div class="subhost-sub truncate">${esc(metaText)}</div>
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
                                  title="${esc(t(lang, 'quickDefault'))}"
                                  ${protectedLock || state.busy ? 'disabled' : ''}>
                                  ${esc(t(lang, 'quickDefault'))}
                                </button>`
                              : ''
                          }
                        </div>
                      </div>
                    `;
                  })
                  .join('')}
              </div>`
            : ''
        }
      </section>
    `);
  }

  if (conns.length > 0 || site.live_count > 0 || recentHistory.length > 0) {
    const showLive = conns.length > 0 || site.live_count > 0;
    const sectionTitle = showLive ? t(lang, 'connectionsTitle') : t(lang, 'recentRequestsTitle');
    const sectionCount = showLive ? site.live_count : recentHistory.length;
    parts.push(`
      <section class="panel">
        <button type="button" class="collapse-toggle"
          data-action="toggle-connections"
          aria-expanded="${Boolean(state.expandedConnections)}">
          <span class="collapse-left">
            <span class="panel-title">${esc(sectionTitle)}</span>
            <span class="count-pill tabular">${sectionCount}</span>
          </span>
          <span class="collapse-chevron">${icon('chevron')}</span>
        </button>
        ${
          state.expandedConnections
            ? `<div class="section-body">
                ${
                  showLive
                    ? conns
                        .map((c) => {
                          const target = `${c.host}${c.destination_port ? `:${c.destination_port}` : ''}`;
                          const meta = [
                            c.outbound || c.policy,
                            `↓${formatBytes(c.download)} ↑${formatBytes(c.upload)}`,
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
                        .join('')
                    : recentHistory
                        .map((item) => {
                          const failedOutcome = item.outcome && item.outcome !== 'Connected' && item.outcome !== 'Ok';
                          const meta = [
                            item.outbound || item.policy,
                            [item.rule, item.rule_payload].filter(Boolean).join(' '),
                          ]
                            .filter(Boolean)
                            .join(' · ');
                          return `
                            <div class="conn-row ${failedOutcome ? 'is-failed' : ''}">
                              <div class="conn-main">
                                <div class="subhost-top">
                                  <span class="conn-host mono truncate" title="${esc(item.host)}">${esc(item.host)}</span>
                                  ${failedOutcome ? `<span class="error-tag">${esc(t(lang, 'outcomeFailed'))}</span>` : ''}
                                </div>
                                <div class="conn-meta tabular truncate" title="${esc(meta)}">${esc(meta)}</div>
                              </div>
                            </div>
                          `;
                        })
                        .join('')
                }
                ${
                  conns.length > 1
                    ? `<div class="form-actions">
                        <button type="button" class="mini-btn is-danger"
                          data-action="close-site-connections"
                          ${protectedLock || state.busy ? 'disabled' : ''}>
                          ${esc(t(lang, 'connectionsCloseAll'))}
                        </button>
                      </div>`
                    : ''
                }
              </div>`
            : ''
        }
      </section>
    `);
  }

  return parts.join('');
}

function renderFooter(lang) {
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
      <button type="button" class="reload-toggle" data-action="toggle-auto-reload"
        title="${esc(t(lang, 'footerAutoReload'))}">
        <span class="switch-pill is-sm ${state.prefs.autoReloadOnRuleChange ? 'is-on' : ''}"></span>
        <span>${esc(t(lang, 'autoReloadLabel'))}</span>
      </button>
      <div class="footer-right">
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
  const hasSite = Boolean(!state.errorCode && state.inspect?.connected && state.inspect?.peko?.running && state.inspect?.site);
  const site = state.inspect?.site;
  const hasRichContent = Boolean(
    hasSite &&
      ((state.inspect?.sub_hosts || []).length > 0 ||
        (site?.live_connections || []).length > 0 ||
        (site?.recent_history || []).length > 0 ||
        (state.tab?.mainError && state.tab.mainError.host === site?.host))
  );
  root.className = hasSite
    ? hasRichContent
      ? 'app-shell is-site is-rich'
      : 'app-shell is-site'
    : 'app-shell';

  let bodyHtml = '';
  if (state.loading && !state.inspect && !state.errorCode) {
    bodyHtml = `
      <div class="panel" style="display:flex;flex-direction:column;gap:8px;">
        <div class="skeleton" style="width:52%;"></div>
        <div class="skeleton" style="width:100%;height:34px;"></div>
      </div>
    `;
  } else if (state.errorCode || !state.inspect?.connected) {
    bodyHtml = renderOnboardingOrOffline(lang);
  } else {
    bodyHtml = renderSiteView(lang);
  }

  root.innerHTML = `
    <main class="app-main">${bodyHtml}</main>
    ${renderFooter(lang)}
    <div class="toast ${state.toast ? 'is-visible' : ''} ${state.toast?.isError ? 'is-error' : ''}" role="status">
      <span class="truncate">${esc(state.toast?.message || '')}</span>
    </div>
  `;

  const favImg = root.querySelector('[data-favicon-img]');
  if (favImg) {
    favImg.addEventListener('error', () => {
      const wrap = root.querySelector('[data-favicon-wrap]');
      if (wrap) wrap.innerHTML = icon('globe');
    });
  }
}

document.addEventListener('click', async (event) => {
  const btn = event.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.dataset.action;
  const lang = currentLang();

  switch (action) {
    case 'reconnect':
      await refreshInspect(false);
      break;
    case 'set-scope':
      state.scope = btn.dataset.scope || 'domain-suffix';
      render();
      break;
    case 'copy-cmd':
      await copyText('install_cmd', btn.dataset.copy || '');
      break;
    case 'toggle-subhosts':
      state.expandedSubHosts = !state.expandedSubHosts;
      render();
      break;
    case 'toggle-connections':
      state.expandedConnections = !state.expandedConnections;
      render();
      break;
    case 'apply-site-policy':
    case 'quick-proxy': {
      const policy = btn.dataset.policy;
      const site = state.inspect?.site;
      if (!policy || !site) break;
      const payload = scopePayloadForSite(site);
      const label =
        policy === 'DIRECT'
          ? t(lang, 'quickDirect')
          : policy === 'REJECT'
            ? t(lang, 'quickReject')
            : t(lang, 'quickProxy');
      await runMutation(
        () =>
          sendMessage('set_site_rule', {
            match_type: state.scope,
            payload,
            policy,
            close_connections: true,
          }),
        t(lang, 'toastSwitched', { target: payload, policy: label }),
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
        t(lang, 'toastRestored', { target }),
        true
      );
      break;
    }
    case 'subhost-rule': {
      const host = btn.dataset.host;
      const policy = btn.dataset.policy;
      if (!host || !policy) break;
      const label = policy === 'DIRECT' ? t(lang, 'quickDirect') : t(lang, 'quickProxy');
      await runMutation(
        () =>
          sendMessage('set_site_rule', {
            match_type: 'domain',
            payload: host,
            policy,
            close_connections: true,
          }),
        t(lang, 'toastSwitched', { target: host, policy: label }),
        true
      );
      break;
    }
    case 'remove-rule': {
      const ruleId = btn.dataset.ruleId;
      if (!ruleId) break;
      await runMutation(
        () => sendMessage('remove_site_rule', { rule_id: ruleId, close_connections: true }),
        t(lang, 'toastRestored', { target: state.inspect?.site?.host || '' }),
        true
      );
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
