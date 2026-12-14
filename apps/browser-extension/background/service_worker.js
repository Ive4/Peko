import {
  NATIVE_HOST_NAME,
  classifyNativeError,
  extractHostFromUrl,
  isInspectableUrl,
} from '../shared/domain.js';

const MAX_HOSTS_PER_TAB = 100;
const DEFAULT_PREFS = {
  autoReloadOnRuleChange: true,
  themeOverride: 'sync', // 'sync' | 'light' | 'dark'
  languageOverride: 'sync', // 'sync' | 'zh-CN' | 'en'
};

/** @type {Map<number, Map<string, { count: number, failed: boolean, lastSeen: number }>>} */
const tabHosts = new Map();

let nativePort = null;
let nextRequestId = 1;
/** @type {Map<number, { resolve: Function, reject: Function, timer: any }>} */
const pendingRequests = new Map();
let badgeUpdateTimer = null;

function ensurePort() {
  if (nativePort) return nativePort;
  const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  port.onMessage.addListener((message) => {
    const id = message?.id;
    const entry = pendingRequests.get(id);
    if (!entry) return;
    clearTimeout(entry.timer);
    pendingRequests.delete(id);
    if (message.ok) {
      entry.resolve(message.data);
    } else {
      const err = new Error(message.error || 'Native host command failed');
      err.code = message.code || classifyNativeError(err.message);
      entry.reject(err);
    }
  });
  port.onDisconnect.addListener(() => {
    const lastError = chrome.runtime.lastError?.message || 'Native messaging host disconnected';
    const code = classifyNativeError(lastError);
    nativePort = null;
    for (const [id, entry] of pendingRequests.entries()) {
      clearTimeout(entry.timer);
      pendingRequests.delete(id);
      const err = new Error(lastError);
      err.code = code;
      entry.reject(err);
    }
  });
  nativePort = port;
  return port;
}

function callNative(action, payload = {}, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    let port;
    try {
      port = ensurePort();
    } catch (error) {
      const err = new Error(error?.message || 'Native messaging unavailable');
      err.code = classifyNativeError(err.message);
      reject(err);
      return;
    }

    const id = nextRequestId++;
    const timer = setTimeout(() => {
      pendingRequests.delete(id);
      const err = new Error(`Request "${action}" timed out`);
      err.code = 'timeout';
      reject(err);
    }, timeoutMs);

    pendingRequests.set(id, { resolve, reject, timer });
    try {
      port.postMessage({ id, action, payload });
    } catch (error) {
      clearTimeout(timer);
      pendingRequests.delete(id);
      const err = new Error(error?.message || 'Failed to send message to native host');
      err.code = classifyNativeError(err.message);
      nativePort = null;
      reject(err);
    }
  });
}

function recordTabHost(tabId, url, failed = false) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  const host = extractHostFromUrl(url);
  if (!host) return;
  let map = tabHosts.get(tabId);
  if (!map) {
    map = new Map();
    tabHosts.set(tabId, map);
  }
  const existing = map.get(host);
  if (existing) {
    existing.count += 1;
    if (failed) existing.failed = true;
    existing.lastSeen = Date.now();
  } else {
    if (map.size >= MAX_HOSTS_PER_TAB) {
      const oldestKey = map.keys().next().value;
      if (oldestKey !== undefined) map.delete(oldestKey);
    }
    map.set(host, { count: 1, failed, lastSeen: Date.now() });
  }
}

function getTabSubHosts(tabId, mainHost) {
  const map = tabHosts.get(tabId);
  if (!map) return [];
  const hosts = [];
  for (const host of map.keys()) {
    if (host !== mainHost) {
      hosts.push(host);
    }
  }
  return hosts;
}

function getTabFailedHosts(tabId) {
  const map = tabHosts.get(tabId);
  if (!map) return [];
  const failed = [];
  for (const [host, meta] of map.entries()) {
    if (meta.failed) failed.push(host);
  }
  return failed;
}

if (chrome.webRequest) {
  chrome.webRequest.onBeforeRequest.addListener(
    (details) => {
      if (details.tabId < 0) return;
      if (details.type === 'main_frame') {
        tabHosts.set(details.tabId, new Map());
        recordTabHost(details.tabId, details.url, false);
      } else {
        recordTabHost(details.tabId, details.url, false);
      }
    },
    { urls: ['<all_urls>'] }
  );

  chrome.webRequest.onErrorOccurred.addListener(
    (details) => {
      if (details.tabId < 0) return;
      if (details.error === 'net::ERR_ABORTED') return;
      recordTabHost(details.tabId, details.url, true);
    },
    { urls: ['<all_urls>'] }
  );
}

chrome.tabs.onRemoved.addListener((tabId) => {
  tabHosts.delete(tabId);
});

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab || null;
}

async function setBadge(tabId, text, color, title) {
  try {
    await chrome.action.setBadgeText({ tabId, text });
    if (color) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color });
    }
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ tabId, color: '#ffffff' });
    }
    if (title) {
      await chrome.action.setTitle({ tabId, title });
    }
  } catch {
    // Tab may have closed while updating badge.
  }
}

async function refreshActiveTabBadge() {
  const tab = await getActiveTab();
  if (!tab?.id) return;
  const tabId = tab.id;
  const url = tab.url || '';
  const host = extractHostFromUrl(url);

  try {
    const data = await callNative('inspect', {
      url: isInspectableUrl(url) ? url : null,
      host,
      sub_hosts: host ? getTabSubHosts(tabId, host) : [],
    });

    if (!data?.connected) {
      await setBadge(tabId, '!', '#6e6e73', 'Peko Companion — Peko not running');
      return;
    }
    const peko = data.peko;
    if (!peko?.running) {
      await setBadge(tabId, '!', '#6e6e73', 'Peko Companion — Core stopped');
      return;
    }
    if (!data.site) {
      await setBadge(tabId, '', '#6e6e73', `Peko Companion — ${peko.mode.toUpperCase()}`);
      return;
    }

    const site = data.site;
    const outbound = site.effective_outbound || site.effective_policy || '';
    const ruleSummary = site.effective_rule
      ? ` (${site.effective_rule}${site.effective_rule_payload ? `, ${site.effective_rule_payload}` : ''})`
      : '';
    if (site.verdict === 'direct') {
      await setBadge(tabId, 'D', '#167940', `Peko · Direct${ruleSummary}`);
    } else if (site.verdict === 'reject') {
      await setBadge(tabId, '×', '#c82626', `Peko · Reject${ruleSummary}`);
    } else if (site.verdict === 'proxy') {
      await setBadge(
        tabId,
        'P',
        '#0066cc',
        `Peko · ${outbound || 'Proxy'}${ruleSummary}`
      );
    } else {
      await setBadge(tabId, '?', '#9e4f06', `Peko · ${site.host}`);
    }
  } catch (error) {
    if (error?.code === 'host_not_found') {
      await setBadge(tabId, '!', '#6e6e73', 'Peko Companion — Setup required');
    } else {
      await setBadge(tabId, '!', '#6e6e73', 'Peko Companion — Disconnected');
    }
  }
}

function scheduleBadgeRefresh(delayMs = 220) {
  clearTimeout(badgeUpdateTimer);
  badgeUpdateTimer = setTimeout(() => {
    refreshActiveTabBadge();
  }, delayMs);
}

chrome.tabs.onActivated.addListener(() => scheduleBadgeRefresh(100));
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (tab?.active && (changeInfo.url || changeInfo.status === 'complete')) {
    scheduleBadgeRefresh(200);
  }
});

async function getPrefs() {
  try {
    const stored = await chrome.storage.local.get('peko_prefs');
    return { ...DEFAULT_PREFS, ...(stored.peko_prefs || {}) };
  } catch {
    return { ...DEFAULT_PREFS };
  }
}

async function setPrefs(patch) {
  const next = { ...(await getPrefs()), ...(patch || {}) };
  try {
    await chrome.storage.local.set({ peko_prefs: next });
  } catch {
    // Ignore storage quota errors in mock contexts.
  }
  return next;
}

async function handleInspectForActiveTab() {
  const tab = await getActiveTab();
  const url = tab?.url || '';
  const inspectable = isInspectableUrl(url);
  const host = inspectable ? extractHostFromUrl(url) : null;
  const subHosts = tab?.id && host ? getTabSubHosts(tab.id, host) : [];
  const failedHosts = tab?.id ? getTabFailedHosts(tab.id) : [];

  const data = await callNative('inspect', {
    url: inspectable ? url : null,
    host,
    sub_hosts: subHosts,
  });

  scheduleBadgeRefresh(50);

  return {
    tab: tab
      ? {
          id: tab.id,
          url,
          title: tab.title || '',
          favIconUrl: tab.favIconUrl || '',
          inspectable,
          host,
          failedHosts,
        }
      : null,
    inspect: data,
  };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    switch (message?.type) {
      case 'get_active_inspect': {
        return await handleInspectForActiveTab();
      }
      case 'get_prefs': {
        return await getPrefs();
      }
      case 'set_prefs': {
        return await setPrefs(message.payload);
      }
      case 'set_site_rule': {
        const res = await callNative('set_site_rule', message.payload);
        scheduleBadgeRefresh(80);
        return res;
      }
      case 'remove_site_rule': {
        const res = await callNative('remove_site_rule', message.payload);
        scheduleBadgeRefresh(80);
        return res;
      }
      case 'toggle_site_rule': {
        const res = await callNative('toggle_site_rule', message.payload);
        scheduleBadgeRefresh(80);
        return res;
      }
      case 'set_mode': {
        const res = await callNative('set_mode', message.payload);
        scheduleBadgeRefresh(80);
        return res;
      }
      case 'select_node': {
        const res = await callNative('select_node', message.payload);
        scheduleBadgeRefresh(80);
        return res;
      }
      case 'close_connections': {
        return await callNative('close_connections', message.payload);
      }
      case 'test_group_delay': {
        return await callNative('test_group_delay', message.payload, 30000);
      }
      case 'start_core': {
        const res = await callNative('start_core', {}, 30000);
        scheduleBadgeRefresh(150);
        return res;
      }
      case 'reload_active_tab': {
        const tab = await getActiveTab();
        if (tab?.id && isInspectableUrl(tab.url)) {
          await chrome.tabs.reload(tab.id);
        }
        return { reloaded: true };
      }
      default:
        throw new Error(`Unknown message type: ${message?.type}`);
    }
  })()
    .then((data) => sendResponse({ ok: true, data }))
    .catch((error) =>
      sendResponse({
        ok: false,
        code: error?.code || classifyNativeError(error?.message),
        error: error?.message || String(error),
      })
    );
  return true;
});
