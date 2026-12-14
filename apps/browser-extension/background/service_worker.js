import { drawToolbarIcon } from '../shared/brand.js';
import {
  NATIVE_HOST_NAME,
  classifyNativeError,
  extractHostFromUrl,
  isInspectableUrl,
} from '../shared/domain.js';

const MAX_HOSTS_PER_TAB = 100;
const NATIVE_IDLE_DISCONNECT_MS = 2500;
const DEFAULT_PREFS = {
  autoReloadOnRuleChange: true,
  themeOverride: 'sync', // 'sync' | 'light' | 'dark'
  languageOverride: 'sync', // 'sync' | 'zh-CN' | 'en'
};

/** @type {Map<number, Map<string, { count: number, failed: boolean, lastSeen: number }>>} */
const tabHosts = new Map();
/** @type {Map<number, { host: string, error: string, timestamp: number }>} */
const tabMainErrors = new Map();

let nativePort = null;
let nextRequestId = 1;
/** @type {Map<number, { resolve: Function, reject: Function, timer: any }>} */
const pendingRequests = new Map();
let badgeUpdateTimer = null;
let idleDisconnectTimer = null;

function clearIdleDisconnect() {
  if (idleDisconnectTimer !== null) {
    clearTimeout(idleDisconnectTimer);
    idleDisconnectTimer = null;
  }
}

function scheduleIdleDisconnect() {
  clearIdleDisconnect();
  if (!nativePort || pendingRequests.size > 0) return;
  idleDisconnectTimer = setTimeout(() => {
    idleDisconnectTimer = null;
    if (nativePort && pendingRequests.size === 0) {
      const port = nativePort;
      nativePort = null;
      try {
        port.disconnect();
      } catch {
        // Ignore errors if browser already closed the port.
      }
    }
  }, NATIVE_IDLE_DISCONNECT_MS);
}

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
    scheduleIdleDisconnect();
  });
  port.onDisconnect.addListener(() => {
    clearIdleDisconnect();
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
    clearIdleDisconnect();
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
      scheduleIdleDisconnect();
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
        tabMainErrors.delete(details.tabId);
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
      if (details.type === 'main_frame') {
        const host = extractHostFromUrl(details.url);
        if (host) {
          tabMainErrors.set(details.tabId, {
            host,
            error: details.error || 'net::ERR_FAILED',
            timestamp: Date.now(),
          });
          scheduleBadgeRefresh(50);
        }
      }
    },
    { urls: ['<all_urls>'] }
  );
}

chrome.tabs.onRemoved.addListener((tabId) => {
  tabHosts.delete(tabId);
  tabMainErrors.delete(tabId);
});

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab || null;
}

function buildActionImageData(status) {
  if (typeof OffscreenCanvas === 'undefined') return null;
  const imageData = {};
  for (const size of [16, 32]) {
    const canvas = new OffscreenCanvas(size, size);
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    drawToolbarIcon(ctx, size, status);
    imageData[size] = ctx.getImageData(0, 0, size, size);
  }
  return imageData;
}

async function setActionIndicator(tabId, status, badgeText, badgeColor, title) {
  try {
    const imageData = buildActionImageData(status);
    if (imageData && chrome.action.setIcon) {
      await chrome.action.setIcon({ tabId, imageData });
    }
    await chrome.action.setBadgeText({ tabId, text: badgeText });
    if (badgeColor) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColor });
    }
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ tabId, color: '#ffffff' });
    }
    if (title) {
      await chrome.action.setTitle({ tabId, title });
    }
  } catch {
    // Tab may have closed while updating toolbar state.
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
      await setActionIndicator(tabId, 'offline', '!', '#6e6e73', 'Peko 未运行');
      return;
    }
    const peko = data.peko;
    if (!peko?.running) {
      await setActionIndicator(tabId, 'stopped', '!', '#6e6e73', 'Peko 核心已停止');
      return;
    }
    if (peko.protected) {
      await setActionIndicator(tabId, 'guard', 'G', '#0066cc', 'Peko · Claude 保护中');
      return;
    }
    if (!data.site) {
      const sel = peko.proxy_selection || {};
      const takeover = sel.tun ? 'TUN' : sel.system_proxy ? '系统代理' : sel.pac ? 'PAC' : '本地端口';
      await setActionIndicator(tabId, 'proxy', '', '#0066cc', `Peko · ${takeover}`);
      return;
    }

    const site = data.site;
    const outbound = site.effective_outbound || site.effective_policy || '';
    const mainError = tabMainErrors.get(tabId);
    const failedHosts = getTabFailedHosts(tabId);
    const mainFailed = Boolean(
      (mainError && mainError.host === site.host) || failedHosts.includes(site.host)
    );

    if (mainFailed) {
      await setActionIndicator(
        tabId,
        'failed',
        '!',
        '#d97706',
        `${site.host} 无法访问 · 点击切换代理或直连`
      );
      return;
    }

    if (site.verdict === 'direct') {
      await setActionIndicator(tabId, 'direct', 'D', '#167940', `${site.host} · 直连`);
    } else if (site.verdict === 'reject') {
      await setActionIndicator(tabId, 'reject', '×', '#c82626', `${site.host} · 已拦截`);
    } else if (site.verdict === 'proxy') {
      await setActionIndicator(
        tabId,
        'proxy',
        'P',
        '#0066cc',
        `${site.host} · 代理${outbound ? ` (${outbound})` : ''}`
      );
    } else {
      await setActionIndicator(tabId, 'unknown', '?', '#9e4f06', `${site.host}`);
    }
  } catch (error) {
    if (error?.code === 'host_not_found') {
      await setActionIndicator(tabId, 'offline', '!', '#6e6e73', 'Peko 尚未注册本地桥接');
    } else {
      await setActionIndicator(tabId, 'offline', '!', '#6e6e73', 'Peko 未连接');
    }
  }
}

function scheduleBadgeRefresh(delayMs = 200) {
  clearTimeout(badgeUpdateTimer);
  badgeUpdateTimer = setTimeout(() => {
    refreshActiveTabBadge();
  }, delayMs);
}

chrome.tabs.onActivated.addListener(() => scheduleBadgeRefresh(80));
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (tab?.active && (changeInfo.url || changeInfo.status === 'complete')) {
    scheduleBadgeRefresh(180);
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
  const mainError = tab?.id ? tabMainErrors.get(tab.id) || null : null;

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
          mainError,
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
      case 'close_connections': {
        return await callNative('close_connections', message.payload);
      }
      case 'start_core': {
        const res = await callNative('start_core', {}, 30000);
        scheduleBadgeRefresh(150);
        return res;
      }
      case 'reload_active_tab': {
        const tab = await getActiveTab();
        if (tab?.id && isInspectableUrl(tab.url)) {
          tabMainErrors.delete(tab.id);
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
