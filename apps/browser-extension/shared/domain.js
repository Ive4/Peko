export const DEFAULT_EXTENSION_ID = 'jgonhmgkjekheeflnnfdkajkahhilfbl';
export const NATIVE_HOST_NAME = 'org.peko.browser';

export function isInspectableUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return false;
  try {
    const parsed = new URL(rawUrl);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export function extractHostFromUrl(rawUrl) {
  if (!isInspectableUrl(rawUrl)) return null;
  try {
    const parsed = new URL(rawUrl);
    let host = parsed.hostname.toLowerCase();
    if (host.startsWith('[') && host.endsWith(']')) {
      host = host.slice(1, -1);
    }
    host = host.replace(/\.+$/, '');
    return host || null;
  } catch {
    return null;
  }
}

export function formatBytes(bytes) {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
}

export function formatDelay(ms) {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return null;
  return `${Math.round(ms)} ms`;
}

export function buildInstallCommand(extensionId) {
  if (extensionId && extensionId !== DEFAULT_EXTENSION_ID && /^[a-p]{32}$/.test(extensionId)) {
    return `peko-cli browser install --extension-id ${extensionId}`;
  }
  return 'peko-cli browser install';
}

export function classifyNativeError(message) {
  const text = String(message || '').toLowerCase();
  if (
    text.includes('specified native messaging host not found') ||
    text.includes('native host has exited') ||
    text.includes('host not found') ||
    text.includes('access to the specified native messaging host is forbidden')
  ) {
    return 'host_not_found';
  }
  if (text.includes('peko 后台未运行') || text.includes('peko_not_running')) {
    return 'peko_not_running';
  }
  if (text.includes('claude 保护') || text.includes('protected')) {
    return 'protected';
  }
  return 'command_failed';
}
