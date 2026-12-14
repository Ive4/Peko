import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_EXTENSION_ID,
  NATIVE_HOST_NAME,
  buildInstallCommand,
  classifyNativeError,
  extractHostFromUrl,
  formatBytes,
  formatDelay,
  isInspectableUrl,
} from '../shared/domain.js';
import { resolveLanguage, t } from '../shared/i18n.js';
import { drawToolbarIcon, icon } from '../shared/brand.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(EXT_ROOT, '..', '..');

function deriveChromeExtensionId(spkiBase64) {
  const der = Buffer.from(spkiBase64, 'base64');
  const hash = crypto.createHash('sha256').update(der).digest();
  let id = '';
  for (let i = 0; i < 16; i += 1) {
    id += String.fromCharCode(97 + ((hash[i] >> 4) & 0xf));
    id += String.fromCharCode(97 + (hash[i] & 0xf));
  }
  return id;
}

test('manifest.json stays MV3, omits proxy permission, and pins extension ID matching Rust host', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_ROOT, 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(Array.isArray(manifest.permissions));
  assert.ok(!manifest.permissions.includes('proxy'), 'extension must never declare chrome.proxy');
  assert.deepEqual(manifest.permissions.slice().sort(), [
    'nativeMessaging',
    'storage',
    'tabs',
    'webRequest',
  ]);
  assert.ok(typeof manifest.key === 'string' && manifest.key.length > 100);

  const derivedId = deriveChromeExtensionId(manifest.key);
  assert.equal(derivedId, DEFAULT_EXTENSION_ID);

  const rustHost = fs.readFileSync(
    path.join(REPO_ROOT, 'crates/client-runtime/src/platform/browser_host.rs'),
    'utf8'
  );
  assert.ok(
    rustHost.includes(`DEFAULT_EXTENSION_ID: &str = "${derivedId}"`),
    `Rust DEFAULT_EXTENSION_ID must match derived ID ${derivedId}`
  );
  assert.ok(rustHost.includes(`NATIVE_HOST_NAME: &str = "${NATIVE_HOST_NAME}"`));

  for (const size of ['16', '32', '48', '128']) {
    const iconPath = path.join(EXT_ROOT, manifest.icons[size]);
    assert.ok(fs.existsSync(iconPath), `missing icon ${iconPath}`);
  }
});

test('domain helpers extract hosts safely and classify native errors', () => {
  assert.equal(isInspectableUrl('https://docs.github.com/en'), true);
  assert.equal(isInspectableUrl('http://127.0.0.1:8080/'), true);
  assert.equal(isInspectableUrl('chrome://extensions'), false);
  assert.equal(isInspectableUrl('about:blank'), false);

  assert.equal(extractHostFromUrl('https://Docs.GitHub.COM.:443/a'), 'docs.github.com');
  assert.equal(extractHostFromUrl('http://[2001:db8::1]:8443/path'), '2001:db8::1');
  assert.equal(extractHostFromUrl('chrome://settings'), null);

  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.0 KiB');
  assert.equal(formatDelay(42.6), '43 ms');
  assert.equal(formatDelay(0), null);

  assert.equal(buildInstallCommand(DEFAULT_EXTENSION_ID), 'peko-cli browser install');
  assert.equal(
    buildInstallCommand('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
    'peko-cli browser install --extension-id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
  );

  assert.equal(
    classifyNativeError('Specified native messaging host not found.'),
    'host_not_found'
  );
  assert.equal(classifyNativeError('Peko 后台未运行'), 'peko_not_running');
  assert.equal(classifyNativeError('请先关闭 Claude 保护'), 'protected');
});

test('i18n resolves language preference and formats concise site prompts', () => {
  assert.equal(resolveLanguage('en', 'zh-CN', 'zh-CN'), 'en');
  assert.equal(resolveLanguage('sync', 'zh-CN', 'en-US'), 'zh-CN');
  assert.equal(resolveLanguage('sync', 'system', 'zh-TW'), 'zh-CN');
  assert.equal(resolveLanguage('sync', 'system', 'en-US'), 'en');

  assert.equal(
    t('zh-CN', 'toastSwitched', { target: 'github.com', policy: '代理' }),
    'github.com 已切换为代理'
  );
  assert.equal(
    t('en', 'toastSwitched', { target: 'github.com', policy: 'Proxy' }),
    'github.com → Proxy'
  );
  assert.equal(t('zh-CN', 'failTitle'), '无法访问此网站');
});

test('toolbar icon renderer draws all status states and popup keeps minimal icon set', () => {
  const ops = [];
  const mockCtx = {
    clearRect: (...args) => ops.push(['clearRect', args]),
    save: () => ops.push(['save']),
    restore: () => ops.push(['restore']),
    scale: (...args) => ops.push(['scale', args]),
    beginPath: () => ops.push(['beginPath']),
    moveTo: () => {},
    lineTo: () => {},
    quadraticCurveTo: () => {},
    arc: () => {},
    roundRect: () => {},
    closePath: () => {},
    fill: () => ops.push(['fill']),
    stroke: () => ops.push(['stroke']),
    fillStyle: '',
    strokeStyle: '',
    lineWidth: 1,
    lineJoin: '',
    lineCap: '',
  };
  for (const status of ['offline', 'stopped', 'guard', 'proxy', 'direct', 'reject', 'failed', 'unknown']) {
    ops.length = 0;
    drawToolbarIcon(mockCtx, 32, status);
    assert.ok(ops.some((op) => op[0] === 'fill'));
    assert.ok(ops.some((op) => op[0] === 'stroke'));
  }
  assert.ok(icon('alert').includes('<svg'));
  assert.ok(icon('globe').includes('<svg'));
});
