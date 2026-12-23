import { BusinessError } from '@kit.BasicServicesKit';
import profile from 'libpeko_harmony.so';

export type ProxyMode = 'rule' | 'global' | 'direct';
export type ThemeMode = 'system' | 'light' | 'dark';

export interface ProfileUsage {
  upload: number;
  download: number;
  total: number;
  expire: number;
}

export interface ProfileSummary {
  id: string;
  name: string;
  sourceType: string;
  url: string;
  updatedAt: number;
  byteSize: number;
  nodeCount: number;
  groupCount: number;
  ruleCount: number;
  usage: ProfileUsage | null;
  pluginId: string | null;
}

export interface ProfileListResult {
  ok: boolean;
  error?: string;
  activeId: string | null;
  profiles: ProfileSummary[];
}

export interface ProxyNodeInfo {
  name: string;
  type: string;
  delayMs: number | null;
  alive: boolean;
}

export interface ProxyGroupInfo {
  name: string;
  type: string;
  now: string;
  all: ProxyNodeInfo[];
}

export interface ProxiesListResult {
  ok: boolean;
  error?: string;
  live: boolean;
  mode: string;
  groups: ProxyGroupInfo[];
}

export interface AppSettings {
  mode: ProxyMode;
  ipv6: boolean;
  themeMode: ThemeMode;
  accentIndex: number;
  delayTestUrl: string;
  logLevel: string;
}

export interface AppSettingsPatch {
  mode?: ProxyMode;
  ipv6?: boolean;
  themeMode?: ThemeMode;
  accentIndex?: number;
  delayTestUrl?: string;
  logLevel?: string;
}

export interface SettingsResult {
  ok: boolean;
  error?: string;
  settings?: AppSettings;
  appliedLive?: boolean;
  needsReconnect?: boolean;
}

export interface RuntimeSnapshot {
  ok: boolean;
  error?: string;
  live: boolean;
  mode: string;
  coreVersion: string;
  upSpeed: number;
  downSpeed: number;
  uploadTotal: number;
  downloadTotal: number;
  activeConnections: number;
  activeProfileName: string;
  selectedSummary: string;
}

export interface ConnectionEntry {
  id: string;
  host: string;
  dstIp: string;
  dstPort: string;
  network: string;
  rule: string;
  rulePayload: string;
  chains: string[];
  upload: number;
  download: number;
  start: string;
}

export interface ConnectionsListResult {
  ok: boolean;
  error?: string;
  live: boolean;
  uploadTotal: number;
  downloadTotal: number;
  connections: ConnectionEntry[];
}

export interface RuleEntry {
  type: string;
  payload: string;
  proxy: string;
}

export interface RulesListResult {
  ok: boolean;
  error?: string;
  live: boolean;
  total: number;
  rules: RuleEntry[];
}

export interface LogEntry {
  time: string;
  level: string;
  message: string;
}

export interface LogsReadResult {
  ok: boolean;
  error?: string;
  live: boolean;
  logs: LogEntry[];
}

export interface NetworkCheckResult {
  ok: boolean;
  error?: string;
  ip?: string;
  country?: string;
  isp?: string;
  latencyMs?: number;
  checkedAt?: string;
}

export interface ActionStatusResult {
  ok: boolean;
  error?: string;
  activeId?: string | null;
  needsReconnect?: boolean;
  id?: string;
  name?: string;
  yaml?: string;
  proxy?: string;
  delayMs?: number | null;
  group?: string;
  results?: Record<string, number | null>;
}

interface SimpleActionRequest {
  action: string;
}

interface IdActionRequest {
  action: string;
  id: string;
}

interface ImportUrlRequest {
  action: string;
  url: string;
  name?: string;
  ageKey?: string;
}

interface ImportYamlRequest {
  action: string;
  name: string;
  yaml: string;
}

interface RenameProfileRequest {
  action: string;
  id: string;
  name: string;
}

interface SaveYamlRequest {
  action: string;
  id: string;
  yaml: string;
}

interface UpdateSettingsRequest {
  action: string;
  patch: AppSettingsPatch;
}

interface SelectProxyRequest {
  action: string;
  group: string;
  proxy: string;
}

interface TestProxyDelayRequest {
  action: string;
  proxy: string;
  url?: string;
  timeoutMs?: number;
}

interface TestGroupDelayRequest {
  action: string;
  group: string;
  url?: string;
  timeoutMs?: number;
}

interface ConnectionsListRequest {
  action: string;
  search?: string;
}

interface RulesListRequest {
  action: string;
  search?: string;
  limit?: number;
}

interface LogsReadRequest {
  action: string;
  level?: string;
  limit?: number;
}

export function defaultAppSettings(): AppSettings {
  return {
    mode: 'rule',
    ipv6: false,
    themeMode: 'system',
    accentIndex: 0,
    delayTestUrl: 'https://www.gstatic.com/generate_204',
    logLevel: 'info',
  };
}

function errorMessage(error: BusinessError): string {
  if (typeof error.message === 'string' && error.message.length > 0) {
    return error.message;
  }
  return 'Native action failed';
}

async function invokeRaw(filesDir: string, payload: string): Promise<string> {
  return await profile.appAction(filesDir, payload);
}

export async function listProfiles(filesDir: string): Promise<ProfileListResult> {
  try {
    const req: SimpleActionRequest = { action: 'profile_list' };
    const parsed = JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ProfileListResult;
    return {
      ok: parsed.ok === true,
      error: parsed.error,
      activeId: parsed.activeId ?? null,
      profiles: Array.isArray(parsed.profiles) ? parsed.profiles : [],
    };
  } catch (err) {
    return {
      ok: false,
      error: errorMessage(err as BusinessError),
      activeId: null,
      profiles: [],
    };
  }
}

export async function importProfileUrl(
  filesDir: string,
  url: string,
  name?: string,
  ageKey?: string,
): Promise<ActionStatusResult> {
  try {
    const req: ImportUrlRequest = {
      action: 'profile_import_url',
      url: url,
      name: name !== undefined && name.trim().length > 0 ? name.trim() : undefined,
      ageKey: ageKey !== undefined && ageKey.trim().length > 0 ? ageKey.trim() : undefined,
    };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function importProfileYaml(
  filesDir: string,
  name: string,
  yaml: string,
): Promise<ActionStatusResult> {
  try {
    const req: ImportYamlRequest = {
      action: 'profile_import_yaml',
      name: name,
      yaml: yaml,
    };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function selectProfile(filesDir: string, id: string): Promise<ActionStatusResult> {
  try {
    const req: IdActionRequest = { action: 'profile_select', id: id };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function refreshProfile(filesDir: string, id: string): Promise<ActionStatusResult> {
  try {
    const req: IdActionRequest = { action: 'profile_refresh', id: id };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function renameProfile(
  filesDir: string,
  id: string,
  name: string,
): Promise<ActionStatusResult> {
  try {
    const req: RenameProfileRequest = { action: 'profile_rename', id: id, name: name };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function deleteProfile(filesDir: string, id: string): Promise<ActionStatusResult> {
  try {
    const req: IdActionRequest = { action: 'profile_delete', id: id };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function readProfileYaml(filesDir: string, id: string): Promise<ActionStatusResult> {
  try {
    const req: IdActionRequest = { action: 'profile_read_yaml', id: id };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function saveProfileYaml(
  filesDir: string,
  id: string,
  yaml: string,
): Promise<ActionStatusResult> {
  try {
    const req: SaveYamlRequest = { action: 'profile_save_yaml', id: id, yaml: yaml };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function getSettings(filesDir: string): Promise<SettingsResult> {
  try {
    const req: SimpleActionRequest = { action: 'settings_get' };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as SettingsResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function updateSettings(
  filesDir: string,
  patch: AppSettingsPatch,
): Promise<SettingsResult> {
  try {
    const req: UpdateSettingsRequest = { action: 'settings_update', patch: patch };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as SettingsResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function listProxies(filesDir: string): Promise<ProxiesListResult> {
  try {
    const req: SimpleActionRequest = { action: 'proxies_list' };
    const parsed = JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ProxiesListResult;
    return {
      ok: parsed.ok === true,
      error: parsed.error,
      live: parsed.live === true,
      mode: parsed.mode ?? 'rule',
      groups: Array.isArray(parsed.groups) ? parsed.groups : [],
    };
  } catch (err) {
    return {
      ok: false,
      error: errorMessage(err as BusinessError),
      live: false,
      mode: 'rule',
      groups: [],
    };
  }
}

export async function selectProxy(
  filesDir: string,
  group: string,
  proxy: string,
): Promise<ActionStatusResult> {
  try {
    const req: SelectProxyRequest = { action: 'proxy_select', group: group, proxy: proxy };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function testProxyDelay(
  filesDir: string,
  proxy: string,
  url?: string,
  timeoutMs?: number,
): Promise<ActionStatusResult> {
  try {
    const req: TestProxyDelayRequest = {
      action: 'proxy_delay',
      proxy: proxy,
      url: url,
      timeoutMs: timeoutMs,
    };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError), proxy: proxy, delayMs: null };
  }
}

export async function testGroupDelay(
  filesDir: string,
  group: string,
  url?: string,
  timeoutMs?: number,
): Promise<ActionStatusResult> {
  try {
    const req: TestGroupDelayRequest = {
      action: 'proxy_group_delay',
      group: group,
      url: url,
      timeoutMs: timeoutMs,
    };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError), group: group };
  }
}

export async function getRuntimeSnapshot(filesDir: string): Promise<RuntimeSnapshot> {
  try {
    const req: SimpleActionRequest = { action: 'runtime_snapshot' };
    const parsed = JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as RuntimeSnapshot;
    return {
      ok: parsed.ok === true,
      error: parsed.error,
      live: parsed.live === true,
      mode: parsed.mode ?? 'rule',
      coreVersion: parsed.coreVersion ?? '',
      upSpeed: typeof parsed.upSpeed === 'number' ? parsed.upSpeed : 0,
      downSpeed: typeof parsed.downSpeed === 'number' ? parsed.downSpeed : 0,
      uploadTotal: typeof parsed.uploadTotal === 'number' ? parsed.uploadTotal : 0,
      downloadTotal: typeof parsed.downloadTotal === 'number' ? parsed.downloadTotal : 0,
      activeConnections: typeof parsed.activeConnections === 'number' ? parsed.activeConnections : 0,
      activeProfileName: parsed.activeProfileName ?? '',
      selectedSummary: parsed.selectedSummary ?? '',
    };
  } catch (err) {
    return {
      ok: false,
      error: errorMessage(err as BusinessError),
      live: false,
      mode: 'rule',
      coreVersion: '',
      upSpeed: 0,
      downSpeed: 0,
      uploadTotal: 0,
      downloadTotal: 0,
      activeConnections: 0,
      activeProfileName: '',
      selectedSummary: '',
    };
  }
}

export async function listConnections(
  filesDir: string,
  search?: string,
): Promise<ConnectionsListResult> {
  try {
    const req: ConnectionsListRequest = {
      action: 'connections_list',
      search: search !== undefined && search.length > 0 ? search : undefined,
    };
    const parsed = JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ConnectionsListResult;
    return {
      ok: parsed.ok === true,
      error: parsed.error,
      live: parsed.live === true,
      uploadTotal: typeof parsed.uploadTotal === 'number' ? parsed.uploadTotal : 0,
      downloadTotal: typeof parsed.downloadTotal === 'number' ? parsed.downloadTotal : 0,
      connections: Array.isArray(parsed.connections) ? parsed.connections : [],
    };
  } catch (err) {
    return {
      ok: false,
      error: errorMessage(err as BusinessError),
      live: false,
      uploadTotal: 0,
      downloadTotal: 0,
      connections: [],
    };
  }
}

export async function closeConnection(filesDir: string, id: string): Promise<ActionStatusResult> {
  try {
    const req: IdActionRequest = { action: 'connection_close', id: id };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function closeAllConnections(filesDir: string): Promise<ActionStatusResult> {
  try {
    const req: SimpleActionRequest = { action: 'connections_close_all' };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as ActionStatusResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}

export async function listRules(
  filesDir: string,
  search?: string,
  limit?: number,
): Promise<RulesListResult> {
  try {
    const req: RulesListRequest = {
      action: 'rules_list',
      search: search !== undefined && search.length > 0 ? search : undefined,
      limit: limit,
    };
    const parsed = JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as RulesListResult;
    return {
      ok: parsed.ok === true,
      error: parsed.error,
      live: parsed.live === true,
      total: typeof parsed.total === 'number' ? parsed.total : 0,
      rules: Array.isArray(parsed.rules) ? parsed.rules : [],
    };
  } catch (err) {
    return {
      ok: false,
      error: errorMessage(err as BusinessError),
      live: false,
      total: 0,
      rules: [],
    };
  }
}

export async function readLogs(
  filesDir: string,
  level?: string,
  limit?: number,
): Promise<LogsReadResult> {
  try {
    const req: LogsReadRequest = {
      action: 'logs_read',
      level: level,
      limit: limit,
    };
    const parsed = JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as LogsReadResult;
    return {
      ok: parsed.ok === true,
      error: parsed.error,
      live: parsed.live === true,
      logs: Array.isArray(parsed.logs) ? parsed.logs : [],
    };
  } catch (err) {
    return {
      ok: false,
      error: errorMessage(err as BusinessError),
      live: false,
      logs: [],
    };
  }
}

export async function runNetworkCheck(filesDir: string): Promise<NetworkCheckResult> {
  try {
    const req: SimpleActionRequest = { action: 'network_check' };
    return JSON.parse(await invokeRaw(filesDir, JSON.stringify(req))) as NetworkCheckResult;
  } catch (err) {
    return { ok: false, error: errorMessage(err as BusinessError) };
  }
}
