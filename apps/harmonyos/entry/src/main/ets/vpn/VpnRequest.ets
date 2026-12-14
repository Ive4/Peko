import { Want } from '@kit.AbilityKit';
import { BusinessError, deviceInfo } from '@kit.BasicServicesKit';
import { util } from '@kit.ArkTS';
import { vpnExtension } from '@kit.NetworkKit';
import native from 'libpeko_harmony.so';
import { ScopeCandidate } from './ApplicationScope';
import { RulesVersion } from './RuleSettings';

const BUNDLE = 'org.peko.harmonyos';
const EXTENSION = 'PekoVpnExtension';
const GENERATION = 'connectionGeneration';
const GENERATION_FORMAT = /^[a-f0-9]{32}$/;
const ABILITY_NOT_FOUND = 16000001;

export enum VpnPhase {
  Requested = 'requested',
  Starting = 'starting',
  Ready = 'ready',
  Stopping = 'stopping',
  Stopped = 'stopped',
  Failed = 'failed'
}

export enum VpnAvailability {
  Available,
  RequiresApi22,
  CoreUnavailable
}

export enum StopAction {
  Stale,
  Request,
  Waiting,
  Stopped
}

export interface VpnReceipt extends ScopeCandidate {
  generation: string;
  phase: VpnPhase;
  appliedApplicationRules?: RulesVersion;
}

export function supportsProcessProtection(): boolean {
  return deviceInfo.sdkApiVersion >= 22;
}

export function vpnAvailability(): VpnAvailability {
  if (!supportsProcessProtection()) {
    return VpnAvailability.RequiresApi22;
  }
  return native.vpnAvailable() ? VpnAvailability.Available : VpnAvailability.CoreUnavailable;
}

export function createVpnGeneration(): string {
  return util.generateRandomUUID(false).replace(/-/g, '').toLowerCase();
}

export function vpnGeneration(want: Want): string | undefined {
  if (!supportsProcessProtection() || want.bundleName !== BUNDLE || want.abilityName !== EXTENSION) {
    return undefined;
  }
  const generation = want.parameters?.[GENERATION];
  return typeof generation === 'string' && GENERATION_FORMAT.test(generation) ? generation : undefined;
}

export function requestVpnStart(generation: string): Promise<void> {
  if (vpnAvailability() !== VpnAvailability.Available || !GENERATION_FORMAT.test(generation)) {
    throw new Error('VPN cannot be requested');
  }
  return vpnExtension.startVpnExtensionAbility({
    bundleName: BUNDLE, abilityName: EXTENSION, parameters: { connectionGeneration: generation }
  });
}

export async function requestVpnStop(control: object, generation: string, failedOnly: boolean): Promise<StopAction> {
  const action = await native.vpnPrepareStop(control, generation, failedOnly);
  if (action !== StopAction.Request) {
    return action;
  }
  try {
    await vpnExtension.stopVpnExtensionAbility({ bundleName: BUNDLE, abilityName: EXTENSION });
  } catch (error) {
    if ((error as BusinessError).code !== ABILITY_NOT_FOUND) {
      throw new Error('VPN Extension stop was rejected');
    }
  }
  return native.vpnFinishStop(control, generation);
}

export async function readVpnReceipt(filesDir: string): Promise<VpnReceipt | undefined> {
  const receipt: VpnReceipt | null = JSON.parse(await native.vpnReceipt(filesDir));
  if (receipt === null) {
    return undefined;
  }
  if (typeof receipt.generation !== 'string' || !GENERATION_FORMAT.test(receipt.generation)) {
    throw new Error('Invalid VPN receipt generation');
  }
  switch (receipt.phase) {
    case VpnPhase.Requested:
    case VpnPhase.Starting:
    case VpnPhase.Ready:
    case VpnPhase.Stopping:
    case VpnPhase.Stopped:
    case VpnPhase.Failed:
      return receipt;
    default:
      throw new Error('Invalid VPN receipt phase');
  }
}
