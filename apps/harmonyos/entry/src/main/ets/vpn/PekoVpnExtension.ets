import { Want } from '@kit.AbilityKit';
import { systemDateTime } from '@kit.BasicServicesKit';
import { VpnExtensionAbility, connection, vpnExtension } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import native from 'libpeko_harmony.so';
import { SystemApplicationDirectory } from './ApplicationDirectory';
import { Scope, ScopeCandidate, sameScope, sourceScope, toVpnApplicationLists } from './ApplicationScope';
import { checkApplicationScope } from './ScopeStore';
import { vpnGeneration } from './VpnRequest';
import { OwnerAnswer, OwnerPreparation, OwnerRequest, OwnerResolver } from './OwnerResolution';
import { SystemOwnerPlatform, qualifiedOwnerCapability, qualifiedUidDirectory } from './SystemOwnerPlatform';

function defaultRoute(address: string, family: number): connection.RouteInfo {
  return {
    interface: 'vpn-tun',
    destination: { address: { address: address, family: family }, prefixLength: 0 },
    gateway: { address: address, family: family },
    hasGateway: false,
    isDefaultRoute: true
  };
}

function tunnelConfig(ipv6: boolean, scope: Scope): vpnExtension.VpnConfig {
  const addresses: connection.LinkAddress[] = [{ address: { address: '198.18.0.1', family: 1 }, prefixLength: 30 }];
  const routes: connection.RouteInfo[] = [defaultRoute('0.0.0.0', 1)];
  const dnsAddresses: string[] = ['198.18.0.2'];
  if (ipv6) {
    addresses.push({ address: { address: 'fdfe:dcba:9876::1', family: 2 }, prefixLength: 126 });
    routes.push(defaultRoute('::', 2));
    dnsAddresses.push('fdfe:dcba:9876::2');
  }
  const config: vpnExtension.VpnConfig = { addresses: addresses, routes: routes, dnsAddresses: dnsAddresses,
    mtu: 1500, isIPv4Accepted: true, isIPv6Accepted: ipv6 };
  const lists = toVpnApplicationLists(scope);
  if (lists.trustedApplications !== undefined) {
    config.trustedApplications = lists.trustedApplications;
  } else if (lists.blockedApplications !== undefined) {
    config.blockedApplications = lists.blockedApplications;
  }
  return config;
}

async function authenticationToken(): Promise<string> {
  const randomness = await cryptoFramework.createRandom().generateRandom(32);
  let token = '';
  for (let i = 0; i < randomness.data.length; i++) {
    token += randomness.data[i].toString(16).padStart(2, '0');
  }
  return token;
}

export default class PekoVpnExtension extends VpnExtensionAbility {
  private generation: string | undefined;
  private destroyed: boolean = false;
  private ownerTimer: number = -1;

  onCreate(want: Want): void {
    const generation = vpnGeneration(want);
    if (!this.destroyed && this.generation === undefined && generation !== undefined) {
      this.generation = generation;
      this.run(generation);
    }
  }

  onDestroy(): void {
    this.destroyed = true;
    this.stopOwners();
    if (this.generation !== undefined) {
      native.vpnCancel(this.generation);
      this.stopNative(this.generation);
    }
  }

  private async stopNative(generation: string): Promise<void> {
    try {
      await native.vpnStop(generation);
    } catch {
      // The run path also stops a generation that registers after onDestroy.
    }
  }

  private stopOwners(): void {
    if (this.ownerTimer >= 0) {
      clearTimeout(this.ownerTimer);
      this.ownerTimer = -1;
    }
  }

  private current(generation: string): boolean {
    return !this.destroyed && this.generation === generation;
  }

  private async returnOwner(generation: string, resolver: OwnerResolver, request: OwnerRequest): Promise<void> {
    const owner = await resolver.resolveOwner(request);
    if (!this.current(generation) || this.ownerTimer < 0) {
      return;
    }
    const reply: OwnerAnswer = { id: request.id, protocol: request.protocol, local: request.local,
      remote: request.remote, uid: owner?.uid, bundle: owner?.bundle };
    try {
      await native.resolveOwner(generation, JSON.stringify(reply));
    } catch {
      // An expired request or stopped generation has no owner.
    }
  }

  private pollOwners(generation: string, resolver: OwnerResolver): void {
    if (!this.current(generation)) {
      return;
    }
    this.ownerTimer = setTimeout(async () => {
      try {
        const requests: OwnerRequest[] = JSON.parse(await native.takeOwners(generation));
        if (this.current(generation) && this.ownerTimer >= 0) {
          requests.forEach((request: OwnerRequest) => { this.returnOwner(generation, resolver, request); });
        }
      } catch {
        // No identity is attached if the broker becomes unavailable.
      } finally {
        if (this.ownerTimer >= 0) {
          this.pollOwners(generation, resolver);
        }
      }
    }, 20);
  }

  private async run(generation: string): Promise<void> {
    let begun = false;
    let failed = false;
    let vpn: vpnExtension.VpnConnection | undefined;
    let acquired = false;
    try {
      const selected = await native.vpnBegin(this.context.filesDir, generation);
      begun = true;
      if (this.destroyed) {
        return;
      }
      if (!native.vpnAvailable()) {
        throw new Error('VPN core unavailable');
      }
      vpn = vpnExtension.createVpnConnection(this.context);
      await vpn.protectProcessNet();
      if (this.destroyed) {
        return;
      }
      const token = await authenticationToken();
      if (this.destroyed) {
        return;
      }
      const directory = qualifiedUidDirectory(generation);
      const capability = directory === undefined ? undefined :
        await qualifiedOwnerCapability(native.ownerAvailable(), directory);
      if (this.destroyed) {
        return;
      }
      let ownerResolver: OwnerResolver | undefined;
      let ipv6: boolean;
      if (capability !== undefined && directory !== undefined) {
        const prepared: OwnerPreparation =
          JSON.parse(await native.vpnPrepareOwners(generation, token, JSON.stringify(capability)));
        ipv6 = prepared.ipv6;
        const policies = new Map<string, string>(Object.entries(prepared.ownerPolicies));
        if (policies.size > 0) {
          ownerResolver = new OwnerResolver(generation, new SystemOwnerPlatform(directory), policies,
            (): boolean => this.current(generation) && this.ownerTimer >= 0,
            (): number => systemDateTime.getUptime(systemDateTime.TimeType.STARTUP));
        }
      } else {
        ipv6 = await native.vpnPrepare(generation, token);
      }
      if (this.destroyed) {
        return;
      }
      const candidate: ScopeCandidate = JSON.parse(selected);
      const checked = await checkApplicationScope(sourceScope(candidate), new SystemApplicationDirectory());
      if (this.destroyed) {
        return;
      }
      if (checked.candidate === undefined || !sameScope(candidate.scope, checked.candidate.scope)) {
        throw new Error('The VPN application identities changed before creation');
      }
      const fd = await vpn.create(tunnelConfig(ipv6, candidate.scope));
      acquired = true;
      // The native bridge takes the original even if creation completed after cancellation.
      await native.vpnAttach(generation, fd);
      if (ownerResolver !== undefined) {
        this.pollOwners(generation, ownerResolver);
      }
      while (!this.destroyed) {
        await new Promise<void>((resolve) => { setTimeout(resolve, 500); });
        if (!this.destroyed && !await native.vpnRunning(generation)) {
          throw new Error('VPN packet session stopped');
        }
      }
    } catch {
      failed = !this.destroyed;
    } finally {
      this.stopOwners();
      if (begun) {
        try {
          native.vpnCancel(generation);
          await native.vpnStop(generation);
        } catch {
          failed = true;
        }
        if (acquired && vpn !== undefined) {
          try {
            await vpn.destroy();
          } catch {
            failed = true;
          }
        }
        try {
          await native.vpnFinish(generation, failed);
        } catch {
          hilog.warn(0x434F, 'Peko', 'Could not publish the final VPN receipt');
        }
      }
    }
  }
}
