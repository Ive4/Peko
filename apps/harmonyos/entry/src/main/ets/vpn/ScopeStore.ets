import { deviceInfo } from '@kit.BasicServicesKit';
import native from 'libpeko_harmony.so';
import { ApplicationDirectory, Scope, ScopeCandidate, ScopeMode, collectScopeEvidence } from './ApplicationScope';

export enum ScopeIssue {
  None,
  NeedApplication,
  IdentityUnknown,
  Invalid
}

export interface ScopeCheck {
  issue: ScopeIssue;
  candidate?: ScopeCandidate;
}

export interface ScopeDraft {
  revision: string;
  scope: Scope;
}

export interface ScopeReservation {
  revision: string;
  candidate: ScopeCandidate;
}

interface ScopeVerification {
  scope: Scope;
  verified: string[];
  confirmed_absent: string[];
  api_version: number;
}

export async function checkApplicationScope(scope: Scope, directory: ApplicationDirectory): Promise<ScopeCheck> {
  const evidence = await collectScopeEvidence(scope, directory);
  if (evidence.unknown.length > 0) {
    return { issue: ScopeIssue.IdentityUnknown };
  }
  if (scope.mode === ScopeMode.Only && evidence.verified.length === 0) {
    return { issue: ScopeIssue.NeedApplication };
  }
  try {
    const proof: ScopeVerification = {
      scope: scope, verified: evidence.verified, confirmed_absent: evidence.confirmed_absent,
      api_version: deviceInfo.sdkApiVersion
    };
    const candidate: ScopeCandidate = JSON.parse(await native.scopeResolve(JSON.stringify(proof)));
    return { issue: ScopeIssue.None, candidate: candidate };
  } catch {
    return { issue: ScopeIssue.Invalid };
  }
}
