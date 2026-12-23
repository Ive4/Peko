export function importProfile(filesDir: string, fd: number): Promise<boolean>;
export function savedProfile(filesDir: string): Promise<boolean>;
export function pluginAction(filesDir: string, requestJson: string): Promise<string>;
export function appAction(filesDir: string, requestJson: string): Promise<string>;
export function vpnAvailable(): boolean;
export function scopeRead(filesDir: string): Promise<string>;
export function scopeSave(control: object, draft: string): Promise<string>;
export function scopeResolve(evidence: string): Promise<string>;
export function vpnControl(filesDir: string): Promise<object | null>;
export function vpnReleaseControl(control: object): void;
export function vpnReserve(control: object, generation: string, candidate: string): Promise<boolean>;
export function vpnPrepareStop(control: object, generation: string, failedOnly: boolean): Promise<number>;
export function vpnFinishStop(control: object, generation: string): Promise<number>;
/** Returns the exact scope bound to the reserved generation as JSON. */
export function vpnBegin(filesDir: string, generation: string): Promise<string>;
export function vpnPrepare(generation: string, token: string): Promise<boolean>;
/** Transfers the VpnConnection descriptor to the native Extension code. */
export function vpnAttach(generation: string, fd: number): Promise<void>;
export function vpnCancel(generation: string): boolean;
export function vpnStop(generation: string): Promise<void>;
export function vpnFinish(generation: string, failed: boolean): Promise<void>;
export function vpnRunning(generation: string): Promise<boolean>;
/** JSON null or an Extension receipt containing generation, phase and scope. */
export function vpnReceipt(filesDir: string): Promise<string>;
export function applicationRules(filesDir: string): Promise<string>;
export function saveApplicationRules(filesDir: string, edit: string): Promise<string>;
export function ownerAvailable(): boolean;
export function vpnPrepareOwners(generation: string, token: string, capability: string): Promise<string>;
export function takeOwners(generation: string): Promise<string>;
export function resolveOwner(generation: string, answer: string): Promise<void>;
