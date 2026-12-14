import AppKit
import Foundation
import NetworkExtension
import SystemExtensions

// The containing application must retain one instance for its owner lifetime.
// This candidate can prepare a disabled preference, with no automatic login start.
@MainActor
final class CaptureManager: NSObject, @preconcurrency OSSystemExtensionRequestDelegate {
    enum AuthorizationEvent: Equatable {
        case pending
        case authorized
        case failed(CaptureError)
    }

    private let owner: UUID
    private var requestInProgress: OSSystemExtensionRequest?
    private var event: ((AuthorizationEvent) -> Void)?
    private var authorized = false
    private var editingPreferences = false

    init(owner: UUID) {
        self.owner = owner
    }

    func authorize(interactive: Bool, event: @escaping (AuthorizationEvent) -> Void) throws {
        guard interactive, NSApp?.isActive == true else { throw CaptureError.consentRequired }
        guard requestInProgress == nil, !editingPreferences else { throw CaptureError.authorization }
        authorized = false
        let bundle = Bundle.main
        let app = bundle.bundleURL.resolvingSymlinksInPath()
        guard bundle.bundleIdentifier == CaptureIdentity.appID,
              app.deletingLastPathComponent().path == "/Applications" else { throw CaptureError.authorization }
        let identity = try CaptureIdentity.ownIdentity(identifier: CaptureIdentity.appID)
        let extensionURL = app.appendingPathComponent(
            "Contents/Library/SystemExtensions/\(CaptureIdentity.extensionID).systemextension"
        )
        guard extensionURL.resolvingSymlinksInPath().path == extensionURL.path else {
            throw CaptureError.authorization
        }
        _ = try CaptureIdentity.installedExtension(at: extensionURL, team: identity.team)
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: CaptureIdentity.extensionID, queue: .main
        )
        self.event = event
        requestInProgress = request
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        if request === requestInProgress { event?(.pending) }
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension replacement: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .cancel
    }

    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        if result == .completed {
            finish(request, outcome: .authorized)
        } else if result == .willCompleteAfterReboot {
            finish(request, outcome: .failed(.rebootRequired))
        } else {
            finish(request, outcome: .failed(.authorization))
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        // System errors can include installation details. Expose only the phase.
        finish(request, outcome: .failed(.authorization))
    }

    private func finish(_ request: OSSystemExtensionRequest, outcome: AuthorizationEvent) {
        guard request === requestInProgress else { return }
        authorized = outcome == .authorized
        let listener = event
        requestInProgress = nil
        event = nil
        listener?(outcome)
    }

    func prepareDisabled(_ preference: CapturePreference, interactive: Bool) async throws {
        guard interactive, NSApp?.isActive == true else { throw CaptureError.consentRequired }
        guard authorized, preference.owner == owner, !editingPreferences else { throw CaptureError.preferences }
        editingPreferences = true
        defer { editingPreferences = false }
        if let existing = try await candidateManager() {
            guard Self.preference(in: existing) == preference, !existing.isEnabled,
                  !existing.isOnDemandEnabled, Self.stopped(existing) else {
                throw CaptureError.preferences
            }
            return
        }

        let manager = NETransparentProxyManager()
        try await manager.loadFromPreferences()
        guard NSApp?.isActive == true, try await candidateManager() == nil else {
            throw CaptureError.preferences
        }
        let tunnel = NETunnelProviderProtocol()
        tunnel.providerBundleIdentifier = CaptureIdentity.extensionID
        tunnel.serverAddress = "Peko"
        tunnel.providerConfiguration = [CapturePreference.key: try preference.encode()]
        manager.protocolConfiguration = tunnel
        manager.localizedDescription = "Peko Application Capture"
        manager.isOnDemandEnabled = false
        manager.isEnabled = false
        try await manager.saveToPreferences()
        guard let saved = try await candidateManager(),
              !saved.isEnabled, !saved.isOnDemandEnabled, Self.preference(in: saved) == preference else {
            throw CaptureError.preferences
        }
    }

    func retire(generation: UUID) async throws {
        guard !editingPreferences else { throw CaptureError.preferences }
        editingPreferences = true
        defer { editingPreferences = false }
        guard let manager = try await candidateManager(),
              Self.preference(in: manager)?.belongs(to: owner, generation: generation) == true else { return }
        guard Self.stopped(manager) else {
            manager.connection.stopVPNTunnel()
            // Leave the owned configuration available for a retry after disconnection.
            throw CaptureError.preferences
        }
        try await manager.removeFromPreferences()
        if let remaining = try await candidateManager(),
           Self.preference(in: remaining)?.belongs(to: owner, generation: generation) == true {
            throw CaptureError.preferences
        }
    }

    private func candidateManager() async throws -> NETransparentProxyManager? {
        let managers = try await NETransparentProxyManager.loadAllFromPreferences()
        let matches = managers.filter {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == CaptureIdentity.extensionID
        }
        guard matches.count <= 1 else { throw CaptureError.preferences }
        return matches.first
    }

    private static func preference(in manager: NETransparentProxyManager) -> CapturePreference? {
        let config = manager.protocolConfiguration as? NETunnelProviderProtocol
        guard let data = config?.providerConfiguration?[CapturePreference.key] as? Data else { return nil }
        return try? CapturePreference.decode(data)
    }

    private static func stopped(_ manager: NETransparentProxyManager) -> Bool {
        manager.connection.status == .invalid || manager.connection.status == .disconnected
    }
}
