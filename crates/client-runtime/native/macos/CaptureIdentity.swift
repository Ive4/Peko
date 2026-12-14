import Darwin
import Foundation
import Security

enum CaptureIdentity {
    static let appID = "org.peko.desktop"
    static let extensionID = appID + ".capture"
    static let helperID = "peko-tun-launcher"

    private static let flags = SecCSFlags(rawValue: 0)
    private static let strict = SecCSFlags(rawValue: kSecCSStrictValidate)

    static func source(token: Data, signingIdentifier: String, codeDirectory: Data) -> ApplicationIdentity? {
        guard let code = try? guest(token: token),
              let identity = try? checked(code, requirement: "anchor apple generic"),
              identity.identifier.utf8.elementsEqual(signingIdentifier.utf8),
              identity.codeDirectory == codeDirectory else { return nil }
        return identity
    }

    static func ownIdentity(identifier: String) throws -> ApplicationIdentity {
        var code: SecCode?
        guard SecCodeCopySelf(flags, &code) == errSecSuccess, let code else {
            throw CaptureError.authorization
        }
        let identity = try checked(code, requirement: "anchor apple generic")
        guard identity.identifier == identifier else { throw CaptureError.authorization }
        return try checked(code, requirement: developerID(team: identity.team, identifier: identifier))
    }

    static func installedExtension(at url: URL, team: String) throws -> ApplicationIdentity {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, flags, &code) == errSecSuccess, let code else {
            throw CaptureError.authorization
        }
        return try checkedStatic(code, constraint: requirement(developerID(team: team, identifier: extensionID)))
    }

    private static func guest(token: Data) throws -> SecCode {
        guard token.count == MemoryLayout<audit_token_t>.size else { throw CaptureError.peerIdentity }
        let attributes = [kSecGuestAttributeAudit as String: token] as CFDictionary
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, flags, &code) == errSecSuccess, let code else {
            throw CaptureError.peerIdentity
        }
        return code
    }

    private static func requirement(_ text: String) throws -> SecRequirement {
        var result: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, flags, &result) == errSecSuccess,
              let result else { throw CaptureError.peerIdentity }
        return result
    }

    private static func checked(_ code: SecCode, requirement text: String) throws -> ApplicationIdentity {
        let constraint = try requirement(text)
        var stored: SecStaticCode?
        guard SecCodeCheckValidity(code, flags, constraint) == errSecSuccess,
              SecCodeCopyStaticCode(code, flags, &stored) == errSecSuccess,
              let stored else { throw CaptureError.peerIdentity }
        return try checkedStatic(stored, constraint: constraint)
    }

    private static func checkedStatic(_ code: SecStaticCode, constraint: SecRequirement) throws -> ApplicationIdentity {
        var values: CFDictionary?
        guard SecStaticCodeCheckValidity(code, strict, constraint) == errSecSuccess,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &values)
                == errSecSuccess,
              let info = values as? [String: Any],
              let team = info[kSecCodeInfoTeamIdentifier as String] as? String,
              let identifier = info[kSecCodeInfoIdentifier as String] as? String,
              let hash = info[kSecCodeInfoUnique as String] as? Data else { throw CaptureError.peerIdentity }
        let identity = ApplicationIdentity(team: team, identifier: identifier, codeDirectory: hash)
        guard identity.valid else { throw CaptureError.peerIdentity }
        return identity
    }

    private static func developerID(team: String, identifier: String) -> String {
        // Only verified ten-byte team IDs and source-defined identifiers reach this requirement.
        "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\""
            + " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
            + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    }

    struct Peer: Equatable {
        let token: Data
        let identity: ApplicationIdentity
    }

    static func peer(socket: Int32, expected: ApplicationIdentity, uid: uid_t) throws -> Peer {
        guard expected.valid,
              [helperID, extensionID].contains(expected.identifier) else { throw CaptureError.peerIdentity }
        var token = audit_token_t()
        var actualUID: uid_t = 0
        var group: gid_t = 0
        guard peko_capture_peer_token(socket, &token) == 1,
              getpeereid(socket, &actualUID, &group) == 0,
              actualUID == uid else { throw CaptureError.peerIdentity }
        let bytes = withUnsafeBytes(of: &token) { Data($0) }
        let actual = try checked(
            guest(token: bytes), requirement: developerID(team: expected.team, identifier: expected.identifier)
        )
        guard actual == expected else { throw CaptureError.peerIdentity }
        return Peer(token: bytes, identity: actual)
    }
}

// A retained control peer must also authenticate every separate flow descriptor.
struct CapturePeerLease {
    private let peer: CaptureIdentity.Peer
    private let lease: CaptureLease
    private let uid: uid_t

    init(socket: Int32, expected: ApplicationIdentity, uid: uid_t, lease: CaptureLease) throws {
        self.peer = try CaptureIdentity.peer(socket: socket, expected: expected, uid: uid)
        self.lease = lease
        self.uid = uid
    }

    func check(socket: Int32, response: Data, now: ContinuousClock.Instant) throws {
        guard lease.accepts(response, at: now),
              try CaptureIdentity.peer(socket: socket, expected: peer.identity, uid: uid) == peer else {
            throw CaptureError.peerIdentity
        }
    }
}
