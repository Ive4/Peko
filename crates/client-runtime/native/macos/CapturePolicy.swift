import Foundation

enum CaptureError: Int, Error, CustomNSError {
    case qualification = 1
    case consentRequired
    case rebootRequired
    case authorization
    case preferences
    case peerIdentity
    case sourceIdentity
    case originalEndpoint
    case privateIngressUnavailable

    static let errorDomain = "org.peko.desktop.capture"
    var errorCode: Int { rawValue }
}

struct ApplicationIdentity: Codable, Equatable, Hashable {
    let team: String
    let identifier: String
    let codeDirectory: Data

    var valid: Bool {
        team.utf8.count == 10
            && team.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) }
            && (1...255).contains(identifier.utf8.count)
            && !identifier.utf8.contains(0)
            && codeDirectory.count == 20
    }

    static func == (left: Self, right: Self) -> Bool {
        left.sameSigner(as: right) && left.codeDirectory == right.codeDirectory
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(team)
        hasher.combine(Data(identifier.utf8))
        hasher.combine(codeDirectory)
    }

    func sameSigner(as other: Self) -> Bool {
        team == other.team && identifier.utf8.elementsEqual(other.identifier.utf8)
    }
}

struct ApplicationScope: Codable, Equatable {
    enum Mode: String, Codable { case all, only, exclude }
    enum Decision: Equatable { case system, candidate, reject(CaptureError) }

    let mode: Mode
    let applications: [ApplicationIdentity]

    var valid: Bool {
        applications.count <= 256
            && Set(applications).count == applications.count
            && applications.allSatisfy(\.valid)
            && (mode != .all || applications.isEmpty)
            && (mode != .only || !applications.isEmpty)
    }

    func classify(_ source: ApplicationIdentity?) -> Decision {
        guard let source, source.valid else { return .reject(.sourceIdentity) }
        let exactMatch = applications.contains(source)
        if !exactMatch && applications.contains(where: { $0.sameSigner(as: source) }) {
            // A new signature for a selected app needs a newly resolved scope.
            return .reject(.sourceIdentity)
        }
        switch mode {
        case .all: return .candidate
        case .only: return exactMatch ? .candidate : .system
        case .exclude: return exactMatch ? .system : .candidate
        }
    }
}

struct CapturePreference: Codable, Equatable {
    static let key = "org.peko.desktop.capture.preference"
    static let maxBytes = 96 * 1024

    private let schema: Int
    let owner: UUID
    let generation: UUID
    let scope: ApplicationScope

    init(owner: UUID, generation: UUID, scope: ApplicationScope) throws {
        self.schema = 1
        self.owner = owner
        self.generation = generation
        self.scope = scope
        guard valid else { throw CaptureError.preferences }
    }

    private var valid: Bool {
        schema == 1 && !owner.isZero && !generation.isZero && scope.valid
    }

    func belongs(to owner: UUID, generation: UUID) -> Bool {
        self.owner == owner && self.generation == generation
    }

    func encode() throws -> Data {
        let encoded = try PropertyListEncoder().encode(self)
        guard encoded.count <= Self.maxBytes else { throw CaptureError.preferences }
        return encoded
    }

    static func decode(_ encoded: Data) throws -> Self {
        guard encoded.count <= maxBytes else { throw CaptureError.preferences }
        let preference = try PropertyListDecoder().decode(Self.self, from: encoded)
        guard preference.valid else { throw CaptureError.preferences }
        return preference
    }
}

private extension UUID {
    var wire: Data {
        withUnsafeBytes(of: uuid) { Data($0) }
    }

    var isZero: Bool { wire.allSatisfy { $0 == 0 } }
}

struct CaptureHello {
    let wire: Data

    init(owner: UUID, generation: UUID, nonce: Data) throws {
        guard !owner.isZero, !generation.isZero, nonce.count == 32 else {
            throw CaptureError.peerIdentity
        }
        wire = Data("CMP1".utf8) + owner.wire + generation.wire + nonce
    }
}

struct CaptureLease {
    let hello: CaptureHello
    let expires: ContinuousClock.Instant

    func accepts(_ response: Data, at now: ContinuousClock.Instant) -> Bool {
        now < expires && response == hello.wire
    }
}
