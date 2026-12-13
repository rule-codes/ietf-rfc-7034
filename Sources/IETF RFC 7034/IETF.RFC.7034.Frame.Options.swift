extension IETF.RFC.`7034`.Frame {
    @frozen public enum Options: Hashable, Sendable {
        case forbidden

        case sameOrigin

        case allowFrom(origin: String)
    }
}

extension IETF.RFC.`7034`.Frame.Options {
    public static let name: String = "X-Frame-Options"

    public var value: String {
        switch self {
        case .forbidden:
            return "DENY"

        case .sameOrigin:
            return "SAMEORIGIN"

        case .allowFrom(let origin):
            return "ALLOW-FROM " + origin
        }
    }
}

extension IETF.RFC.`7034`.Frame.Options: CustomStringConvertible {
    public var description: String { value }
}
