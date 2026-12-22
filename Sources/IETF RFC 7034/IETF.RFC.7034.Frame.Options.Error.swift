extension IETF.RFC.`7034`.Frame.Options {
    @frozen public enum Error: Swift::Error, Equatable {
        case empty

        case unknown(String)

        case missingOrigin

        case invalidOrigin(String)
    }
}

extension IETF.RFC.`7034`.Frame.Options.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .empty:
            return "X-Frame-Options value is empty"

        case .unknown(let value):
            return "Unknown X-Frame-Options value: \(value)"

        case .missingOrigin:
            return "X-Frame-Options ALLOW-FROM has no origin"

        case .invalidOrigin(let origin):
            return "X-Frame-Options ALLOW-FROM origin is not a serialized origin: \(origin)"
        }
    }
}

extension IETF.RFC.`7034`.Frame.Options.Error: Swift.Hashable {}
