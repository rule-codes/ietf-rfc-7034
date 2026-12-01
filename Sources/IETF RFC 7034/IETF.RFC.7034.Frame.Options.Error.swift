extension IETF.RFC.`7034`.Frame.Options {
    /// Why a header field value is not an `X-Frame-Options` value.
    public enum Error: Swift::Error, Sendable, Equatable {
        /// The value is empty, or holds only spaces and tabs.
        case empty

        /// The value is not `DENY`, `SAMEORIGIN` or `ALLOW-FROM`, in any case.
        case unknown(String)

        /// The value is `ALLOW-FROM` with no origin after it.
        case missingOrigin

        /// The text after `ALLOW-FROM` is not one serialized origin.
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
