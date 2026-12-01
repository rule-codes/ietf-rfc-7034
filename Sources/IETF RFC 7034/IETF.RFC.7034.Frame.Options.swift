extension IETF.RFC.`7034`.Frame {
    /// The value of the `X-Frame-Options` header field (RFC 7034, section 2.1).
    ///
    /// ```
    /// X-Frame-Options = "DENY"
    ///                 / "SAMEORIGIN"
    ///                 / ( "ALLOW-FROM" RWS SERIALIZED-ORIGIN )
    /// ```
    ///
    /// Write a value with ``value``, and read one with ``init(parsing:)``, which ignores case.
    public enum Options: Hashable, Sendable {
        /// `DENY`: the page must not be shown in a frame.
        case deny

        /// `SAMEORIGIN`: the page may be shown in a frame only on a page of its own origin.
        case sameOrigin

        /// `ALLOW-FROM`: the page may be shown in a frame only on a page of the given origin.
        ///
        /// - Important: Current browsers do not honour `ALLOW-FROM`. A browser that ignores it
        ///   applies no framing restriction at all, so do not send it to protect a page. Use the
        ///   Content Security Policy directive `frame-ancestors` instead. This package parses
        ///   `ALLOW-FROM` only so that a value received from elsewhere can be read.
        ///
        /// The origin is a serialized origin (RFC 6454, section 6.2), such as
        /// `https://example.com` or `http://example.com:8080`, kept as written.
        case allowFrom(origin: String)
    }
}

extension IETF.RFC.`7034`.Frame.Options {
    /// The header field name, `X-Frame-Options`.
    public static let name: String = "X-Frame-Options"

    /// The header field value: `DENY`, `SAMEORIGIN`, or `ALLOW-FROM` and the origin, with
    /// one space between them.
    public var value: String {
        switch self {
        case .deny:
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
