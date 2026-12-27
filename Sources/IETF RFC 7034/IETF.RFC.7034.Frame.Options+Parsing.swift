extension IETF.RFC.`7034`.Frame.Options {
    public init(parsing value: some StringProtocol) throws(Error) {
        let text = String(value)
        let bytes = Self.trimmed(text.utf8.span)
        guard !bytes.isEmpty else { throw .empty }

        let keyword = Self.prefix(of: bytes) { !Self.isWhitespace($0) }
        let rest = Self.drop(from: bytes) { !Self.isWhitespace($0) }
        let origin = Self.drop(from: rest, while: Self.isWhitespace)

        if Self.equalsIgnoringCase(keyword, "DENY"), origin.isEmpty {
            self = .forbidden
            return
        }
        if Self.equalsIgnoringCase(keyword, "SAMEORIGIN"), origin.isEmpty {
            self = .sameOrigin
            return
        }
        let trimmed = text.utf8.drop(while: Self.isWhitespace).prefix(bytes.count)
        if Self.equalsIgnoringCase(keyword, "ALLOW-FROM") {
            guard !origin.isEmpty else { throw .missingOrigin }
            let written = String(Substring(trimmed.suffix(origin.count)))
            guard Self.isSerializedOrigin(origin) else { throw .invalidOrigin(written) }
            self = .allowFrom(origin: written)
            return
        }
        throw .unknown(String(Substring(trimmed)))
    }
}

extension IETF.RFC.`7034`.Frame.Options {
    @_lifetime(copy bytes)
    private static func prefix(of bytes: Span<UInt8>, while matches: (UInt8) -> Bool) -> Span<UInt8> {
        for index in bytes.indices where !matches(bytes[index]) { return bytes.extracting(0..<index) }
        return bytes
    }

    @_lifetime(copy bytes)
    private static func drop(from bytes: Span<UInt8>, while matches: (UInt8) -> Bool) -> Span<UInt8> {
        for index in bytes.indices where !matches(bytes[index]) { return bytes.extracting(index..<bytes.count) }
        return Span()
    }

    @_lifetime(copy bytes)
    private static func trimmed(_ bytes: Span<UInt8>) -> Span<UInt8> {
        let text = drop(from: bytes, while: isWhitespace)
        var trimmed = Span<UInt8>()
        for index in text.indices where !isWhitespace(text[index]) { trimmed = text.extracting(0...index) }
        return trimmed
    }

    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09
    }

    private static func lowercased(_ byte: UInt8) -> UInt8 {
        (0x41...0x5A).contains(byte) ? byte | 0x20 : byte
    }

    private static func equalsIgnoringCase(_ bytes: Span<UInt8>, _ keyword: String) -> Bool {
        let expected = keyword.utf8.span
        guard bytes.count == expected.count else { return false }
        for index in bytes.indices {
            guard lowercased(bytes[index]) == lowercased(expected[index]) else { return false }
        }
        return true
    }

    private static func isAlpha(_ byte: UInt8) -> Bool {
        (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte)
    }

    private static func isDigit(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte)
    }

    private static func isScheme(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x2B, 0x2D, 0x2E: true
        default: isAlpha(byte) || isDigit(byte)
        }
    }

    private static func isHost(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x23, 0x2F, 0x3A, 0x3F, 0x40, 0x5B, 0x5D: false
        default: (0x21...0x7E).contains(byte)
        }
    }

    private static func isSerializedOrigin(_ bytes: Span<UInt8>) -> Bool {
        guard !bytes.isEmpty, isAlpha(bytes[0]) else { return false }
        let hierarchy = drop(from: bytes, while: isScheme)
        guard hierarchy.count > 3, hierarchy[0] == 0x3A, hierarchy[1] == 0x2F, hierarchy[2] == 0x2F else {
            return false
        }

        let authority = hierarchy.extracting(droppingFirst: 3)
        guard hierarchy[3] == 0x5B else {
            return isHost(hierarchy[3]) && isHostAndPort(authority)
        }
        let bracket = drop(from: authority) { $0 != 0x5D }
        guard !bracket.isEmpty else { return false }
        return isHostAndPort(bracket.extracting(1..<bracket.count))
    }

    private static func isHostAndPort(_ bytes: Span<UInt8>) -> Bool {
        let port = drop(from: bytes, while: isHost)
        guard !port.isEmpty else { return true }
        return port[0] == 0x3A && port.count > 1
            && drop(from: port.extracting(droppingFirst: 1), while: isDigit).isEmpty
    }
}
