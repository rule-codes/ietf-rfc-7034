extension IETF.RFC.`7034`.Frame.Options {
    /// Reads a header field value.
    ///
    /// Spaces and tabs around the value are ignored, and so is the case of `DENY`,
    /// `SAMEORIGIN` and `ALLOW-FROM`. For `ALLOW-FROM`, one or more spaces or tabs must come
    /// before the origin, which must be one serialized origin: a scheme, `://`, a host, and
    /// optionally `:` and a port. The origin is kept as written.
    ///
    /// - Throws: ``Error`` when the value is empty, unknown, or has a missing or invalid origin.
    public init(parsing value: some StringProtocol) throws(Error) {
        let bytes = Array(value.utf8)
        var start = 0
        var end = bytes.count
        while start < end, Self.isWhitespace(bytes[start]) { start += 1 }
        while end > start, Self.isWhitespace(bytes[end - 1]) { end -= 1 }
        guard start < end else { throw .empty }

        var tokenEnd = start
        while tokenEnd < end, !Self.isWhitespace(bytes[tokenEnd]) { tokenEnd += 1 }
        let token = bytes[start..<tokenEnd]

        if Self.equalsIgnoringCase(token, "DENY"), tokenEnd == end {
            self = .deny
            return
        }
        if Self.equalsIgnoringCase(token, "SAMEORIGIN"), tokenEnd == end {
            self = .sameOrigin
            return
        }
        if Self.equalsIgnoringCase(token, "ALLOW-FROM") {
            var originStart = tokenEnd
            while originStart < end, Self.isWhitespace(bytes[originStart]) { originStart += 1 }
            guard originStart < end else { throw .missingOrigin }
            let origin = bytes[originStart..<end]
            let text = String(decoding: origin, as: UTF8.self)
            guard Self.isSerializedOrigin(origin) else { throw .invalidOrigin(text) }
            self = .allowFrom(origin: text)
            return
        }
        throw .unknown(String(decoding: bytes[start..<end], as: UTF8.self))
    }
}

extension IETF.RFC.`7034`.Frame.Options {
    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09
    }

    private static func lowercased(_ byte: UInt8) -> UInt8 {
        (0x41...0x5A).contains(byte) ? byte | 0x20 : byte
    }

    private static func equalsIgnoringCase(_ bytes: ArraySlice<UInt8>, _ keyword: String) -> Bool {
        let expected = Array(keyword.utf8)
        guard bytes.count == expected.count else { return false }
        return zip(bytes, expected).allSatisfy { lowercased($0) == lowercased($1) }
    }

    private static func isAlpha(_ byte: UInt8) -> Bool {
        (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte)
    }

    private static func isDigit(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte)
    }

    /// `scheme "://" host [ ":" port ]`, as RFC 6454, section 6.2, serializes an origin.
    ///
    /// The scheme follows RFC 3986, section 3.1. The host is any non-empty run of visible
    /// ASCII without `/`, `?`, `#` or `@`; an IPv6 literal is bracketed. The port is digits.
    private static func isSerializedOrigin(_ bytes: ArraySlice<UInt8>) -> Bool {
        var index = bytes.startIndex
        let end = bytes.endIndex

        guard index < end, isAlpha(bytes[index]) else { return false }
        index += 1
        while index < end,
            isAlpha(bytes[index]) || isDigit(bytes[index]) || bytes[index] == 0x2B
                || bytes[index] == 0x2D || bytes[index] == 0x2E
        {
            index += 1
        }
        let separator: [UInt8] = [0x3A, 0x2F, 0x2F]
        guard end - index > separator.count, Array(bytes[index..<(index + 3)]) == separator else {
            return false
        }
        index += 3

        let hostStart = index
        if bytes[index] == 0x5B {
            while index < end, bytes[index] != 0x5D { index += 1 }
            guard index < end else { return false }
            index += 1
        }
        while index < end, bytes[index] != 0x3A {
            let byte = bytes[index]
            guard byte > 0x20, byte < 0x7F, byte != 0x2F, byte != 0x3F, byte != 0x23, byte != 0x40,
                byte != 0x5B, byte != 0x5D
            else { return false }
            index += 1
        }
        guard index > hostStart else { return false }

        if index < end {
            index += 1
            guard index < end else { return false }
            while index < end {
                guard isDigit(bytes[index]) else { return false }
                index += 1
            }
        }
        return true
    }
}
