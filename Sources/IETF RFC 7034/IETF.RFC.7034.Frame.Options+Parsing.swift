extension IETF.RFC.`7034`.Frame.Options {
    public init(parsing value: some StringProtocol) throws(Error) {
        let text = String(value)
        let bytes = text.utf8.span
        var start = 0
        var end = bytes.count
        while start < end, Self.isWhitespace(bytes[start]) { start += 1 }
        while end > start, Self.isWhitespace(bytes[end - 1]) { end -= 1 }
        guard start < end else { throw .empty }

        var tokenEnd = start
        while tokenEnd < end, !Self.isWhitespace(bytes[tokenEnd]) { tokenEnd += 1 }
        let token = bytes.extracting(start..<tokenEnd)

        if Self.equalsIgnoringCase(token, "DENY"), tokenEnd == end {
            self = .forbidden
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
            let origin = bytes.extracting(originStart..<end)
            let originText = Self.string(text, originStart..<end)
            guard Self.isSerializedOrigin(origin) else { throw .invalidOrigin(originText) }
            self = .allowFrom(origin: originText)
            return
        }
        throw .unknown(Self.string(text, start..<end))
    }
}

extension IETF.RFC.`7034`.Frame.Options {
    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09
    }

    private static func lowercased(_ byte: UInt8) -> UInt8 {
        (0x41...0x5A).contains(byte) ? byte | 0x20 : byte
    }

    private static func equalsIgnoringCase(_ bytes: Span<UInt8>, _ keyword: String) -> Bool {
        let expected = keyword.utf8.span
        guard bytes.count == expected.count else { return false }
        var index = 0
        while index < bytes.count {
            guard lowercased(bytes[index]) == lowercased(expected[index]) else { return false }
            index += 1
        }
        return true
    }

    private static func string(_ text: String, _ range: Range<Int>) -> String {
        let start = text.utf8.index(text.utf8.startIndex, offsetBy: range.lowerBound)
        let end = text.utf8.index(start, offsetBy: range.count)
        return String(Substring(text.utf8[start..<end]))
    }

    private static func isAlpha(_ byte: UInt8) -> Bool {
        (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte)
    }

    private static func isDigit(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte)
    }

    private static func isSerializedOrigin(_ bytes: Span<UInt8>) -> Bool {
        var index = 0
        let end = bytes.count

        guard index < end, isAlpha(bytes[index]) else { return false }
        index += 1
        while index < end,
            isAlpha(bytes[index]) || isDigit(bytes[index]) || bytes[index] == 0x2B
                || bytes[index] == 0x2D || bytes[index] == 0x2E
        {
            index += 1
        }
        guard end - index > 3, bytes[index] == 0x3A, bytes[index + 1] == 0x2F, bytes[index + 2] == 0x2F else {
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
