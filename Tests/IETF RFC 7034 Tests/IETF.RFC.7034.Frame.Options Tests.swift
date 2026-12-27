import IETF_RFC_7034
import Testing

enum `IETF.RFC.7034.Frame.Options Tests` {}

extension `IETF.RFC.7034.Frame.Options Tests` {
    @Suite
    struct `X-Frame-Options` {
        @Suite struct Unit {}
        @Suite struct `Edge Case` {}
    }
}

typealias Options = IETF.RFC.`7034`.Frame.Options

extension `IETF.RFC.7034.Frame.Options Tests`.`X-Frame-Options`.Unit {
    @Test
    func `Header field name`() {
        #expect(Options.name == "X-Frame-Options")
    }

    @Test
    func `Values serialize as the RFC writes them`() {
        #expect(Options.forbidden.value == "DENY")
        #expect(Options.sameOrigin.value == "SAMEORIGIN")
        let allowFrom = Options.allowFrom(origin: "https://example.com")
        #expect(allowFrom.value == "ALLOW-FROM https://example.com")
        #expect(Options.forbidden.description == "DENY")
    }

    @Test(arguments: [
        Options.forbidden,
        .sameOrigin,
        .allowFrom(origin: "https://example.com"),
        .allowFrom(origin: "http://example.com:8080"),
        .allowFrom(origin: "https://[2001:db8::1]:443"),
    ])
    func `Each value round trips`(option: Options) throws {
        #expect(try Options(parsing: option.value) == option)
    }

    @Test(arguments: ["deny", "Deny", "dEnY", "DENY"])
    func `DENY ignores case`(text: String) throws {
        #expect(try Options(parsing: text) == .forbidden)
    }

    @Test(arguments: ["sameorigin", "SameOrigin", "SAMEORIGIN", "sAmEoRiGiN"])
    func `SAMEORIGIN ignores case`(text: String) throws {
        #expect(try Options(parsing: text) == .sameOrigin)
    }

    @Test(arguments: ["allow-from", "Allow-From", "ALLOW-FROM", "aLLoW-fRoM"])
    func `ALLOW-FROM ignores case and keeps the origin as written`(keyword: String) throws {
        let parsed = try Options(parsing: keyword + " https://Example.com")
        #expect(parsed == .allowFrom(origin: "https://Example.com"))
    }

    @Test(arguments: ["ALLOWALL", "SAME-ORIGIN", "DENY-ALL", "none", "ALLOW FROM https://a.com"])
    func `Unknown value is refused with a typed error`(text: String) {
        #expect(throws: Options.Error.unknown(text)) {
            try Options(parsing: text)
        }
    }
}

extension `IETF.RFC.7034.Frame.Options Tests`.`X-Frame-Options`.`Edge Case` {
    @Test
    func `Surrounding spaces and tabs are ignored`() throws {
        #expect(try Options(parsing: "  DENY\t") == .forbidden)
        let parsed = try Options(parsing: "\tALLOW-FROM \t https://example.com  ")
        #expect(parsed == .allowFrom(origin: "https://example.com"))
    }

    @Test(arguments: ["", "   ", "\t"])
    func `Empty value is refused`(text: String) {
        #expect(throws: Options.Error.empty) {
            try Options(parsing: text)
        }
    }

    @Test
    func `Text after DENY or SAMEORIGIN is refused`() {
        #expect(throws: Options.Error.unknown("DENY SAMEORIGIN")) {
            try Options(parsing: "DENY SAMEORIGIN")
        }
        #expect(throws: Options.Error.unknown("DENY, DENY")) {
            try Options(parsing: "DENY, DENY")
        }
        #expect(throws: Options.Error.unknown("SAMEORIGIN https://example.com")) {
            try Options(parsing: "SAMEORIGIN https://example.com")
        }
    }

    @Test
    func `ALLOW-FROM needs a space or tab before its origin`() {
        #expect(throws: Options.Error.unknown("ALLOW-FROMhttps://example.com")) {
            try Options(parsing: "ALLOW-FROMhttps://example.com")
        }
    }

    @Test(arguments: ["ALLOW-FROM", "allow-from   "])
    func `ALLOW-FROM without origin is refused`(text: String) {
        #expect(throws: Options.Error.missingOrigin) {
            try Options(parsing: text)
        }
    }

    @Test(arguments: [
        "example.com",
        "https://",
        "https://example.com/",
        "https://example.com/path",
        "https://example.com:",
        "https://example.com:80a",
        "https://example.com https://example.org",
        "https://user@example.com",
        "1http://example.com",
        "https://[::1",
        "https",
        "https:/example.com",
        "https://a b",
        "https://:80",
        "https://exam\u{7F}ple.com",
        "https://b\u{FC}cher.example",
        "https://example.com?query",
        "https://example.com#fragment",
        "https://a[b",
        "https://a]b",
        "https://[::1]/",
        "https://[::1]:",
        "ht_tp://example.com",
    ])
    func `ALLOW-FROM with an invalid origin is refused`(origin: String) {
        #expect(throws: Options.Error.invalidOrigin(origin)) {
            try Options(parsing: "ALLOW-FROM " + origin)
        }
    }
}

extension `IETF.RFC.7034.Frame.Options Tests`.`X-Frame-Options`.`Edge Case` {
    @Test(arguments: [
        "a://b",
        "web+app-v1.2://example.com",
        "https://[::1]",
        "https://example.com:0",
        "https://!~",
    ])
    func `ALLOW-FROM keeps each form of a serialized origin`(origin: String) throws {
        #expect(try Options(parsing: "ALLOW-FROM " + origin) == .allowFrom(origin: origin))
    }

    @Test
    func `An unknown value is refused with the value trimmed of spaces and tabs`() {
        #expect(throws: Options.Error.unknown("ALLOWALL")) {
            try Options(parsing: " \tALLOWALL\t ")
        }
    }
}
