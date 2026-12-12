#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_7034
    import Testing

    extension Allocations {
        @Test
        func `IETF.RFC.7034.Frame.Options.init(parsing:) reads a keyword`() {
            Self.record("IETF.RFC.`7034`.Frame.Options.init(parsing:)", expected: 0) {
                do throws(IETF.RFC.`7034`.Frame.Options.Error) {
                    Benchmark.consume(try IETF.RFC.`7034`.Frame.Options(parsing: "SAMEORIGIN"))
                } catch {}
            }
        }
    }
#endif
