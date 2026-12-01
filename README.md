# ietf-rfc-7034

Use this package when you send or read the `X-Frame-Options` HTTP header field, which tells a browser whether a page may be shown in a frame. Start from `IETF.RFC.`7034`.Frame.Options`: write a value with `value` under the name `IETF.RFC.`7034`.Frame.Options.name`, and read one with `IETF.RFC.`7034`.Frame.Options(parsing:)`, which refuses anything else with an `IETF.RFC.`7034`.Frame.Options.Error`.

## Laws

- `value` writes `DENY`, `SAMEORIGIN`, or `ALLOW-FROM`, one space and the origin as given. `name` is `X-Frame-Options`.
- `init(parsing:)` ignores spaces and tabs around the value and the case of `DENY`, `SAMEORIGIN` and `ALLOW-FROM`. Anything else, or anything after `DENY` or `SAMEORIGIN`, is refused as `unknown` with the trimmed value. An empty value is refused as `empty`.
- `ALLOW-FROM` needs one or more spaces or tabs and then one serialized origin: a scheme, `://`, a host, and optionally `:` and a port. The origin is kept as written. No origin is refused as `missingOrigin`; a path, user information, a second origin or a bad port is refused as `invalidOrigin`.
- Current browsers do not honour `ALLOW-FROM`, and a browser that ignores it applies no framing restriction. It is parsed so that a received value can be read; do not send it to protect a page. Use the Content Security Policy directive `frame-ancestors` instead.
- Every value that `value` writes parses back to an equal value.
