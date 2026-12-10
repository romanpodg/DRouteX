# Personal encrypted DNS transport qualification

On 2026-12-10 the owner approved qualification and conditional adoption of
Hyper 1.13.0 with HTTP/2, `h2` 0.4.21, and the existing Rustls 0.23.46 and
Tokio-Rustls 0.26.6 profile for P3-07. The package pins the approved feature
and version profile outside the product workspace. The three newly resolved
packages are `h2` 0.4.21, `tokio-util` 0.7.20, and `fnv` 1.0.7. The existing
license allowlist and Rust 1.99.0 apply. See [the lockfile](Cargo.lock).

The three downloaded archives match their locked checksums. The SHA-256
fingerprints of their license texts are recorded below.

| Package | License text | SHA-256 |
|---|---|---|
| `h2` | `LICENSE` | `b21623012e6c453d944b0342c515b631cfcbf30704c2621b291526b69c10724d` |
| `tokio-util` | `LICENSE` | `253cd04c6714889df2d32f3f64d669179a1c95c76ac43c40882c52eb06bc3552` |
| `fnv` | `LICENSE-APACHE` | `a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2` |
| `fnv` | `LICENSE-MIT` | `65fdb6c76cd61612070c066eec9ecdb30ee74fb27859d0d9af58b9f499fd0c3e` |

The tests use verified TLS over bounded in-memory streams. They cover DoH
GET and POST over HTTP/2, HTTP/1.1 POST compatibility, rejection above the body
limit and the advertised HTTP/2 stream limit. They also carry a length-prefixed
DoT request and reject a mismatched TLS hostname. The fixture echoes a wire vector to qualify
byte transport. Actual DNS processing, real listener ports, resolver
capabilities, and roaming remain P3-07 application work.
[DoH specification](https://www.rfc-editor.org/rfc/rfc8484.html)
[DoT specification](https://www.rfc-editor.org/rfc/rfc7858.html)

The Foundation workflow runs this package on Windows and Linux with fresh
test certificates from the existing dependency qualification generator.
Generate the fixtures in a disposable directory and set
`DROUTEX_QUALIFICATION_CERT_DIR` to that directory for local runs.

```sh
python3 tests/dependencies/prepare_certificates.py .setup/personal-dns-certificates
DROUTEX_QUALIFICATION_CERT_DIR="$PWD/.setup/personal-dns-certificates" cargo test --manifest-path tests/personal-dns-dependencies/Cargo.toml --locked
cargo deny --manifest-path tests/personal-dns-dependencies/Cargo.toml --locked check
```
