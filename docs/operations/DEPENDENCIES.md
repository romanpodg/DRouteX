# P0-05 DNS/proxy dependency inventory

Date: 2026-10-16. Status: **P0-05 qualification complete; no production adoption**.
The owner selected HTTP CONNECT over TLS and approved this exact candidate set for
isolated compatibility and transitive-license checks. Original DRouteX code remains
Apache-2.0. The owner separately approved Apache-2.0, MIT, ISC, BSD-3-Clause and
Unicode-3.0 for dependencies, with their texts and notices preserved. The owner
separately approved Zlib on 2026-10-17, preserving copyrights/notices and marking
modified sources. Original DRouteX licensing is unchanged. Other licenses
and new dependencies retain owner review. No legal compatibility opinion is implied
by a technical SPDX/policy check.

## December 2026 lockfile maintenance

On 2026-12-10 the owner approved qualifying `pin-project-lite` 0.2.19 and
updating the consuming lockfiles after verification. The maintainer yanked
0.2.17 over a pinning soundness problem and fixed it in 0.2.19. The downloaded
archive matched the registry checksum
`f120c8d5021b34abd2f2ffd7ee96687cbcd6c54a3e68d86b6169f4a5cd480ffe`.
Its Apache and MIT license files match the hashes in the original inventory.
[Upstream release](https://github.com/taiki-e/pin-project-lite/releases/tag/v0.2.19)

Cargo resolved only the version and checksum of `pin-project-lite` in the
workspace and the four DNS, TLS and SQLite qualification lockfiles that use it.
The upstream lockfile included with the vendored SQLx crate remains part of its
recorded provenance. On Debian 13, the workspace passed `cargo check` for all
targets and all five updated locks passed the locked dependency audit. Existing
Serde-family yank warnings remain a separate maintenance item. The isolated
HTTP/2 candidate also passed its locked audit and TLS negotiation smoke using
0.2.19. This update adds no runtime feature or dependency edge.

## Exact candidates and provenance

| Crate | Version | Registry license expression | Declared Rust minimum | Archive SHA-256 |
|---|---|---|---|---|
| [Tokio](https://docs.rs/crate/tokio/1.53.3) | 1.53.3 | MIT | 1.71 | ce3335fa71841cda333a58d7615b03901380ecf09d59b3296d21f8bbac0dde4e |
| [Hickory-Proto](https://docs.rs/crate/hickory-proto/0.26.3) | 0.26.3 | MIT OR Apache-2.0 | 1.88 | 12b92608f679a6fa515dd1d15c1ff89443026e391200a2c840c7afcba482893d |
| [Rustls](https://docs.rs/crate/rustls/0.23.46) | 0.23.46 | Apache-2.0 OR ISC OR MIT | 1.71 | 48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf |
| [Tokio-Rustls](https://docs.rs/crate/tokio-rustls/0.26.6) | 0.26.6 | MIT OR Apache-2.0 | 1.71 | c9cc2678c2cdd569ef8215e2afd7954ada2ae20b4fdd2c5fe6139a3b02d105db |

The exact official crates.io version metadata and static.crates.io archives were
downloaded on 2026-10-16. SHA-256 matched the registry checksum for all four; none
was yanked. Cargo.toml and license files were inspected from the archives before
building. Registry checksums establish artifact consistency, not an independent
publisher signature. Cargo's locked resolution verifies transitive checksums.
The approved compiler/MSRV tested here is Rust 1.99.0, Edition 2024; upstream minima
are declarations, not tests on those older compilers.

The intentional [qualification package](../../tests/dependencies/README.md) is outside
the production workspace. Its [Cargo.lock](../../tests/dependencies/Cargo.lock) is
the resolution authority: 107 registry packages, plus the test package. The
[inventory](DEPENDENCY_INVENTORY.csv) records every locked package's version, SPDX
expression, registry checksum and hashes of top-level license/notice files. It
includes target-specific packages not built on Windows/Linux and optional lockfile
entries; it must not be read as the list linked into a shipped binary. The actual
target feature graph must be recorded again at production adoption/distribution.
Four target-only packages (jni, jni-macros, jni-sys-macros and r-efi) have license
metadata but no top-level license/notice text in their downloaded package; their
inventory text-hash cell is intentionally empty. They are not built for either
tested Windows/Linux target. Do not distribute those targets until exact upstream
texts/attribution are obtained and preserved; revisit if the supported target set
or dependency feature graph changes. A metadata-only license pass is not notice proof.

Tokio enables only rt-multi-thread/macros/net/io-util/time for the probe; no full,
process or io-uring feature. Hickory uses std defaults for wire parsing; this does
not adopt its resolver, DNSSEC policy or an application-level IDNA contract.
Rustls/Tokio-Rustls retain their default AWS-LC and TLS 1.2/1.3 configuration;
Rustls's default post-quantum preference remains enabled. No alternate crypto
provider, FIPS claim, custom verifier or TLS interception is introduced.

## Transitive licenses and audit decisions

AWS-LC resolves to aws-lc-rs 1.18.2 and aws-lc-sys 0.46.0. Their compound SPDX
expressions contain **AND** obligations; accepting one license is insufficient.
The native aggregate LICENSE covers AWS-LC/BoringSSL/OpenSSL/other contributions,
including Apache-2.0, ISC, MIT and BSD-3-Clause. Preserve that complete license and
all referenced notices at redistribution; do not relabel the native code Apache-only.
Unicode/ICU data/code introduces Unicode-3.0 obligations. OR alternatives may be
satisfied by an approved permissive option; the policy does not approve LGPL,
Unlicense, CC0, LLVM exceptions or every alternative merely because metadata lists it.

Initial cargo-deny 0.20.2 against Apache-only policy exited **4**: advisories, bans
and sources passed; licenses failed. After explicit owner approval, a fresh advisory
fetch and the full locked check exited **0**: all four categories passed. No advisory
exception, unlicensed exception, source allowlist bypass or suppression was added.
Known advisory status is dated evidence, not a guarantee against unknown defects.

The all-target graph reports duplicate syn 2.0.119/3.0.9: Android-only JNI macros
require the older line while current proc macros require the newer line. Keep both
locked for qualification instead of forcing an incompatible upgrade or suppressing
the finding. Revisit at production target selection or the next dependency update;
the target-specific graphs, binary contribution and notice inventory must be checked.
No non-approved target is thereby supported.
Windows/Linux cargo tree --duplicates shows no competing syn versions; getrandom
0.4.3 appears in separate host-build and target-runtime feature contexts, not as
two locked versions. Retain these contexts; no public type crosses between them.

## Actual tests and remaining evidence

Windows x86_64/MSVC with the project-local Rust 1.99.0 built the approved defaults
without installing CMake/NASM or another compiler; AWS-LC used the existing native
toolchain/package-provided assets. Three qualification tests passed: independent DNS
wire vector/truncation, trusted TLS with numeric CONNECT/407/binary bytes, and wrong
hostname/untrusted CA rejection. The TLS server is a bounded loopback test peer,
not a production outbound connector or independent interoperability reference.
Sandboxed socket/native compiler access failed; running the same authorized local
test outside that restriction passed. The tracked package also passed Clippy with
warnings denied. Linux qualification passed in CI. Each of the three tests was
observed failing with an intentionally corrupted expectation, then restored; no
mutation is present in tracked source. The final tracked-source run used its own
build directory to avoid reusing the exploratory package's mutation-test cache.

[Actions run 38867986135](https://github.com/romanpodg/DRouteX/actions/runs/38867986135)
passed all seven jobs on `1ed74f933fdbfc5cf3265a4a4c82648fd1278234`, including
Linux qualification (3 tests, fmt/Clippy), both platform workspace/planning jobs,
both locked dependency inventories and OIDC uploads. The exact head's Codecov report
is processed; Rust config remains 5/8 instrumented lines, not aggregate tool coverage.
The independent read-only built-in Codex Code Review completed on 2026-10-16 with
no confirmed defect. Its sandbox prevented repeating every test/advisory command;
the actual local and CI results above provide that execution evidence. An earlier
review was interrupted by account limits and is not counted as completed.

[CodeScene 7981306](https://codescene.io/projects/86145/delta/results/7981306)
failed only the new test's Large Method score (9.60); two other gates passed.
Tests are outside the owner's independent metric-improvement scope. No functional
defect was identified, suppression added or score-only refactor performed; the
repository-wide check remains failed. The disposition and target-only notice gaps
are recorded in [OPEN_DECISIONS](../planning/OPEN_DECISIONS.md#p0-05-review-dispositions).

Existing OpenSSL **3.5.5** in the approved Ubuntu WSL lab generated disposable CA
and proxy identities. No root trust store, deployment certificate, ACME account or
private key lifecycle was configured. The helper uses standard OpenSSL commands;
all keys/certificates stay in ignored .setup. Operator certificate provisioning,
renewal, trust source and restart behavior remain D21/P3-07/P11 decisions.

The independent Python stdlib/OpenSSL network fixture previously passed the
protected numeric CONNECT path, proxy auth/target denials, dual-stack origin TLS
certificate/egress checks and strict outage handling in P0-03. The fresh P0-05 WSL
run on 2026-10-16 again passed all 41 observations, normal/setup-failure/SIGTERM/
SIGKILL cleanup, zero remaining processes and unchanged host networking. Report
SHA-256: `163eb09cdba791addaeb2d04f51163228d79c0efc7a62654720fd60e15adba31`.
This is fixture interoperability evidence, not DRouteX implementation proof.
Native Debian 13 product, systemd, origin-validation and real external-proxy acceptance
remain later gates.

## Dataset and update inventory

No operator filter/service dataset has been supplied or bundled. There is therefore
no dataset source/license/hash to attest and no claimed malware/adult/service coverage.
The accepted [product model](../architecture/DNS_PRODUCT_MODEL.md) requires bounded
local imports at P2-07: source/owner/license/format/version/hash plus validation and
last-known-good rollback, with revisions pinned in snapshots. A missing feed is
unavailable, never an empty successful protection feature. Remote feed downloading
and proprietary categories are outside the accepted MVP. Do not copy Control D data.

Only controlled official registry updates are eligible; change exact versions and
lockfile together, inspect source/checksum/license/advisory/feature changes, rerun
qualification and review before adoption. Do not use cargo update as silent approval.
At P11-05, generate distribution notices from the actual shipped target tree, retain
complete third-party texts/copyrights and native bundled notices, then verify the
release archive contains them. This task does not distribute dependency binaries.
Managed-engine versions/licenses/packaging remain explicitly deferred in the
[engine matrix](../architecture/ENGINE_MATRIX.md).

## Subsequent P1-01 identity dependency

After P0-05 completion the owner separately selected UUIDv4 resource IDs and
qualification of uuid 1.28.0. The [domain review](../planning/P1_01_DOMAIN_REVIEW.md)
and [UUID inventory](UUID_INVENTORY.csv) record that std parse/format-only adoption.
The 107-artifact inventory above remains the P0-05 network qualification snapshot;
it is not the production UUID target tree or a release notice bundle. The network
candidate stack remains outside production crates.

## Subsequent P1-02 configuration dependencies

The owner separately approved parser/path qualification and the strict input
profile. The [configuration review](../planning/P1_02_CONFIG_REVIEW.md) records
compatibility, feature limits and adoption in droutex-config only. The
[config inventory](CONFIG_INVENTORY.csv) covers all 51 current production-lock
registry archives and notice hashes; it supersedes neither historical snapshot
nor the release requirement to include complete target-specific notices. Raw
parser errors are never exported; all three tested parsers can echo input values.

The 2026-12-10 security follow-up pins `serde_json` 1.0.157 in the workspace
and standalone SQLite qualification locks. The configuration inventory above
is the historical P1-02 snapshot.
[Advisories and archive verification](../planning/P6_01_AUTH_CONTRACT.md#post-merge-dependency-verification)


## Subsequent P1-03 storage dependencies

The [storage review](../planning/P1_03_STORAGE_REVIEW.md) records the separately
approved SQLx/Tokio profile, native SQLite finding, exact upstream manifest patch,
Zlib decision and qualification before storage adoption. Qualification inventory
and [production inventory](STORAGE_INVENTORY.csv) are separate historical snapshots.
The latter has 167 registry artifacts plus a separately fingerprinted local driver;
complete SQLx license texts are preserved with that driver. SQLite's native source
identity is verified separately from the MIT wrapper/RustSec metadata. No other
database driver, SQLx macro, extension-loading or plaintext-verifier API is enabled.
Release notices still follow the actual shipped target and include native texts;
an all-target lock includes optional crates that were not built.

## P1-07 secret primitive qualification

The owner separately approved external key/rotation, conditional AWS-LC/zeroize
AES-256-GCM-SIV qualification and official packaged Windows NASM objects. The
[review](../planning/P1_07_SECRET_REVIEW.md) and [standalone package](../../tests/secret-dependencies/README.md)
record profile, native/source provenance, published advisory review and limits.
The15-artifact [inventory](SECRET_QUALIFICATION_INVENTORY.csv) is a qualification
snapshot, not production adoption or complete release notices. Exact qualification
head203c76f passed actual Windows/Linux CI and independent read-only/never review;
the owner accepted the envelope/keyring/persistence/export profile D33 before
dependent implementation. See D33 and the secret review.

## P1-05 snapshot signature qualification

Owner D34 approved Ed25519 qualification in the same pinned AWS-LC1.18.2 profile,
with a separate controller signing key and consumer public trust keys. The existing
standalone package/CI jobs add RFC8032 vectors and failure probes without changing
locks, registry artifacts, features, licenses or native object provenance. See the
[P1-05 review](../planning/P1_05_SNAPSHOT_REVIEW.md). Production adoption and complete
snapshot/replay/rotation contracts remain gated.

## P2-01 domain profile

Owner D37 conditionally approved exactly idna1.1.0 (defaults off, std/compiled_data).
Qualification head a60b3e4 passed actual Windows/Linux CI39156440746, fresh deny and
independent linked-account review before adding the direct policy dependency.
All29 registry archives, extracted files and license/notice hashes were checked in
the [inventory](POLICY_DOMAIN_DEPENDENCY_INVENTORY.csv); no package version/checksum
changed from the existing root lock. This snapshot is not complete release notices.
The [review](../planning/P2_01_DOMAIN_REVIEW.md) records malformed-ACE refusal via
same-library roundtrip, CDN compatibility, selected Unicode17 fixture scope and
failed exploratory16/18 repertoire comparisons. Production implementation acceptance
remains pending; no URL/TLS/destination authority follows from DNS normalization.

## P2-07 bounded security correction

Owner D42 approved qualification/conditional adoption of exactly rustls-webpki0.103.16
for RUSTSEC-2026-0382 in this existing standalone TLS inventory. The current
[inventory](DEPENDENCY_INVENTORY.csv) updates only that version/checksum; the other106
registry artifacts and original qualification history remain unchanged. Actual
checks and outstanding acceptance gates are recorded in the
[security qualification](WEBPKI_SECURITY_UPDATE.md). This does not adopt TLS into
the production workspace or distribute any additional target.

## P3-02 isolated client qualification

Owner D51/D52 qualification of exactly hickory-net0.26.3 defaults-off/tokio
completed normal PR113 mergef136ac82 and exact-main40631471007 checks/reports.
Only the composed role with mandatory DRouteX validation, bounded ingress,
one absolute deadline and explicit TCP abort/join is qualified. Raw TCP question
matching remains insufficient for the strict standalone role. The separate
[inventory](DNS_CLIENT_DEPENDENCY_INVENTORY.csv) records103 registry archives
and notices; the owning [review](../planning/P3_02_CLIENT_QUALIFICATION_REVIEW.md)
records actual platform, graph/license/advisory and lifecycle evidence.
Root production dependencies are unchanged at qualification completion. The owner
separately accepted [D53](../planning/P3_02_FORWARDING_CONTRACT.md) on2026-10-28:
conditional exact-client production adoption follows its bounded application
profile and independent implementation proof after PR114 documentation gates.

## P3-02 conditional application adoption

PR115 implements D53 with exactly hickory-net0.26.3 defaults-off/tokio and the
existing pinned Proto0.26.3/Tokio1.53.3 dependencies. The root lock adds only
hickory-net0.26.3, async-trait0.1.92 and futures-macro0.3.34. Their registry archive
checksums and all inventoried license/notice hashes match the accepted client
inventory. Existing root registry versions/checksums remain unchanged. No resolver,
recursor, TLS, DNSSEC crypto or additional target is adopted.

Actual full-workspace Linux/Windows target feature graphs were inspected. Existing
SQLx/storage contexts additionally unify futures sink/io, tracing attributes/log,
URL defaults and Tokio fs; these are existing workspace features, not a claim that
the application graph equals the isolated client's graph. The Hickory direct
features stay at the accepted profile. Independent application checks exercise
this complete unified graph. On2026-10-31 a fresh advisory fetch and all seven
locked dependency bundles passed without exceptions or policy changes.

The [application review](../planning/P3_02_FORWARDING_REVIEW.md) owns adoption
acceptance, exact-head reviews and platform/merge gates. Qualification alone and
local dependency checks do not pass those application gates. PR115 normal merge
and all 11 exact-main `41191488105` jobs/both processed reports now fulfill the bounded
application gates, with the linked temporary minor empty-RDATA compatibility
disposition. This does not qualify a vendor patch, another feature profile or full
RR transparency. Distribution must
preserve the existing complete inventory notices and approved target restrictions.
