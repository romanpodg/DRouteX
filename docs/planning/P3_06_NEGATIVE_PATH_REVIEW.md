# P3-06 controlled negative-path evidence

Reviewed 2026-11-10. Baseline runtime:
`ac80c2d054342241b8cad09b6f6c251eb1542975`. This follow-up adds only tests and
evidence. No production admission, timeout, origin or relay behavior changed.

## Scope and results

The owner authorized the four negative-path groups and testing on the connected
dedicated Debian server. The tests exercise the actual preview listener, signed
deployment/admission, ClientHello inspection, origin response interpretation,
connection/relay and owned shutdown with real loopback TCP/UDP sockets.

Origin DNS and the final dial use explicit test-only substitution. ClientHello
is synthetic; the new tests do not perform cryptographic TLS or establish a
public gateway/origin route. No external domain, public test listener, firewall
or host DNS change was needed. The existing Linux OpenSSL test separately ran a
real local TLS/certificate/hostname check; it also retains its controlled dial.

The [new cases](../../crates/droutex-gateway/src/listener/preview/negative.rs)
cover the requested groups:

| Group | Case and assertion |
|---|---|
| Wrong SNI/ECH/unapproved target | `wrong_sni_and_ech_refuse_before_origin_with_a_working_positive_control`: unauthorized name and ECH return no bytes and produce neither origin DNS nor TCP traffic. The same fixture then completes a valid bidirectional exchange, preventing a broken setup from counting as successful refusal. |
| Lease expiry | `lease_expiry_during_a_live_connection_blocks_both_directions`: a valid exchange precedes real conservative clock expiry. The test requires explicit core `AdmissionCode::Lease`, then checks no newly supplied client or origin bytes cross the connection. |
| Configuration and revocation | Separate `generation_replacement_during_transfer_blocks_both_directions` and `route_revocation_during_transfer_blocks_both_directions` replace the signed generation or remove the route after an acknowledged exchange. Both directions must then close without forwarding late bytes. |
| Origin failure and strict policy | `unavailable_origin_closes_the_client_without_a_successful_relay` keeps the numeric port reserved but non-listening. `origin_loss_after_exchange_closes_client_without_reconnecting` closes an established origin after valid traffic, observes client EOF/reset and no reconnect in the bounded observation window. `unsupported_protected_policy_never_reaches_a_working_direct_origin` confirms a real authorized `ProtectedProxy` intent and proves the preview never connects its available Direct test origin. Protected transport itself remains unimplemented. |

These cover pending reads awakened by post-change input. They do not cover every
publication schedule, saturated pending writes, an encrypted long-running TLS
transfer, or every origin/proxy outage. Fresh requests through cached DNS answers
remain covered separately by the earlier manual public-origin probe.

## Fixture controls and failure history

- The ordinary host clock API runs in a bounded blocking context; no fake clock,
  enlarged production deadline or relaxed lease check is introduced. The manual
  lease retains its minimum legal lifetime by starting in the past, while its
  remaining lifetime is short enough for a bounded test.
- New fixtures share a test-only semaphore so their native inventory subprocess
  startup does not compete with another new fixture. Existing tests and product
  queues/limits are unchanged.
- Initial Windows and Debian lease attempts hit `CheckpointRequired` instead of
  lease expiry. An initial Windows positive control also timed out. Fixtures now
  use the existing gateway test's conservative clock window, and the short lease
  expires before its next checkpoint boundary. Earlier failures remain failures;
  they are not counted as lease-expiry proof or as a production fix.
- Review found a test-only race between a successful authority check and a
  heartbeat crossing expiry. Heartbeats were removed from the bounded expiry
  wait; the initial bidirectional proof and explicit Lease refusal remain.
- Clippy initially rejected redundant `matches!(result, Ok(_))`; it was replaced
  with `result.is_ok()` without changing refusal assertions.
- Windows CI on `6d561d4` in run 42856025377 passed 49 gateway cases but failed
  the lease observer on `AdmissionCode::Unavailable`. The fixture's concurrent
  clock refresh sets `checkpoint_failed` while committing its floor, intentionally
  returning Unavailable; a due floor can similarly return CheckpointRequired.
  The observer now retries only these maintenance refusals within its existing
  12-second bound. Only explicit Lease completes the wait. Other refusals still
  fail, the clock worker must join successfully, and the initial bidirectional
  exchange plus both post-expiry byte denials remain mandatory. No runtime
  admission check, lease or deadline is relaxed.
- Windows mutation checks compiled and failed behaviorally when current authority checks
  were disabled, and independently when `ProtectedProxy` was incorrectly allowed
  through the Direct connector. Failure was the missing bounded connection
  closure. Both mutations were restored before final verification.

## Actual platform evidence

Pinned compiler on both hosts: Rust 1.99.0 (`b940084d7`).

| Command/check | Windows native | Debian 13.7 x86_64 native |
|---|---|---|
| `cargo fmt --all -- --check` | PASS | PASS |
| `cargo clippy -p droutex-gateway --all-targets --all-features --locked -- -D warnings` | PASS | PASS |
| `cargo test -p droutex-gateway --all-features --locked` | 50 tests and one doctest PASS | 51 tests and one doctest PASS, including the Linux-only OpenSSL test |
| `cargo clippy -p droutex-gateway -p droutex-dns --all-targets --all-features --locked -- -D warnings` | Gateway portion checked above; full bundle not repeated | PASS |
| `cargo test -p droutex-dns --all-features --locked` | Not repeated; earlier owner-host IPv6 failures remain recorded | 123 tests PASS, including IPv6 and native filesystem/checkpoint cases |

Full runs above report zero failed, ignored or filtered tests. The seven new
negative cases pass on both hosts. The Windows OpenSSL case is not compiled;
the differing totals are not equivalent TLS evidence.

Debian application tests ran as a separate ordinary UID 1000 with effective
capabilities `0000000000000000`, not as the SSH setup account. Build concurrency
was one on the small server. Rust was installed in that test user's profile;
existing host services and network settings were preserved.

The initial remote copy was a tracked-only archive of the baseline, with only
the module declaration and new test file overlaid. For initial commit `e2a3327`,
local/remote SHA-256 values matched for the tested source:

- `listener/preview.rs`:
  `d38cda4077f3598e1d8f9179f64bf18f5700b892845aacb026bce93de019bd43`
- `listener/preview/negative.rs`:
  `3a6b44e7c5c5e5745533a1450eccd2f99137c14cb39622023c8f048086447221`

The initial commit packages those tested sources with this evidence. Remote
access keys, addresses, credentials, caches and build output are not part of the
commit. Current-head hosted CI/account review remain separate gates.

The clock-maintenance observer follow-up passes five focused lease repetitions
on each host, then the full gateway suite: Windows 50 tests and one doctest;
Debian 51 tests and one doctest including OpenSSL. Applicable formatting/Clippy
also pass. The repetitions intentionally filter unrelated cases; final full
gateway runs have zero failed, ignored or filtered tests. This test-only change
uses the separately qualified libsqlite3-sys 0.39.1 / SQLite 3.54.1 profile; it
does not change production code or require repeating unrelated DNS/storage runs.
The updated `negative.rs` SHA-256, normalized to LF, is
`66769d63b5afc583a98e6d039ed2d177ebb09c0defb719c779015e89dd4adaeb`.
Separate local standards/spec passes found no concrete remaining defect.

## Native DNS-to-TLS and controlled TLS follow-up

The 2026-11-27 run used Debian 13 x86_64, Rust 1.99.0 and UID 1000 with
zero effective capabilities. The baseline archive for PR #127 head
`48e64489918f4808adee6afad0f38a8e2f84102f` matched SHA-256
`85cc5a4b026a1f5a379e1578bb22006610d2bb68d4395fadb54445bb172858a6`
locally and on Debian. A direct host run failed at loopback port 443 because
the unprivileged port floor was 1024.

The owner approved a disposable user and network namespace. It used the
Debian packages slirp4netns 1.2.1-1.1 and libslirp0 4.8.0-1+deb13u1
extracted into a temporary directory with no system package installation.
The namespace's port floor was 443 and the host floor remained 1024.
The probe ran as UID 1000 with empty effective capabilities. The unchanged
IPv4 probe returned the gateway A answer and verified the public TLS
certificate and hostname for example.com before receiving HTTPS 200.
After route removal it returned SERVFAIL and refused TLS through the cached
gateway address. Both PASS markers were observed.

The follow-up probe passed separately with A at `127.0.0.1` and AAAA at
`::1` using its `--ipv6` mode. Both verified HTTPS 200 and later observed
SERVFAIL and cached-address TLS refusal. Use the
[probe commands](../../crates/droutex-dns/README.md#manual-public-origin-probe).
The client address family does not govern the IP family selected by the
checked origin connector.

Run the controlled TLS follow-up with Python 3 and OpenSSL on Linux.

```sh
cargo test -p droutex-gateway --all-features --locked negative::encrypted:: -- --ignored --nocapture
```

Both tests passed on the native Debian host using the base archive and the
test-only follow-up sources. The overlay archive SHA-256 matched
`392d52b92cb70e4323d55913961ec5369f33895e94e5aeb4892c221b63021331`.
The controlled TLS origin presents a disposable
certificate for `service.test`. The client verifies the certificate and hostname
before exchanging data in both directions. Expired lease, generation replacement
and route revocation each close the connection and deny data in both directions.
Separate handshakes confirm wrong-SNI and unavailable-origin refusals and no
connection to the available direct TLS origin for a `ProtectedProxy` intent.
The managed TLS tests retain the test-only origin dial and DNS responder.
They establish encrypted relay behavior for these cases and leave operational
protected proxy transport and external ingress acceptance open.

The local standards and contract review on `48e6448` covered exact ClientHello
record/body/SNI consumption, raw ECH/ESNI refusal, deadline and resource limits,
current grant and generation authority, and connecting only to the checked
numeric origin address. It found no confirmed runtime defect in those paths.
The [CodeScene dispositions](OPEN_DECISIONS.md#p3-06-preview-review-dispositions)
retain the recorded failed check. Independent external P4-03 review remains open.

## Dependency audit follow-up

Hosted run [46034225668](https://github.com/romanpodg/DRouteX/actions/runs/46034225668)
on `d628090` rejected transitive `url` 2.5.8 under
[RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html).
The first local audit had an updated Git ref and an older advisory checkout.
Its pass does not establish the result for the current advisory data.

The workspace and four consuming qualification locks select the fixed
`url` 2.5.9 and its required `form_urlencoded` 1.2.3. There are no new
dependencies or advisory exceptions. The vendored SQLx source and its
upstream lock remain the original provenance snapshot. The workspace and all
seven qualifier audits passed against the synchronized RustSec checkout
`c5279d0b0c9e8b70df666eb6d1edbabcfd1176bd`, which contains the advisory.
Hosted coverage and account review require separate evidence on the updated SHA.

## Relay checkpoint follow-up

On `43e846e`, [Codex reported P2](https://github.com/romanpodg/DRouteX/pull/127#discussion_r4722056350):
ordinary authorization-clock maintenance could close an active preview relay.
A composed loopback regression failed on the original runtime when the
checkpoint became due. The follow-up keeps the original socket operation
across a wait and rechecks current authorization before polling it again
and before using any successful result. An in-progress durable write
reports `CheckpointRequired`. A failed write reports `Unavailable`.

The relay waits up to two seconds per checkpoint interruption, subject to
its original lifetime, idle and shutdown limits. It submits no I/O while the
checkpoint is required. The regression checks both directions, delivery of the
original payloads after checkpoint success, and session closure without late
bytes when the route is revoked during another checkpoint wait. The
[owner's review decision](OPEN_DECISIONS.md#p3-06-preview-review-dispositions)
applies to this experimental PR.

## PR 127 merge verification

PR #127 merged into `main`
on 2026-11-28 at `67c0e9802fa921023ff6a88ed692ddeaeaf99db6`. Its final head
`73ba0caae215d306e7229c53fe9dc2421eb38a97` passed all 11 Foundation jobs
and both Codecov patch checks. Codex Code Review reported no major issues
on that head. Both inline review threads were resolved. The final-head
CodeScene check failed. [PR #127](https://github.com/romanpodg/DRouteX/pull/127),
[Foundation run 46043012367](https://github.com/romanpodg/DRouteX/actions/runs/46043012367),
[Codex Code Review](https://github.com/romanpodg/DRouteX/pull/127#issuecomment-7224629681),
[CodeScene 8636660](https://codescene.io/projects/86145/delta/results/8636660)

The Windows workspace job in the first attempt of exact-main run 46119181548
passed 111 no-default-features DNS tests and failed two. Both
`validated_udp_tc_uses_tcp_at_same_pinned_target_without_datagram_retry` and
`invalid_udp_frames_use_only_explicit_fallback_and_never_authorize_tcp`
returned Windows socket error 10013 (`PermissionDenied`) from shared
UDP/TCP fixture setup before the DNS exchange. The bind that returned the
error is unknown. Attempt 2 passed all 11 jobs at the same merge commit,
including the planning/backend coverage job.
[First Windows attempt](https://github.com/romanpodg/DRouteX/actions/runs/46119181548/job/140899683249),
[Exact-main run](https://github.com/romanpodg/DRouteX/actions/runs/46119181548)

The follow-up fixture retries `AddrInUse` and `PermissionDenied` on either
bind under the existing 64-candidate and five-second setup bounds, releasing
any incomplete pair before trying another candidate. A regression injects
both errors at the UDP bind and requires a complete same-address pair.

In PR #128's initial run on `471f23c`, the hosted Windows workspace job
passed. Both previously failing cases and the new UDP bind regression passed
in the default, no-default-features and experimental workspace profiles.
The dependency job failed on a separate RustSec advisory, and the coverage
upload job was skipped. [Windows job](https://github.com/romanpodg/DRouteX/actions/runs/46451945406/job/141964538090),
[Dependency update](P1_05_SNAPSHOT_REVIEW.md#transitive-verifier-dependency-update)

On `a69c4d6`, the next Windows no-default-features run passed 113 DNS tests
and failed `checkpoint_before_first_socket_poll_rechecks_changed_self_inventory`
with socket error 10013 during paired loopback setup. The checkpoint fixture
now binds only the protocol under test. Each case still checks refusal before
I/O, observes the matching peer, and requires zero writes and released sockets.
The focused checkpoint regression passed for both transports on Debian 13.7.
[Windows job](https://github.com/romanpodg/DRouteX/actions/runs/46453946152/job/141971682936)

On Debian 13.7 with Rust 1.99.0, the compiled DNS suites ran as an
unprivileged UID and passed 115 tests without default features and 124 with
all features. Returning immediately on UDP bind failure made the new
regression fail with injected `PermissionDenied`; the tested source was
restored. Formatting, all-targets/all-features DNS Clippy and planning
validation passed. The earlier sandbox run failed socket and inventory
checks, and the unrestricted root run failed the durable-store UID check.

## Acceptance boundary

The owner's earlier native Linux deferral is superseded for these component
checks by the 2026-11-10 server authorization and the actual Debian results.
This does not complete native service deployment, public ingress, protected
proxy egress, all network-failure races, privilege/package acceptance or the
independent external parser security audit. P3-06/P4-03 remain open; no release,
public exposure or bypass of checks is implied by this evidence.

## Remaining external verification

The [external IPv4 run](#external-ubuntu-client-acceptance) and the earlier
native A and AAAA runs satisfy the DNS-to-TLS integration for P3-06. The
production gateway checks below remain open.

| Task | Remaining evidence | Input needed |
|---|---|---|
| [P4-02](https://github.com/romanpodg/DRouteX/issues/44) | The deployable gateway uses the trusted origin resolver and checks each candidate. Compare the selected numeric address with the connected peer on an approved route, and reuse controlled fixtures for address classification, CNAMEs and retries. | Approved origin and resolver, declared NAT/self aliases and access to connection evidence on the chosen service. |
| [P4-03](https://github.com/romanpodg/DRouteX/issues/45) | Record qualification and runtime acceptance for the deployed parser profile. The owner waived the separate independent audit on 2026-12-02. | Approved test instance and actual parser profile. Current-head Codex Code Review remains required for changes. |

The preview ran on the authorized test server for a bounded window. Deploying
the production gateway is a separate approval.

## Windows DNS fixture follow-up

On PR #131 head `0b4e062`, the Windows workspace initially failed when two
forwarding tests could not reserve paired UDP/TCP loopback sockets. Both
reported socket error `10013`. The retry passed those cases and failed a
different cache cancellation assertion. The original assertion reported
neither the receive result nor the socket error, so the cause of the second
failure remains unverified.
[First Windows job](https://github.com/romanpodg/DRouteX/actions/runs/46924807264/job/143616415112)
[Windows retry](https://github.com/romanpodg/DRouteX/actions/runs/46924807264/job/143624251817)

The paired fixture now tries both protocol orders within its original
64-candidate and five-second limits. The cancellation fixture reports
unexpected receives or errors and ignores only Winsock's UDP reset
notification while it continues watching through the same deadline. A
received datagram still fails the test. These changes apply to test fixtures.

## Debian preview from a separate client namespace

On 2026-12-10 the owner confirmed that the current Debian 13.7 x86-64 server
was the intended test host. The unmodified preview probe built from `d1db8f5`
verified HTTPS 200 through both A and AAAA loopback answers. With the new
generation applied, both runs returned SERVFAIL and refused TLS through the
cached gateway address. The probe ran with zero effective capabilities and the
host port floor stayed at 1024.

A temporary harness used separate private IPv4 network namespaces for the
gateway and client. The client queried the actual DNS listener and verified
the origin hostname and certificate through the returned gateway address. A
second source without a gateway grant received TLS refusal. The originally
granted source received SERVFAIL and TLS refusal after route removal. The
same experiment passed again with a temporary observer comparing the screened
numeric destination with the real connected socket peer. Those addresses
matched at `104.20.23.154:443` on that connection to `example.com`. This was
an observed address for that run. The harness and observer ran on the
test server with the reviewed preview code as their base.

The lab listeners in this run were reachable only inside the test server.
[PR #132 evidence](https://github.com/romanpodg/DRouteX/pull/132)

## External Ubuntu client acceptance

On 2026-12-10 the owner ran the probe from a separate Ubuntu host over the
public IPv4 path to the Debian 13.7 test server. The disposable launcher used
the unmodified DNS and gateway libraries from `f507c8f`. It loaded one signed
generation with a single client grant and the approved `example.com:443`
origin. The gateway resolved the origin through the configured trusted
resolver and used the normal screened numeric connector and TLS relay.

The Ubuntu output showed the expected gateway A record over both UDP and TCP
and SERVFAIL for AAAA on the IPv4-only listener. The client verified the public
origin certificate and hostname and received HTTPS 200 through the advertised
address. During the active generation, the server-side negative control used
a different source and reached the TCP listener but was refused during TLS.

The server published a new signed generation without the route. The Ubuntu
client received SERVFAIL over UDP and TCP and was refused on a fresh TLS
connection to the address retained from the successful DNS response. The
launcher shut down both listeners and verified that the preview ports closed.
It ran as an unprivileged user with only the socket bind capability. The host
port floor remained 1024.

The external IPv4 run, the native A and AAAA runs, the screened-peer
observation and the generation and lease regressions satisfy the P3-06 binding
acceptance. P4-02 and P4-03 still require production-profile origin pinning and
parser verification. Production service acceptance and public IPv6 ingress
remain outside the scope of this run.
