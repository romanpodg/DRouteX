# Requirements, proposals, constraints, decisions and risks

Scope: user accepted **DNS/proxy MVP before tunnels**, CR-0001 on 2026-10-15.
[ADR-0016](../architecture/adr/ADR-0016-dns-proxy-mvp-before-tunnels.md) records the explicit
override to original §23.2/§24.1/§24.2 ordering. Technical mechanisms remain proposed.
Private Linux VPS, separate ports, strict proxy fail-closed and owner plus later admins are confirmed.
The owner accepted P0-01/CR-0002 on 2026-10-15 and initially authorized work through P0-02.
Later roadmap continuation and current scope are recorded in the
[current execution card](EXECUTION_STATUS.md); that initial limit is superseded.
Foundation sources:
[contracts and design walkthroughs](P0_01_FOUNDATION_REVIEW.md),
[threat model](../security/THREAT_MODEL.md). No technical ADR was automatically accepted.

Subsequent user answers require public access from changing IPs without VPN and
DNS-setting-only clients. After discussing the shared transparent gateway's lack
of individual device evidence, the user explicitly accepted **network-wide access
and one profile shared behind the external IP**. A registered IP is therefore a
coarse group grant, not a device identity. The subsequent Control D research request
produced accepted [CR-0002](../architecture/adr/ADR-0017-profile-endpoint-dns-product-model.md):
personal DoH/DoT Endpoints, reusable Profiles, filters/services/private records and
optional scoped source observation. Manual updates remain bootstrap/fallback;
no installed updater, DDNS polling or router integration is implied.

## Classification and specification tensions

**Explicit current requirements:** deterministic explainable DNS/proxy policy, CP/DP independence,
safe ingress/destination binding, authenticated anti-replay snapshots, coherent activation,
restricted resolver/proxy, real DNS/TCP/TLS/proxy acceptance, roles/MFA/audit, encrypted secrets/
backup/restore, privacy and accurate statuses/limitations.

**Deferred requirements:** WG/AWG/tunnel/TUN/routing management, managed Xray/sing-box,
engine/peer/export UI, privileged executor, remote agents and multi-node. They retain stable tasks
and real future acceptance gates; none is marked completed because it is deferred.

**Proposed architecture:** modest modular Rust workspace; separate CP and DNS/proxy runtime;
SQLite WAL; local snapshot coordinator; narrow TCP outbound connector. Generic engine framework/
network helper are added when post-MVP features require them.

**Constraints:** DNS alone cannot move traffic; ECH hides inner SNI; TCP cannot carry arbitrary
QUIC interception; signed rewrites invalidate DNSSEC; shared NAT identity is ambiguous; gateway
DIRECT exits at the VPS; TTLs and connections persist. DNS-only cannot guarantee endpoint-wide
IPv6/QUIC/application enforcement.

| Issue | Current treatment | Evidence |
|---|---|---|
| Original first-release WG/AWG/Xray vs user's narrower MVP | Accepted CR-0001: DNS/proxy G2, protocols/helper G3 | ADR-0016; dependency validation |
| DNS profile vs trustworthy TCP identity | Trusted network/group or dedicated authenticated context; never NAT-IP individual identity | D08, P4-01 |
| Authorization without a VPN | Restrict gateway ingress/service/target independently; private/trusted network requirements explicit | P4-01/P10-02/P4-08 |
| DNS TTL after publication/revocation | Owner selected current generation only on 2026-11-03; revoked/ambiguous targets denied and cached answers do not grant access | D08, P3-06 |
| IPv6 outside a DNS-only proxy path | Test supported gateway paths; warn uncontrolled clients may bypass; never promise VPN-like enforcement | P10-05 |
| CP/runtime separation and atomic changes | Separate CP; local immutable generation/journal; future kernel/engine transaction issues do not force helper into MVP | P1-06 |
| Proxy transport vs protocol engines | Minimal protected TCP connector; engine supervisor/TUN bridge deferred | D19, P4-05 |
| Privileges | No root API/NET_ADMIN/OS-route actions; narrow DNS bind mechanism only | P10-02/P11-01 |
| Proxy failover vs multi-node | Strict unavailable outbound blocks; general health-selected node groups later | P4-06/P9-02 |

## Decision register

| ID | Decision / current default | Needed before | Owner / validation |
|---|---|---|---|
| D01 | Owner approved one-time private HTTPS installer claim, owner/admin/operator roles, Argon2id and mandatory TOTP, password plus offline single-use code for factor recovery, and last-active-owner protection on 2026-12-02. Dependency adoption remains conditional on qualification. | P6-01 | [Accepted auth contract](P6_01_AUTH_CONTRACT.md) and role tests |
| D02 | Confirmed Linux VPS initial product; Windows development host | P0-01 details | Operator |
| D03 | Accepted Debian 13 x86_64 first target; no operator target supplied; pin actual image/kernel in lab; VPN kernel matrix deferred | P0-01 assumptions / P0-03 evidence | Operator; real VM/VPS |
| D04 | Private admin and separate ports confirmed; allocate DNS/gateway/proxy bindings | P4-01/P11-01 | Operator; occupied-port tests |
| D05 | Confirmed public changing-IP VPN-free DNS setup; accepted personal DoH/DoT capabilities select DNS Profiles, while legacy/gateway remain separately group-authorized | P0-01 / P3-07/P4-01 | Group tradeoff and CR-0002 foundation accepted; actual transport/NAT proof pending |
| D06 | Coherent IPv4/IPv6 inside DNS/proxy boundary, with explicit uncontrolled-client limits | P3-04/P4-08 | Network owner; captures |
| D07 | Select controlled origin/proxy and 2–3 authorized DNS/proxy reference services; VPN clients chosen later | P4-08 | User/operator |
| D08 | Exact-address manual bootstrap plus disabled-by-default secure observation learning; separate DNS/gateway scopes, bounded expiry, cause/revocation and no conflicting last-query Profile switch; no automatic /64 | P0-01 / P4-01/P3-06/P3-07 | Foundation accepted; numeric/clock limits and actual source-mismatch/conflict/expiry/derived-revocation tests |
| D09 | BLOCK returns NXDOMAIN with precedence over Profile-local records (owner reply 2026-11-02); owner selected bounded DNSSEC transit, unsigned local answers and unsupported HTTPS/SVCB SmartDNS redirects on 2026-11-02 | P3-04/P3-05 | Network owner; validating client tests |
| D10 | Wildcard excludes apex; priority/specificity/stable ordering and conflict rejection | P2-01 | Product owner; properties |
| D11 | Owner accepted the complete bounded D11 profile in this chat2026-10-18 (local .setup/p1-05/implementation-design-proposal.md). D35 qualification and strict candidate verification are implemented/reviewed/tested on cd0e2c5; durable publication/activation remains P1-06 | P1-05 | Security owner; replay/crash tests |
| D12 | TUN-to-Xray bridge and privileged routing design deferred | Post-MVP P5/P9 | Real-engine spike before claiming support |
| D13 | WG/AWG/Xray kernel/client/engine versions and distribution inventory deferred | Post-MVP P5-01 | Version-specific lab evidence |
| D14 | Owner selected Apache-2.0 for original DRouteX code; on 2026-10-16 approved Apache-2.0/MIT/ISC/BSD-3-Clause/Unicode-3.0 for dependencies; on 2026-10-17 separately approved Zlib with preserved texts/copyrights/notices and modified-source marking. P0-05 pins the qualification inventory; actual shipped-target notices must be verified at release; engine redistribution later | P0-05/P11-05 / later engine release | Owner decisions; DEPENDENCIES.md and lockfile |
| D15 | External key/rotation accepted in D30-D32; envelope, protected persistence/export limits and retention accepted in D33 and implemented in PR8; user export remains P6-gated | P1-07 | Security/operator owner; P1_07_SECRET_REVIEW.md |
| D16 | CodeScene baseline/daily analysis/PR delivery verified; review 7980486 on e4f4143 fails auxiliary planning/graph/fixture score gates; no score-only cleanup, suppression or gate change; product baseline later, MCP optional | P0-04 review; auxiliary tools are outside the owner's independent metric scope | User/maintainer; see P0_04_CI_REVIEW.md for current evidence |
| D17 | Separate planning/backend reports processed for main and P1-01; meaningful exact-base/head PR comparison and backend patch check verified. Actual fork test remains owner-deferred; frontend has no package yet | Fork revisit below; frontend coverage at its owning gate | P1_01_DOMAIN_REVIEW.md and P0_04_CI_REVIEW.md |
| D18 | Measured DNS/TCP/proxy resource budgets; engine budgets later | P10-04 | Operator |
| D19 | Owner selected HTTP CONNECT over TLS on 2026-10-16; verify proxy certificate/hostname, protect credentials, send checked numeric destination; no managed engine dependency; public explicit inbound remains a separate decision | P0-05/P4-05 | Isolated dependency qualification approved; actual runtime proxy/egress proof stays P4-05/P4-08 |
| D20 | Accepted custom > service > filter > default ranks, explicit domain match modes and one active Profile per Endpoint; stacks/schedules deferred | P0-01/P2-01/P2-02 | CR-0002; golden/permutation/conflict tests |
| D21 | Personal DoH/DoT token/hostname provisioning, TLS certificate lifecycle and optional IP restriction/learning bootstrap; possession is not hardware proof | P0-01/P3-07/P6-03 | CR-0002; redaction/rotation/revocation/roaming tests |
| D22 | Bounded local catalog formats, source/license/hash evidence and isolated private DNS records; remote feeds/DDNS/router helper deferred | P0-05/P2-07/P3-04 | CR-0002; real import/update rollback and scope-isolation tests |
| D23 | Owner selected UUIDv4 public resource IDs and qualification of uuid 1.28.0 on 2026-10-16. Domain newtypes use std parse/format only and expose no uuid dependency types. Public credential-record IDs and resolver secret material remain separate; domain association is not token verification or gateway authority. ID/token generators, wire/entropy/size/clock policy and secret lifecycle remain at their owning gates. | P1-01 / P1-07/P3-07/resource creation APIs | P1_01_DOMAIN_REVIEW.md; Windows qualification/audit, implementation Linux/Windows CI and independent Code Review passed |
| D24 | Owner accepted one UTF-8 JSON/YAML/TOML document, 1 MiB, collection depth 32, aggregate 10,000 resources/rules, unknown/duplicate rejection and strict YAML without expansion/include/substitution. Errors expose only stable code, known path and available numeric location. Large dataset payload budgets stay P2-07. | P1-02 | Direct owner answer on 2026-10-16; P1_02_CONFIG_REVIEW.md and api/schemas/README.md |
| D25 | Owner approved qualification of Serde 1.0.229, serde_json 1.0.154, toml 1.1.8+spec-1.1.0 and serde-saphyr 2.0.0, then serde_path_to_error 0.1.20 qualification/adoption if successful. Windows isolated probes/audit passed before config-only adoption; production audit passed. No raw diagnostics or new license exceptions. | P1-02 | Official archive/notices, CONFIG_INVENTORY.csv; implementation Linux/Windows CI and independent re-review passed after four concrete fixes; final evidence review, all seven final-head/main CI jobs and normal PR #5 merge completed |
| D26 | Owner approved SQLx 0.9.0/Tokio 1.53.3, default features off, runtime-tokio/sqlite-bundled/migrate, conditional on qualification. After native FTS5 CVEs in the original SQLite 3.51.3 were found, owner approved qualifying/adopting if successful the exact one-line sqlx-sqlite constraint change from upstream 94aafe3 to allow lock-pinned libsqlite3-sys 0.38.2/SQLite 3.53.2. | P1-03 | P1_03_STORAGE_REVIEW.md; Windows/Linux seven probes and qualification review passed on 5f02779 with all nine CI jobs; qualified profile adopted; implementation/fix reviews and all nine final-head/main jobs passed; PR #6 merged at65c076d; complete evidence in P1_03_STORAGE_REVIEW.md |
| D27 | Owner accepted one writer, queue 64, SQLite busy 1s, response 5s, explicit overload/timeout without hidden retry. Commit-time timeout does not prove cancellation; reread outcome. P1-03 stores public credential metadata and SecretRefId links only; verifier/token bytes wait for P1-07. | P1-03 / P1-07/P3-07 | Direct owner answers on 2026-10-17; Linux implementation/failure/permission tests passed on 20c7a3f; live secret/admission gates remain |
| D28 | After final review exposed slow-upgrade cancellation, owner accepted initialization in a separate owning task with the existing 5s caller response deadline. Timeout/cancellation does not drop backup/migration work; retain the lock until initialization and abandoned-result connection cleanup complete. Concurrent reopen returns Busy; no hidden retry. Runtime must remain alive for completion. | P1-03 / later service shutdown lifecycle | Direct owner answer in this chat on 2026-10-17; actual Linux regression, independent re-review, all nine final-head/main jobs and PR #6 merge completed; P1_03_STORAGE_REVIEW.md |
| D29 | Owner accepted one global complete-configuration draft chain with expected-parent optimistic edits and Conflict without automatic merge. Persist trusted Control Plane author, UTC time, correlation ID and revision/parent atomically; audit excludes document content. Do not fabricate missing legacy author/time. RBAC remains P6. | P1-04 | Direct owner answer in this chat on 2026-10-17; P1_04_REVISION_REVIEW.md; PR #7 merged644348c after independent implementation/final reviews and all nine head/main jobs; exact-merge Codecov processed; failed maintenance dispositions retained |

| D30 | Owner accepted external256-bit master key via protected file outside DB/backups; secret operations fail without correct key. New writes under the rotated active key; retain old keys for reads/re-encryption and matching historical backup restore. | P1-07 | Direct owner answer in this chat2026-10-17; P1_07_SECRET_REVIEW.md; implemented in reviewed merged PR8 |
| D31 | Owner approved isolated aws-lc-rs1.18.2/zeroize1.9.1 qualification and adoption only on success: AES-256-GCM-SIV RFC8452, random nonce, authenticated record ID/purpose. | P1-07 | Direct owner answer in this chat2026-10-17; head203c76f passed Windows/Linux six probes/24 vectors, locked15-artifact audit, all11 CI jobs39056761899 and independent read-only/never review; production implementation reviewed and merged in PR8 |
| D32 | Owner approved official crate-packaged NASM objects for Windows development without installing NASM; Linux builds native sources. Archive/native provenance recorded; binary-to-source reproducibility unproven. | P1-07 build profile | Direct owner answer in this chat2026-10-18; exact profile in tests/secret-dependencies; no FIPS claim |
| D33 | Owner accepted the complete proposed profile: bounded binary envelope with expected reference/purpose and64KiB plaintext limit; external binary keyring with one active and up to32 retained keys; encrypted records in existing SQLite with expected-envelope re-encryption; Linux0600/0700 protected file provider, Windows in-memory tests; explicit internal decryption and P6 user-export gate. | P1-07 | Direct owner answer2026-10-18: accept recommended profile in .setup/p1-07/implementation-design-proposal.md; qualification and implementation passed independent reviews, PR8 merged36cb5e3; KEY_LIFECYCLE.md records the contract |
| D34 | Owner approved isolated Pure Ed25519 qualification using pinned aws-lc-rs1.18.2, separate CP protected external signing key and DP trusted public keys. Initial primitive qualification passed; owner subsequently accepted D11, with production adoption subject to D35 and implementation evidence. | P1-05 | Direct owner reply2026-10-18; P1_05_SNAPSHOT_REVIEW.md |
| D35 | Owner approved qualification of ed25519-dalek3.0.0 with defaults off, weak-key refusal at trust import and verify_strict for each signature, retaining AWS-LC signing. Conditional production adoption requires successful Windows/Linux tests, all dependency/license checks and independent review. No blacklist, handwritten curve checks, ordinary-verifier fallback or new license exception. Approval does not pass the security gate. | P1-05 | Direct owner selection2026-10-18: qualification and adoption after successful checks; P1_05_SNAPSHOT_REVIEW.md |
| D36 | Owner accepted the complete bounded P1-06 filesystem profile: independent private DP store, three generation slots,64MiB resources and8MiB envelope per generation,16KiB strict manifest, Linux x86_64 durable support and Windows model, coherent pinned decisions, no corrupt/revoked fallback, fresh higher-sequence rollback. Entire-volume malicious rollback requires a separately selected external anchor and is excluded. No new registry dependency or privileged networking. Implementation/review/test evidence remains required. | P1-06 | Direct owner reply2026-10-18: accept filesystem profile; [activation contract](P1_06_ACTIVATION_CONTRACT.md) |
| D37 | Owner accepted the proposed bounded P2-01 profile and qualification/conditional adoption of exactly idna1.1.0 with existing pinned dependencies: nontransitional Unicode/IDNA, CDN-compatible hyphens/underscore DNS names,1024-byte input and63/253/127 canonical bounds, explicit CR-0002 modes, no handwritten IDNA or snapshot rewrite. Adoption requires actual Windows/Linux qualification, all dependency/license checks and independent review. A same-library roundtrip enforces the already required malformed-ACE refusal; bare primitive fail-open is retained as a regression. Qualification passed at a60b3e4: all11 Windows/Linux jobs39156440746, fresh deny and independent linked-account review. P2-01 subsequently merged normally at6fa4759 after implementation/final reviews, all11 exact-main jobs39291553252 and processed Codecov. | P2-01 | Direct owner selection2026-10-19: qualification and adoption after checks; [contract](P2_01_DOMAIN_CONTRACT.md) |
| D38 | Owner accepted the complete P2-02 deterministic scoped selection profile after reviewed PR12 merge: fixed layers, larger i32 priority, greater canonical label count, Exact > SubdomainsOnly > DomainAndSubdomains; TCP ports gate eligibility, not priority; stable UUID bytes choose only equivalent effects, contradictory highest-key effects error. Separate endpoint/gateway associations and10000 aggregate prepared entries, no new registry dependency, full compiler/catalog/admission work retains later gates. PR12 merged6fa4759 and exact-main all11 jobs39291553252 passed before implementation began. | P2-02 | Direct owner selection2026-10-19: accept profile after PR12 merge; [contract](P2_02_EVALUATION_CONTRACT.md) |
| D39 | Owner accepted the complete P2-03 publication validation profile conditional on reviewed PR13 merge and exact-main checks: reject reachable contradictory highest-rank effects, permit entirely shadowed contradictions; Profile-local canonical CNAME/RRset/TTL validation with external targets unresolved offline; trusted pinned catalog/license/dependency facts required, absence fails closed; reuse scope/reference checks and existing bounds with no new registry dependency. PR13 subsequently merged ecc8a9e; all11 exact-main jobs39296627839 and both Codecov reports passed before P2-03 implementation began. | P2-03 | Direct owner selection2026-10-19: accept profile after PR13 merge; [contract](P2_03_PUBLICATION_CONTRACT.md) |
| D40 | Owner accepted the complete strict P2-04 profile after reviewed PR14 merge and exact-main checks: pure separate DNS/TCP/local-answer intents, explicit decision points, native VPS_DIRECT/HTTP CONNECT over verified TLS only, unknown/disabled/unavailable capability refusal. No automatic fail-open; direct is an explicit selected VPS_DIRECT rule/default. Automatic fallback would require separately accepted Profile permission and real audit. No new dependency/config field or runtime/admission/DNS wire behavior. PR14 subsequently merged a50c6a4 after implementation/final reviews; all11 exact-main39476373259 jobs passed and both Codecov reports processed before P2-04 implementation began. | P2-04 | Direct owner selection2026-10-20: accept strict profile after PR14; [contract](P2_04_ACTION_CONTRACT.md) |
| D41 | Owner accepted the complete bounded local P2-07 catalog profile after reviewed PR15 merge/exact-main: explicit domain/blocking-hosts/strict service JSON formats and match modes; reuse accepted byte/depth/raw-entry/resource budgets; actual source/resource hashes and retained source/license/provenance; separately trusted exact license approval, immutable whole-set failed-update last-known-good. No automatic download, proprietary feed, new dependency/current schema field or publication/runtime authority. PR15 subsequently completed at b4c104c with all11 exact-main39481364319 jobs and both Codecov reports before P2-07 code. | P2-07 | Direct owner selection2026-10-21: accept complete profile after PR15; [contract](P2_07_CATALOG_CONTRACT.md) |
| D42 | Owner approved qualification and conditional adoption of exactly rustls-webpki0.103.16 to fix RUSTSEC-2026-0382 in the existing standalone TLS qualifier. Preserve production lock, all other candidate versions/features, AWS-LC, existing CI and license policy; adoption requires successful actual Windows/Linux checks, full dependency/license checks and independent review. No suppression or new exception. | P2-07 / PR16 security correction | Direct owner selection2026-10-21: qualification and adoption after checks; [security qualification](../operations/WEBPKI_SECURITY_UPDATE.md) |
| D43 | Owner accepted the complete P2-05 compilation profile conditional on reviewed PR16 merge and exact-main checks. One immutable generation binds exact config/actual canonical catalog resources and COMPLETE D39 policies; service dependency pins validate without implicit condition/action inheritance; selected filters expand to independent DNS Block/TCP Deny in their own Profile; checked aggregate10000 expansion budget precedes allocation; CP complete builder and DP signature/hash/strict-resource validation gate activation/recovery. Preserve D11 bytes, D36 recovery, D38/D40 decisions, existing numeric limits, pure policy/no new dependency or live admission authority. | P2-05 completed in reviewed PR105 | Direct owner selection2026-10-21: accept complete .setup/p2-05/compiler-design-proposal.md after PR16; [accepted contract](P2_05_COMPILATION_CONTRACT.md); prerequisite e8c5e61/all11 main39546838691 and both reports passed before code |
| D44 | Owner accepted the complete P2-06 Explain/simulation profile conditional on reviewed PR105 merge and exact-main verification: one pinned generation and independent scope, complete bounded deterministic D38 trace, selected catalog revision/hash, explicit predicted action versus D40 intent/refusal; every pure simulation has network_test_performed=false/effective_route=null. Honest ECH/QUIC/NAT/IPv6 limitations, private response precedence unresolved until P3, allow-listed redacted output, in-process API/output schema only; external Profile visibility authorization remains P6. No new dependency/config field or live authority. | P2-06 completed in reviewed PR106/main | Direct owner selection2026-10-21: accept complete .setup/p2-06/explain-design-proposal.md after PR105; [accepted contract](P2_06_EXPLAIN_CONTRACT.md); prerequisite PR105 merge445f847/all11 main39552210853 and both reports passed before code. |
| D45 | Owner accepted P4-01 before P3-01 after verified PR106. Public DNS admission requires actual expiry, clock and quotas; static association is insufficient. | P4-01/P3-01 | Direct owner reply2026-10-22; [order](AUTHORIZATION_BEFORE_DNS.md) |
| D46 | Owner accepted full manual-first runtime authorization profile: v1 exact association-only compatibility, strict v2 leases/envelopes/journal,24h manual maximum,2s uncertainty/5s durable clock windows and fixed group/node quotas. Automatic secure learning unavailable until P3-07. No new dependency/public listener/connector; actual platform/dependency checks and two independent linked-account reviews before adoption. | P4-01 | Direct owner reply2026-10-22 accepting .setup/p4-01/binding-design-proposal.md; [contract](P4_01_BINDING_CONTRACT.md) |
| D47 | Owner accepted full bounded legacy DNS transport profile after checked PR107: D46 per-query admission, UDP1232/3x, framed TCP/ingress/buffer/deadline/shutdown limits and initial SERVFAIL until real handlers. Qualify exact Hickory0.26.3 std and Tokio1.53.3 networking/io/macros before conditional production adoption. No public deployment or new license exception. | P3-01 | Direct owner reply2026-10-22 accepting .setup/p3-01/listener-design-proposal.md; [contract](P3_01_LISTENER_CONTRACT.md) |
| D48 | Owner clarified D47 timeout fallback: processor at most1500ms from query start, remaining500ms reserved inside the original two-second total for SERVFAIL encoding/write; total expiry or lost admission drops/closes. No extra two-second write phase. | P3-01 | Direct owner reply2026-10-22 accepting .setup/p3-01/timeout-budget-proposal.md; [contract](P3_01_LISTENER_CONTRACT.md) |
| D49 | Owner selected explicit UDP addresses now: refuse0.0.0.0/:: before workers start, and refuse an old explicit socket after wildcard republication. Preserve schema and TCP wildcard; qualify destination-aware UDP I/O separately before later support. No new dependency/unsafe I/O/interface enumeration. | P3-01 | Direct owner reply2026-10-22: explicit UDP addresses now; .setup/p3-01/wildcard-binding-proposal.md and [contract](P3_01_LISTENER_CONTRACT.md) |
| D50 | Owner accepted one bounded checkpoint completion wait/recheck per gate within the original deadlines. Retain the original reservation/generation/scope/quota; no ready I/O until actual authority is checked again. Generic unavailable waits only for known pending maintenance; other/second refusals remain closed. | P3-01 | Direct owner reply2026-10-23 selecting bounded checkpoint wait; [contract](P3_01_CHECKPOINT_WAIT_CONTRACT.md) |
| D51 | Owner accepted exact hickory-net0.26.3 defaults-off/tokio isolated UDP/TCP client qualification after checked P3-01, preserving selected versions and mandatory matching/bounds/lifecycle/platform/license checks. No production adoption or P3-02 application profile is approved. | P3-02 prerequisite qualification | Direct owner reply2026-10-22, recorded2026-10-24; [contract](P3_02_CLIENT_QUALIFICATION_CONTRACT.md) |
| D52 | Owner accepted qualification of the exact library with mandatory bounded DRouteX ingress and caller-validation adapters, one absolute500ms attempt and finite3s cleanup. The explicit input/message/candidate/I/O bounds and UDP one-shot/TCP framing limits apply; no production adoption. | P3-02 prerequisite qualification | Direct owner reply2026-10-24 (call_4629a212e9ed46b4ba18deb5d0bcfd02); [contract](P3_02_CLIENT_VALIDATION_CONTRACT.md) |
| D53 | Owner accepted the complete bounded forwarding profile, including conditional exact-client adoption, immutable numeric public upstream groups, explicit fallback/deadlines, destination/loop checks and owned resource limits. Plaintext-only and unavailable DNSSEC are explicit initial limits. Implementation follows checked PR114 documentation gates. | P3-02 application | Direct owner reply2026-10-28 (call_b35f42de3b6c42afa31321d7242557b7); [contract](P3_02_FORWARDING_CONTRACT.md) |
| D54 | Owner accepted the complete scoped TTL/negative cache profile: Endpoint/Profile/network-group/generation and upstream/mode/validation isolation; whole-response TTL at most3600s, SOA-backed exact-question negatives at most60s; persistent16MiB/2048 node and2MiB/256 scope limits; bounded FIFO, independent misses and cold generation transitions. No failure caching, stale serving or empty-RDATA repair/profile change. | P3-03 completed through PR117/118/120 and fresh exact-main41292606417; prior failures retained, later tasks planned | Direct owner reply2026-11-01 accepting all choices and requesting implementation plus Project/Roadmap updates; [accepted contract](P3_03_CACHE_CONTRACT.md) and [actual evidence](P3_03_CACHE_REVIEW.md). |
| D55 | Owner approved qualification of libsqlite3-sys 0.39.1 / SQLite 3.54.1 on Windows and Debian and adoption only after successful checks, addressing RUSTSEC-2026-0459. This supersedes D26's exact native dependency selection. SQLx 0.9.0/Tokio 1.53.3 and the accepted feature/license/storage profile remain unchanged. The existing vendored manifest requires >=0.39.1, <0.40.0; both consuming lockfiles pin 0.39.1. | P1-03 security maintenance within PR127; normal current-head CI/review required | Direct owner reply2026-11-10; [security follow-up](P1_03_SQLITE_SECURITY_UPDATE.md). |

## P6-02 OpenAPI contract check

CodeScene failed on [PR #134 head `823f337`](https://codescene.io/projects/86145/delta/results/8824538).
Its finding was the branching metric in the OpenAPI fixture test. The scope
exclusion in D16 applies to that test. Review separately found that the test
could accept an unexpected empty `requestBody` declaration. The follow-up
checks the presence and contents of the request and response schemas.

## P6-01 CodeScene findings

CodeScene failed on PR #131 head `60c4a86`. Its critical listener finding
prompted a lifecycle review. The follow-up joins connection workers after an
accept or worker failure and adds a loopback TLS regression for that path.
[CodeScene analysis](https://codescene.io/projects/86145/delta/results/8707907)

The remaining findings on that head concern method size, guard complexity,
argument count and duplication. The management API uses explicit typed
requests and storage commands to keep authorization, audit and session inputs
visible at each boundary. Concurrent setup, session security, role enforcement
and recovery have passing local tests. The planning validator and test metrics
fall outside the owner's independent metric scope. Revisit application findings
during P6-02 API expansion or when a concrete defect changes this assessment.
The failed check remains recorded on its own commit.

CodeScene on final head `0fe2c26` reported a new-code score failure covered by
the application disposition above and a nested-complexity metric in the DNS
cancellation fixture. That fixture reports unexpected receives, rejects late
datagrams and keeps watching after the documented Winsock UDP reset until its
original deadline. Both native DNS profiles and the hosted Windows tests passed.
The test metric is outside the owner's independent metric scope.
[Final-head CodeScene result](https://codescene.io/projects/86145/delta/results/8708819)

## P3-02 client-role decision and open qualification

D51/D52 tests-only composed qualification completed normal PR113 merge and
exact-main gates on2026-10-28. The original raw TCP probe returned a matching-ID
answer with a foreign question; that failed strict-role result remains failed.
Internal UDP/TCP filtering also makes a delivered-candidate counter insufficient
to bound all receive work. The [concrete adapter proposal](P3_02_CLIENT_VALIDATION_CONTRACT.md)
records the owner's accepted security responsibility allocation, with finite
ingress, message acceptance, absolute attempt and cleanup bounds. D52 was accepted
before dependent adapter code. The raw library remains unqualified for the strict
standalone role; the composed role passed its owning gates. [Evidence](P3_02_CLIENT_QUALIFICATION_REVIEW.md) distinguishes
raw failures, host limits, partial probes and supply-chain results. P3-02
application behavior/resources/adoption were separately accepted in complete D53
on2026-10-28 after this qualification. Finish current PR114 documentation gates
before dependent implementation and its own application acceptance checks.

## P3-06 preview review dispositions

On 2026-12-02 the owner waived the separate independent P4-03 parser audit for
this project. The parser qualification, production integration evidence and
current-head Codex Code Review plus required checks still apply. The local
security review remains local evidence.

On 2026-11-27 the owner removed separate independent human review from the
merge criteria for experimental [PR #127](https://github.com/romanpodg/DRouteX/pull/127).
Current-head Codex Code Review and applicable checks remain required. A
separate external audit and production acceptance remain open.

The [focused local security review](../security/PREVIEW_SECURITY_REVIEW.md) of
`885de50` recorded two non-blocking observations. The
[P4-03 deadline follow-up](P4_03_TLS_PARSER_CANDIDATE.md#clienthello-deadline-follow-up)
enforces the preview's existing ClientHello deadline through a successful parse
and verifies refusal at the boundary. P4-03/P4-04 still own the question of
whether the direct-ingress port rule should match the DNS-readiness listener and
route port rule before production acceptance. Independent external security
review remains open.

CodeScene [8322184](https://codescene.io/projects/86145/delta/results/8322184)
failed on PR127 head `aab4cb9d642820a61f55db27125b1d2ca030f315`.
The raw check remains failed. The following dispositions cover minor
maintainability risks, not parser security acceptance or a required-check waiver.
P3-06/P4-02/P4-03 own these items; reassess them before production acceptance.

The [8364996 analysis](https://codescene.io/projects/86145/delta/results/8364996)
on head `48e64489918f4808adee6afad0f38a8e2f84102f` against `main` at `836d655`
failed the new-code and critical-rule gates. The hotspot gate passed. Both
critical findings are in test code: `live_gateway_controls_dns_answers` and
`changing_authority_stops_both_directions`. The standards and contract reviews
found no behavioral defect in the flagged application paths. Their production
code matches the focused review baseline `885de50`.

| Item | Finding, impact, rationale and evidence | Revisit trigger |
|---|---|---|
| P3-06-PREVIEW-LIFECYCLE | CodeScene 8364996 scores `preview.rs` 8.13. The listener loop, bounded drain and readiness predicates carry distinct checks for task ownership, the current generation, bound socket and inventory. Additional grouping solely for the score would obscure these checks. Keep the maintenance deferral with the task-join, forced-abort and readiness withdrawal regressions. | Changes to shutdown, binding validation, quotas or readiness lifetime. |
| P3-06-PREVIEW-RELAY | CodeScene 8364996 scores `relay.rs` 9.69, with argument-count findings for the connection and transfer helpers. The parameters carry admitted work, cancellation, activity and separate byte/operation limits. Keep these explicit while the half-close, idle-timeout and changing-authority regressions cover the relay. | Changes to byte accounting, cancellation or idle/lifetime semantics. |
| P3-06-PREVIEW-TLS | CodeScene 8364996 scores `tls_metadata.rs` 8.28. The compound guards check TLS version/length, full consumption, cipher/compression and SNI type/ASCII/name constraints at an untrusted-input boundary. Splitting the guards for the score would distribute related rejection conditions. Prefix/fragment, malformed/duplicate/encrypted-name and bounded-reader regressions pass. Retain the explicit checks pending independent parser security review. | Independent P4-03 security review or any change to the parser version, accepted grammar, limits or hostname handling. |
| P3-06-PREVIEW-API | Preview/session signatures carry separately sourced deployment, bound sockets, shutdown, resolver, outbound observations and readiness output. Argument count alone is not evidence of incorrect provenance. Retain existing public signatures while their host composition is still experimental; no new abstraction is introduced solely for a score. | Host/runtime integration or a concrete caller-maintenance defect; preserve source provenance and shutdown ownership. |
| P3-06-PREVIEW-TESTS | `smartdns.rs`, `negative.rs`, `tls_acceptance.rs` and the manual `smartdns_public_probe.rs` contain multi-step validation. Their orchestration scores are outside the owner's independent metric scope. Preserve the explicit positive controls, refusals, lifecycle and certificate assertions. | A concrete test correctness or reliability defect, or changes to the behavior being verified. |

## P3-06 foundation review dispositions

CodeScene [8280140](https://codescene.io/projects/86145/delta/results/8280140)
failed all three gates on PR #126 head `8e6cc2926f92669e0c01e4194489925000a15185`
against `d744433260dbe6ba26db5aa3543e6493e3abf5cb`. It reported complexity,
low cohesion and function-size concerns; the check remains failed. The current-head
Codex Code Review completed without reported findings. The owner authorized
independent development decisions and a PR; P3-06 remains open.

| Item | Finding, impact, rationale and evidence | Revisit trigger |
|---|---|---|
| P3-06-CS-RESPONSE | `response.rs` 7.01 flags its DNS frame/alias traversal. It combines security-sensitive checks, making review harder, but the traversal has explicit frame, record and alias limits and rejects malformed, mismatched and ambiguous answers. Frame/ID/EDNS/CNAME negative tests and mutation checks pass; no concrete behavioral defect has been established. Preserve the checked ordering for this fail-closed foundation rather than restructure solely for a score. | Before production gateway integration or modifying DNS validation; review parser boundaries and maintain negative tests. |
| P3-06-CS-RESOLVER | `resolver.rs` 7.10 flags cohesion, nested resolution control flow and argument counts. Separate DNS I/O, origin screening and connection admission remain non-interchangeable and their deadlines/current-owner checks are covered by live local and negative tests. The module is difficult to navigate; it does not expose an operational gateway or unguarded stream. | P4-02 integration or a concrete maintenance/correctness defect; consider extracting components without changing cancellation, pinning or authority. |
| P3-06-CS-LIFECYCLE | `listener.rs` 9.04 and `inventory.rs` 9.54 flag lifecycle complexity; the former only closes streams, the latter owns bounded subprocess cleanup. Local tests cover shutdown, cancellation, worker quotas, changed listener bindings and actual inventory. Their complexity is a maintenance concern, not proof of operational readiness. | Before implementing listener processing or full gateway shutdown; re-evaluate with end-to-end lifecycle tests. |
| P3-06-CS-API | `prepare_smartdns_gateway` 9.69 has an argument-count finding: its separate trusted listener, actual peer, domain, port and outbound observations are required inputs, not client-derived authorization. Existing scope/revocation tests pass. | Revisit if a trusted ingress context type is introduced in P4, preserving field provenance. |
| P3-06-CS-AUX | The other flagged files are the planning validator and isolated test-only TLS qualification, excluded as independent metric targets. The TLS candidate is not a production dependency; parser security and Windows evidence remain open independently of this metric. | Revisit for a concrete correctness defect or production adoption; do not treat the failed gate as passed. |

## P3-02 qualification review dispositions

CodeScene8117794 on initial qualification headf4a8d8c failed all three gates.
The raw result remains failed. The following dispositions concern maintainability
of tests-only code and auxiliary planning checks, not deferred functional defects.
Actual platform/negative/mutation/review evidence is in the [owning review](P3_02_CLIENT_QUALIFICATION_REVIEW.md).
There is no suppression, threshold change, required-check waiver or protection bypass.

| Item | Finding, impact and rationale | Owner / revisit trigger |
|---|---|---|
| P3-02-CS-GUARD | guarded.rs8.55 flags Complex Method/Conditional and Bumpy Road Ahead in Expected.accepts; Expected.new also has a complex condition. The private tests-only guard explicitly checks header/question, every record section, class, empty data and lossless EDNS parsing. The risk is future parser modification. Standards/spec/account review found no remaining concrete defect; real malformed/foreign frames, exact caps and removed-check mutations support the selected boundaries. Extracting validation merely for the score would distribute these invariants without demonstrated behavior benefit. The owner's metric policy excludes tests as independent targets; production adoption is separately unapproved. | P3-02 before any production guard reuse, new record/EDNS handling or response-policy change; immediately for a concrete integrity/budget defect. |
| P3-02-CS-FIXTURES | guarded_tests.rs8.87 flags file length, the connection/read/write cancellation method and Bumpy Road Ahead in the read/write operation-boundary fixture. independent.rs9.84 flags Bumpy Road Ahead in udp_probe. The branches represent distinct actual peer/read/write and cancellation cases; both native CI profiles pass without ignored/filtered cases. Remaining maintenance risk is extending shared fixtures incorrectly. Tests/fixtures are outside independent metric scope, and no score-only split or assertion weakening is justified. | Owning qualification when extending a fixture or investigating an actual platform/false-positive failure. |
| P3-02-CS-PLANNING | The existing authorization-table test declines9.13->9.02 with Complex Method as explicit negative copies are added for D51/D52. The auxiliary validator improves. Nineteen planning tests and nine validator negatives pass; the accepted scope/profile remains enforced. A co-change signal expects AGENTS.md, but D51/D52 belong to their accepted contracts and current execution card. No instruction change or dummy AGENTS diff is required. | Next actual execution-boundary change or concrete validator defect; do not refactor tests/docs solely for the heuristic. |

## P2-06 review dispositions

CodeScene8063131 failed all three maintenance gates on9ed109a. Actual source
assessment, Windows/Linux/negative/golden/mutation evidence and completed review
are in [P2-06 evidence](P2_06_EXPLAIN_REVIEW.md). No suppression or score-only rewrite.

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P2-06-CS-ADAPTER | config/explain/mod.rs9.59 flags large explain_selection. Its explicit current-resource/observation/scope/intent branches increase future modification effort. All exact scope dimensions, denied-flow/DNS Profile mutations, TCP/QUIC red/green and whole-report golden/real-generation tests cover current ordering; independent reviews found no defect. Minor maintenance, not a deferred serious issue. | New plane/mode, observation provider or P3/P4/P6 visibility/admission adapter; preserve no-partial-output and same-generation pairing before extraction changes. |
| P2-06-CS-CONTEXT | output.rs9.69 flags base/dns/tcp argument counts. Typed compiled table, borrowed trace, canonical query, assumptions, declared action, resolved intent and decision point represent explicit required context. Golden/pin/13-refusal comparisons and generation/private/network-claim mutations cover pairing; no ambiguous call or confirmed defect was found. A score-only wrapper would add indirection. | New output producer, action/decision point or concrete caller ambiguity during P3/P4/P6 integration; retain typed distinctions and redaction/false-null tests. |
| P2-06-CS-AUX | Test fixtures8.50/9.00/refusal table9.59 and auxiliary planning validator/test8.87/9.30, including Bumpy Road Ahead, are outside independent metric scope. Functional18 planning/contract tests and source negative/platform tests pass. Failed repository check is disclosed without cleanup for score. | Relevant owning behavior or a concrete test/validator defect, not scoring alone. |
| P2-06-CS-MAP | Historical co-change signal expects DEPENDENCY_MAP.md. Renderer was run; dependency edges/88 tasks/61-MVP closure are unchanged, and actual CI stale-generated-file checks passed. No missing generated update was found; adding a dummy diff would misrepresent the map. | An actual prerequisite/DAG change; regenerate normally and preserve the stale-output gate. |

## P2-05 review dispositions

CodeScene8050420 failed all three maintenance gates on97914dc. The actual source
assessment and verification are in [P2-05 evidence](P2_05_COMPILATION_REVIEW.md).
No suppression, threshold change, owner CI-status exception or metric-only rewrite.

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P2-05-CS-DECODE | decoded.rs8.41 complexity/combined conditions makes future resource validation changes harder. Explicit ordered kind/format/metadata/approval/domain/dependency/canonical checks are bounded; correct-signature negatives, license-control red/green, guard mutations and independent reviews cover them. No confirmed remaining functional defect; defer minor maintenance without obscuring guard order for a score. | Resource-v1 format, license/provenance or metadata change: preserve all signed malformed vectors and independent review. |
| P2-05-CS-BUILD | build.rs9.08 large policy/argument count/Bumpy Road Ahead reflects explicit custom/service/filter expansion. Maintenance risk is a future source/plane association error. Independent hand-expanded interpreter comparison, filter mutations, priorities/ports/scopes and complete expansion preflight cover current behavior. | A new source, action plane, port expansion or service dependency composition: recheck budget, source identity and differential parity together. |
| P2-05-CS-BUDGET | budget.rs9.54 complex method/Bumpy Road Ahead requires matching every compiled table. Checked counts/multiplication precede copies; exact aggregate10000/10001 including private/legacy tables and bypass mutation passed. Remaining risk is drift during future additions, not a present unbounded expansion. | Every added/changed prepared entry, table or multiplicity; require a boundary regression before allocation. |
| P2-05-CS-SCOPE | scope.rs9.69 counts self plus four explicit typed comparison inputs. Hiding independent identity/name/port/outbound behind a new wrapper solely for scoring would add indirection; all static dimensions have denial tests and identity-guard mutation. Minor API maintenance only. | P4 admission integration, changed scope dimensions or a concrete call-site ambiguity; maintain separate live authorization/address pinning. |
| P2-05-CS-APPROVAL | resources.rs9.84 Bumpy Road Ahead flags whole-set typed-object/resource pairing. Future matching changes need care; exact-byte/missing/duplicate/extraneous approval refusals, complete CP fixture and bypass mutation cover current authority. No standalone facts or payload approval claim can substitute. | Catalog authority/object storage or resource-kind/pairing changes; preserve whole-set fail-closed approval tests. |
| P2-05-CS-AUX | compilation tests7.68 and planning validator/test9.48/8.90 are outside independent metric scope. Complete behavior scenarios and planning negatives pass; no concrete defect justifies a score-only rewrite. Repository check remains failed. | Only a concrete functional/test-maintenance defect or relevant owning contract change, not scoring alone. |

The owner explicitly accepted the P0-01 foundation and CR-0002, then authorized
P0-02. Other technical details and later task execution retain their own gates.

## P2-07 review dispositions

| ID | Finding, impact and decision | Owner / revisit trigger |
|---|---|---|
| P2-07-WEBPKI | Actual CI39485189479 denied RUSTSEC-2026-0382 in TLS-only WebPKI0.103.15. Owner D42 accepted exact0.103.16 qualification. Candidate3f203a6 passed actual Windows/Linux compatibility, upstream distrust regression/mutation check, all107 artifact/7107 file and license checks, all11 CI39490608943 jobs and linked-account review01a15af5-e9e0-7942-89fc-ce5aa6b06394 exit0/no confirmed defect. Qualification passed; minimal test-only correction eligible for normal reviewed merge. Original failure/absent coverage retained, production workspace unaffected, no suppression/bypass. | P2-07 PR16 final/current-head/merge checks remain; recheck at next advisory or TLS dependency/feature change; [evidence](../operations/WEBPKI_SECURITY_UPDATE.md) |
| P2-07-CS-LISTS | CodeScene8044833 FAILED all3 maintenance gates; policy/catalog.rs8.96 flags combined condition/nesting/complexity and Bumpy Road Ahead in visit_domains. Source inspection traces one shared UTF-8/control/BOM/comment/token grammar reused for zero-collection count preflight and normalization, with exact explicit sink aliases and no skipped malformed records. Full grammar/raw-bound negative tests and independent standards/spec/linked-account source reviews found no confirmed defect after the separate diagnostic correction. Splitting its coupled line/token validation merely for score could let preflight and parsing diverge. Minor maintenance risk is recorded, not suppressed. | P2-07; re-review before P2-05 catalog ingestion or changing formats, sinks, whitespace/control policy, entry counting or modes; preserve shared-parser negative/bound tests |
| P2-07-CS-PREFLIGHT | Same actual run scores config/catalog/store.rs9.39: Complex Method/Bumpy Road Ahead in preflight. The single immutable preflight establishes sorted complete approval correspondence plus ALL raw byte/entry budgets before any candidate allocations, normalization or commit. Ownership zip is valid only after that correspondence; metadata/approval and per-input/batch/retained budgets have distinct purposes. Independent reviews traced the proof; exact/oversize and failed multi-candidate LKG regressions passed. Further metric-only splitting would scatter the preflight/commit invariant without demonstrated benefit. Minor maintenance deferred, failed check remains failed. | P2-07; re-review before P2-05 actual generation/resource binding or changing approval pairing, bounds, import formats or commit semantics |
| P2-07-CS-SCAN | scan.rs9.39 flags Code Duplication in streaming Visitor boilerplate. The first scan deliberately counts array entries/depth without buffered Value collections; the second existing bounded parser rejects duplicate keys/positional structs. Replacing preflight with buffered parsing to remove similar scalar methods would lose the before-allocation property. Tests cover exact depth/shared count and malformed full structures. Minor maintenance, no confirmed functional defect/suppression. Expected common/lib.rs-with-domain/ids.rs change-pattern is irrelevant: only existing numeric bounds moved to shared constants, ID definitions/behavior unchanged. | P2-07; revisit on JSON shape/depth/count primitive changes or P2-05 reuse; preserve no-buffer preflight and strict object boundary |
| P2-07-CS-AUX | catalog_import.rs8.87 Large Method/Large Assertion Blocks; test_planning_tools.py9.56->9.52 and verify_planning.py8.95->8.92 Complex Method. These tests/auxiliary tools are outside the owner's independent metric scope. Actual regressions/planning gates passed; no metric cleanup or suppression and no successful CodeScene claim. | Revisit for a concrete functional/test-maintenance defect or changed execution boundary, preserving negative cases |

## P2-04 review dispositions

| ID | Finding, impact and decision | Owner / revisit trigger |
|---|---|---|
| P2-04-CS-INVENTORY | CodeScene8044281 failed all3 maintenance gates; decision/mod.rs9.84 flags Bumpy Road Ahead in ActionResolver.new. The bounded constructor preflights the combined inventory before allocation, sorts each typed namespace for deterministic duplicate errors, then builds two immutable lookup tables. Source tracing and independent standards/spec/linked-account reviews found no functional defect after fixing the separate config preflight allocation issue. Exact-limit/reordered duplicate and missing-fact regressions passed. Splitting the short constructor solely to move two sequential typed loops would disperse the shared preflight/assembly invariant without demonstrated safety benefit. Remaining maintenance risk is minor for the current two namespaces, recorded rather than suppressed; the failed check remains failed. | P2-04; re-review before P2-05 generation integration or adding inventory kinds, bounds, duplicate/error ordering or capability semantics |
| P2-04-CS-AUX | Same actual run reports policy tests/actions.rs8.97 Large Method/Large Assertion Blocks, config tests/action_resolution.rs9.02 Large Method (verify_separation and wrong-scope regression), test_planning_tools.py9.60->9.56 and verify_planning.py8.97->8.95 Complex Method. These test/auxiliary tools are outside the owner's independent metric scope. Actual matrix/negative checks pass; do not split tests or weaken rejection gates for score. No cleanup/suppression or successful CodeScene claim. | Revisit for a concrete functional/test-maintenance defect or execution-boundary change, preserving negative and independent-scope regressions |

## P2-03 review dispositions

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P2-03-CS-CONFLICT | CodeScene8023118 scores conflicts.rs7.03: combined traversal complexity/duplication, validate/unlisted_branch/Ports.conflict complexity/Bumpy Road Ahead, nested phases and Ports.event argument count. Source inspection traces one bounded Enter/Descendants/Leave state machine, active-set version invariants, finite IDNA namespace partition and grouped inclusive TCP events; no I/O, unsafe or mutable external state. Splitting coupled active/version transitions or replacing complete namespace reasoning with sample queries solely for score risks behavior. The direct D38 differential oracle, finite full alphabet/bidi/port-hole boundaries and maximum input regression passed; independent standards/spec and linked-account reviews found no concrete defect. Remaining risk is future maintenance of symbolic grammar/port semantics, assessed minor for this bounded accepted profile, not a correctness exemption. Keep all three failed gates visible, no suppression. | P2-03; re-review before P2-05 integrates complete compilation or any domain grammar, rank, port or entry-bound change; retain differential and boundary tests |
| P2-03-CS-GRAPH | graph.rs9.24 has Deep/Nested Complexity and Bumpy Road Ahead. Its26-line iterative DFS deliberately replaces call-stack recursion; active/done sets and paired leave events preserve the current path. Self/shared/long chain and cycle regressions cover actual graph behavior. No functional defect was found by source/independent reviews. Extra wrappers solely to move branches would scatter the traversal invariant. Minor maintenance deferred; failed check preserved. | P2-03; revisit before changing graph key/edge semantics, bounds or traversal; preserve10000-record/5000-fact chain evidence |
| P2-03-CS-RESOURCES | private.rs8.96 flags RRset combined conditional/complexity/Bumpy; catalog.rs9.49 flags combined validation/closure checks. Private-owner kind/target/TTL checks intentionally precede graph use; catalog hash/license/provenance checks intentionally precede visited-identity skipping so a repeated bad hash cannot hide. All refusal states, canonical Profile privacy and alias conflicts, repeated pins, hash mismatch, current-reference and long-cycle tests passed; independent source/linked-account reviews found no concrete defect. Minor maintenance risk does not justify dispersing these invariants for metrics. | P2-03; re-review on P2-07 actual verified-data construction and P2-05 generation binding, RRset/schema/license or dependency semantics changes |
| P2-03-CS-AUX | Same run reports test_planning_tools.py9.64->9.60 Complex/Large Method, verify_planning.py9.00->8.97 Complex Method, publication_conflicts.rs9.04 complex/large/Bumpy/helper arguments, publication_resources.rs9.69 helper argument count. These tests and auxiliary planning tools are outside the owner's independent metric scope; actual regressions/planning checks passed. No cleanup/suppression or successful CodeScene claim. | Revisit for a concrete functional/test-maintenance defect or execution-boundary change, preserving oracle and negative gates |

## P2-02 review dispositions

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P2-02-CS-AUX | CodeScene8022611 failed hotspot/new-code maintenance gates; its third gate passed. Findings are exclusively outside the owner's independent metric scope: test_planning_tools.py9.66->9.64 and verify_planning.py9.02->9.00 Complex Method; evaluator tests9.27 Large Method/helper argument count and config integration test9.28 Large Method. Application sources have no reported violation. Source inspection, local Windows Q-RUST and independent implementation review found no concrete functional defect. Keep the cohesive scope/action regression cases and explicit boundary assertions; no score-only splitting, suppression or gate change. The repository-wide check remains failed. | P2-02; revisit for a concrete functional/test-maintenance defect or execution-boundary change, preserving rejection and scope regressions |

## P2-01 review dispositions

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P2-01-CS-AUX | Qualification CodeScene8006853 failed all3 maintenance gates: auxiliary validator9.05->9.02, planning tests9.69->9.66 and isolated qualification tests8.09, including complex/large method and Bumpy Road Ahead. No application code changed at that head. Source review and Windows/Linux rejection/vector tests found no functional defect; these files are outside the owner's independent metric scope. Keep the check failed, no suppression or score-driven cleanup. The official-vector checker is subsequently shared to test production against the same immutable corpus, for actual regression coverage rather than metrics. | Revisit on a concrete functional/test-maintenance defect; inspect implementation CodeScene separately for application findings |
| P2-01-CS-DOMAIN | Implementation CodeScene8021355 flags valid_ascii_name as Complex Method,9.69. It is one short bounded predicate for the accepted length/label/alphabet invariants, with no mutable state or unsafe/I/O. Boundary/vector/matching regressions and independent standards/spec/linked-account reviews found no functional defect. Immediate splitting would spread one validation contract for a metric; defer this minor maintenance observation, not a correctness/security requirement. The check remains failed. Other findings in this run are auxiliary/test-only: shared checker8.87 Bumpy/complex/large, qualifier9.39, validator9.02 and planning tests9.66; P2-01-CS-AUX rationale applies. | P2-01; revisit before changing the canonical alphabet/limits or when a concrete validation-maintenance defect appears; no score-only rewrite or suppression |

## Deferred P0-04 evidence

The owner accepted P0-04 on 2026-10-16 with these disclosed evidence gaps. They are
not successful tests or permission to change access, spend money or run a fork.
Record future minor review findings here (or at their owning backlog task) with
impact, reason for deferral and a task/revisit condition before merging their PR.
Serious defects cannot be deferred to permit merge; uncertain cases require the owner.

| Item | Impact and reason for deferral | Revisit / owner |
|---|---|---|
| P0-04-FORK | Actual private-fork checks are unverified. Same-repository positive/negative runs and local permission checks exist; the owner explicitly declined the temporary fork and accepted P0-04 with this evidence pending. This does not permit privileged/untrusted fork execution. | Owner approval of a real private-fork test environment; required before claiming fork PR support has been exercised |
| P0-04-CODECOV | Resolved on 2026-10-16: owner-approved activation preserved OIDC/access/plan; both main reports and web report verified. PR #4 head 4d79b7a against main a77ed5a has a processed meaningful comparison, 71/71 new Rust lines and a successful 100% backend patch check. Backend is 76/79; aggregate totals include auxiliary Python and are not application coverage. | Evidence: P1_01_DOMAIN_REVIEW.md and the linked Codecov PR comparison. No fork success or runtime security guarantee follows from coverage |

## P0-05 review dispositions

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P0-05-CS | CodeScene 7981306 flags Large Method in the bounded CONNECT qualification test, score 9.60; its other two gates passed. No concrete functional defect was identified by the independent review. Tests are outside the owner's independent metric scope; keep the readable end-to-end assertion together rather than refactor solely for a score. The repository-wide check is failed, not suppressed or reported as passed. | Revisit if a concrete test-maintenance or functional defect justifies a change; no independent metric cleanup task |
| P0-05-NOTICES | Four unused-target packages have SPDX metadata but no top-level license text in their package archive: jni, jni-macros, jni-sys-macros and r-efi. They are not built for the tested Windows/Linux targets, so this does not block the current qualification. Metadata/policy approval alone does not establish redistribution notices. | P11-05 or before adding the affected targets/features: obtain exact upstream texts/attribution, preserve them and verify the actual shipped target inventory |
| P0-05-SYN | All-target lockfile contains syn 2.0.119 for Android JNI macros and 3.0.9 for current macros; no competing syn versions appear in the tested Windows/Linux target trees. Retain required versions rather than force an incompatible dependency change. | Recheck at production adoption, target/feature changes or the next dependency update; no suppression |

## P1-02 review dispositions

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P1-02-PATH | Serde buffering of internally tagged enums can stop a type-error path at the enclosing known object, e.g. `outbounds[1].transport`, instead of its leaf. Rejection and redaction are unchanged; raw parser text would expose input values. Retain the safe container path. Numeric source positions are available for syntax failures, not every DTO/semantic failure. This is diagnostic precision only, not a validation bypass. | P6-02 when API/UI needs leaf-level source mapping; preserve the no-raw-message boundary. See P1_02_CONFIG_REVIEW.md and configuration integration tests |
| P1-02-CS | CodeScene 7991651/7991752/7991872 failed the new-code gate: socket collision predicates 8.41, explicit helper argument counts 9.69, plus a test helper outside independent metric scope. These are maintainability signals; source inspection and wildcard/dual-stack/scope/order tests support the existing explicit checks. No concrete defect was identified from the metrics, no threshold changed and no suppression added. Keep the bounded collision algorithm and explicit context parameters rather than introduce abstractions solely for scoring. Independent review defects are fixed separately and are not deferred here. | Revisit when a concrete maintenance or functional change makes these conditions/parameters unclear or unsafe; recheck current-head CodeScene. P1_02_CONFIG_REVIEW.md records actual results |

## P1-03 review dispositions

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P1-03-CS-MIGRATION | CodeScene 7998950 repeats failed new-code/critical Bumpy Road Ahead gates in `migrations::apply` (9.15). History validation, WAL setup and pre-upgrade backup share explicit error exits. This increases maintenance effort, but no concrete defect remained after source/independent review; Linux fresh/upgrade/WAL backup/failed/checksum/dirty-history tests passed. Retain their ordering rather than split security-sensitive code for a score. The serious automatic-rollback defect was fixed and re-reviewed separately, not deferred. | Before adding the next migration or changing upgrade/recovery ordering; preserve current negative/backup tests and review the changed path independently. |
| P1-03-CS-STORAGE | `database::save` (9.39), `writer` and `ConfigurationWrite::parse` (9.69) have explicit index loops, operation dispatch and context arguments. Changes require checking all indexes/replies; full-revision/reopen/FK rollback, bounded queue/deadline and automatic-rollback regressions cover the current contract. No remaining functional defect was identified; a new dispatch or argument wrapper solely for metrics would add indirection. | P1-04/P1-07 when adding storage consumers or protected verifier persistence, and whenever a new index/operation is added. |
| P1-03-CS-PATH | `paths` (9.10) has repeated platform refusal wrappers and an explicit file-kind/mode/link predicate. The predicate is a fail-closed conjunction of required checks, verified by Linux directory/file/symlink/hardlink tests; other platforms remain unsupported. Maintenance duplication is minor; no score-only permission refactor is justified. | Before adding a platform or changing directory/backup permission handling; preserve real-platform negative tests. |
| P1-03-CS-TEST | Test-method size signals (8.54) are outside the owner's independent metric scope. The complete upgrade/failure/reopen scenarios remain readable together and pass in Linux CI. This is not an application defect or a reason to suppress the failed repository check. | Only when a concrete test defect or relevant behavior change requires editing the scenario. |

## P1-04 review dispositions

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P1-04-CS-CONTEXT | CodeScene 7999375 failed new-code health for `DraftRevision::new` / `from_unix_millis` (9.69): five typed metadata fields are explicit constructor arguments. Misordering same-type IDs could increase caller maintenance effort, but distinct public ID newtypes, self-parent/time validation, ID-match rejection and recorded metadata roundtrip tests cover the present contract; independent review found no defect. Keep the small mandatory context rather than add a builder solely for scoring. | Before adding provenance fields, API/RBAC integration at P6, or a concrete caller usability defect; preserve mandatory metadata and type checks. |
| P1-04-CS-TRANSACTION | The same run failed the critical Bumpy Road Ahead rule in `database::save` (9.39 to 8.54). Complete document/index loops now share expected-parent validation, audit insert and conditional tip update in one transaction. This raises maintenance effort when changing indexes, but splitting the ordering for metrics risks obscuring atomicity. Competing drafts, late tip/audit failure with zero leaked rows, durable upgrade/reopen and ID-match red/green regressions passed; independent review found no remaining defect. This is a minor maintenance deferral, not a passed CodeScene gate. | P1-07 when adding protected persistence, any new index/audit operation, or changed transaction/error ordering: reconsider cohesive helpers with the existing failure regressions and independent review. |

## P1-07 review dispositions

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P1-07-CS-AUX | CodeScene7999538 failed new-code health for duplication in tests/secret-dependencies/qualification.rs (9.39) and hotspot complexity in tools/test_planning_tools.py:ValidatorTests.test_foundation_acceptance_and_execution_limit_are_required (10.00 to9.69). Repeated explicit corruption checks and the additional P1-07 planning boundary increase test-maintenance work; source inspection, six Windows/Linux probes, planning negatives and independent review identified no concrete functional defect. Both files are outside the owner's independent metric scope. This minor maintenance disposition preserves the failed status without suppression or a score-only test rewrite. | P1-07 or a later owning task when changing these probes/boundary assertions for real behavior, or when a concrete test defect is found. |
| P1-07-CS-KEYFILE | CodeScene7999861 failed new-code health for `linux::read` complex method/conditional (8.28). The explicit path, exclusion-root, owner/mode, opened-handle and link checks increase maintenance effort. Actual Linux refusal tests and independent implementation review passed on b4732c6. A later dumpability hypothesis was disproved by a nonroot WSL probe and Linux v6.12 kernel source; its unnecessary parser was removed, not recorded as a functional fix. Keep the path-check ordering explicit rather than introduce permission wrappers solely for a score. No functional defect is currently identified; the remaining signal is minor maintenance, with no suppression. | Before changing file ownership/access/exclusion rules, adding a platform/ACL provider, or integrating hardened service packaging at P10-02/P11-03; retain actual-platform negative checks and independent review. |
| P1-07-CS-ENVELOPE | The same run reported the envelope size/magic/suite guard as a complex conditional (9.69). Keeping the length refusal before header indexing makes the input boundary auditable; splitting it just for metrics could obscure this ordering. Every envelope byte, truncation, context substitution and size bounds passed on Windows/Linux, with independent review and meaningful coverage. Minor maintenance is deferred without suppression. | Before envelope schema/purpose/length changes or a concrete parser defect; preserve all malformed-input tests. |
| P1-07-CS-RESTORE-TEST | CodeScene7999861 also scored large restore/schema-upgrade test methods (file9.09), while repeating the earlier excluded planning/qualification signals. Keeping each complete failure/reopen/restore scenario together helps trace durable outcomes. These tests are outside independent metric scope; actual Linux runs passed. No score-only test split is authorized. | When a concrete test defect or a relevant migration/restore contract change requires editing the owning scenario. |

## P1-06 review dispositions

| Finding | Assessment and disposition | Owner / revisit trigger |
|---|---|---|
| P1-06-CS-FS | CodeScene8006609 scores store/linux.rs7.91 for explicit ownership/mode/link/ancestor guards. Independent standards/spec passes found actual unsafe-ancestor/retention/cancellation defects, which were fixed and re-reviewed; actual Linux refusals and full linked-account review passed on3c12bba. Remaining conditional complexity is a minor maintenance risk, not a confirmed functional defect. Do not obscure the security conditions through score-only extraction. | P10-06/P11-01 or any filesystem/ownership/profile change; retain path substitution, retention and durability regressions. |
| P1-06-CS-JOURNAL | state.rs9.54 flags Journal.validate complexity/Bumpy Road Ahead. The explicit version/node/active-floor/previous ordering checks reject malformed persisted state before cleanup or exposure; strict-manifest, replay and every-transition tests passed. Minor future modification risk is deferred after source/independent review; no serious defect remains. | Changed manifest schema, retention slots or replay contract; preserve typed identity/floor invariants and failure tests. |
| P1-06-CS-ARGS | mod.rs and store.rs9.69 flag5-argument provision/stage methods. Parameters represent distinct root/CP placement, typed scope/trust or candidate/identity/cancellation inputs. Current callers are explicit and independently reviewed; adding builders solely for a score would obscure this bounded boundary. Minor API maintenance only. | Actual P6/service integration exposes a concrete call-site ambiguity or a changed storage contract; preserve checked input separation. |
| P1-06-CS-AUX | Auxiliary verify_planning.py9.07->9.05 adds explicit accepted D36 and completed P1-05 checks, with17 actual planning tests. It is outside independent metric targets. Failed maintenance gate is disclosed without suppression or score-only rewrite. | Concrete validator defect or the next explicitly approved execution-boundary change. |

## P1-05 security hold and review dispositions

The owner reopened weak-key resolution work on 2026-10-18 after the DRouteX
rename, then approved ed25519-dalek3.0.0 qualification and conditional adoption
after successful Windows/Linux tests, dependency/license checks and independent
review (D35). Qualification and implementation evidence subsequently passed on
3bd7db9/cd0e2c5. Two fresh local
regressions initially failed at the public SnapshotTrust boundary: weak-key import and the
message-independent identity-key/identity-R/S=0 forgery. The earlier all-zero
signature example now happens to be rejected with the renamed domain separator;
that message-dependent result does not repair weak-key admission. Evidence:
`.setup/p1-05/weak-trust-independent-red.log` (two failures, Cargo exit101).
The bounded proposed resolution is recorded locally in
`.setup/p1-05/weak-trust-resolution-proposal.md`; the owner accepted this path.

| ID | Finding, impact and disposition | Owner / revisit |
|---|---|---|
| P1-05-WEAK-TRUST | **Resolved in cd0e2c5 after D35 qualification, independent implementation review and all11 actual Windows/Linux jobs39147507106.** A new local production-boundary negative test reproduced AWS-LC verification success for all-zero public key/signature; upstream also explicitly accepts an identity-point public key/signature. This does not demonstrate a forgery under the correctly provisioned RFC keys, which passed qualification. It does show that the proposed raw-key trust constructor lacks weak-key refusal. This was a blocking acceptance defect, not a minor deferral. The earlier owner hold is superseded by D35: ed25519-dalek3.0.0 qualification and conditional adoption are authorized. Those gates passed and the production regression fix is reviewed and tested. No custom point arithmetic, blacklist or permissive fallback. Current-head PR finalization remains required; durable activation stays P1-06. | Preserve weak/noncanonical import and identity-forgery regressions; revisit for verifier, trust or wire-profile changes. Merge only after current-head final review/checks. Local reproduction: .setup/p1-05/implementation-windows-tests-retry.log. |
| P1-05-CS-AUX | Exact qualification head0c3084d CodeScene8000064 failed the excluded auxiliary validate_review_boundary complexity gate9.10->9.07; two gates passed. Explicit prerequisite/owner-decision assertions keep the execution boundary readable, with17 planning regression tests. No product source changed in that published head. Minor score-only maintenance is deferred under the owner's selected scope, without suppression or score-driven rewrite. | Revisit for a concrete validator defect or when the execution-boundary contract changes; PR evidence discloses the failed check. |
| P1-05-CS-QUAL-RENAME | CodeScene8005395 on strict qualifier3bd7db9 failed hotspot/new-code/critical maintenance gates, reporting prior renamed storage/config/security files and the existing auxiliary validator signal. Source verification against merged renamed main9f1aa92 showed no production crate difference (git diff exit0); this qualifier introduces tests/dependency metadata only. Existing P1-02/03/04/07 source-based dispositions remain applicable. Minor maintenance is retained without suppression or unrelated score-driven refactoring. This is not a successful CodeScene result. | Reassess concrete changes in the implementation head; preserve prior owning-task triggers and disclose the failed qualification check. |
| P1-05-CS-LINKS | CodeScene8006231 scores snapshot/content.rs9.24 for complex/large validate_links and Bumpy Road Ahead. Source inspection confirms one-to-one credential links, duplicate/missing refusal and separate resolver/outbound purpose checks before candidate creation; actual negative cases and independent review passed. Minor future maintenance risk, with no concrete functional defect. Splitting only for score is not justified. | Revisit when P3-07 credential contracts or P4-05 outbound secret purposes change; preserve one-to-one/cross-purpose refusals. |
| P1-05-CS-CANON | The same run scores snapshot/canonical.rs9.54 for configuration complexity/Bumpy Road Ahead. Explicit field-aware table/set normalization preserves priorities, match text and policy layers; all-format golden/nonempty permutation and size/refusal cases passed. Minor maintenance is deferred without generic array sorting or score-only extraction that obscures this contract. | Revisit on configuration schema or P2-05 compiled-payload changes; retain golden and permutation evidence. |
| P1-05-CS-TRUST | signing.rs9.39 flags SnapshotTrust.new's combined key/duplicate guards. The bounded constructor uses library weak/canonical checks, refuses before constructing trust and never returns a partial map. Three production red-to-green regressions, other refusal tests and independent review passed. Existing paths.rs guard signals are retained with only fixed private keyring/signing bounds and actual Linux protected-file tests. Minor maintenance is deferred without weakening checks or suppression. | Revisit on trust import/rotation or protected-key format/bound changes; retain import/forgery/file refusal cases. |
| P1-05-CS-TESTS | The run also flags snapshot/signing test methods, including the complete reorder fixture8.81. Tests/fixtures/auxiliary tools are outside independent metric scope; scenario integrity and behavioral assertions remain. No concrete test defect was found and no score-only rewrite is authorized. Existing inherited application signals retain their prior owning-task dispositions. | Revisit for a concrete test defect or a changed owning behavior, not the score alone. |

## P4-01 review dispositions

CodeScene8066731 on efd3f28 failed all three maintenance gates. The nine findings
below are assessed individually; no finding, failed status or protection is suppressed.

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P4-01-CS-ADMISSION | admission/mod.rs9.39 flags prepare_legacy_dns complexity and prepare_gateway argument count. DNS explicitly checks unique source/listener/Endpoint/transport links before deriving its Profile; gateway receives actual peer/listener and a separate target/port/runtime observation set. Changes require reviewing the complete scope path, a minor maintenance risk. Positive IPv4/IPv6 and distinct same-IP DNS Profiles, wrong scope, current generation, expiry and quota negatives passed on Windows; supplementary re-review found no defect after real clock/inventory fixes. Splitting the scope checks or wrapping unrelated arguments solely for metrics would obscure the trust boundary. | P3-01/P4-02 transport integration or any changed admission argument/scope. Retain actual peer provenance, exact-target/current-generation checks and negative tests; independent review remains required. |
| P4-01-CS-QUOTA | quota.rs9.54 flags acquire's combined local/global rate/concurrency predicate. Every condition is a required independent ceiling checked before decrement/increment; a single refusal prevents partial reservation. The explicit conjunction increases future-edit effort but preserves atomic charging. Local/global DNS and gateway saturation, shared listener/renewal counters and drop/rate negatives passed. The separate inventory publication race was fixed, not deferred. | Changed quota values, charging order or concurrent admission lifecycle at P3-01/P4-04. Preserve all independent ceilings and behavioral mutation evidence. |
| P4-01-CS-CANDIDATE | config/binding.rs9.69 flags gateway_candidate argument count. It receives checked content/tables, typed identity, exact canonical target/port and trusted runtime observations; it produces static data only. Minor caller maintenance could cause a mismatched context, but core always supplies one pinned generation, and precise target is retained. Real service-domain/dependency/port/outbound policy refusal tests passed. No builder or context wrapper is justified solely for score. | Concrete integration ambiguity at P4-02/P4-05 or changed candidate context; retain same-generation core ownership and exact destination evidence. |
| P4-01-CS-EXCLUDED | Two auxiliary planning hotspots9.30->9.24/8.87->8.82 and three test files9.40/9.57/9.84 flag large methods or Bumpy Road Ahead. These cover complete failed-checkpoint/reopen/revocation, service-scope and aggregate quota scenarios. Explicit cases increase maintenance effort but keep each end-to-end contract visible. Tests and auxiliary tools are outside the owner's independent metric scope; no concrete functional defect was found. The critical test-method score remains failed and disclosed. | Concrete test/validator defect or a relevant owning contract change; no score-only cleanup or metric suppression. |

## P3-01 review dispositions

Resolved behavior decision D50: final PR110 CI39896580361 failed a pending-processor TCP
reply after a clean earlier head. The actual held-admission/checkpoint-gap probe
and options are in [the accepted contract](P3_01_CHECKPOINT_WAIT_CONTRACT.md).
The owner selected bounded checkpoint wait/recheck, retaining the original
reservation and all current authority checks. Its implementation requires fresh
review/platform evidence. No CI retry, earlier clean review or score disposition
closes those gates.

| Item | Finding, impact and rationale | Owning task / revisit trigger |
|---|---|---|
| P3-01-CS-AUX | CodeScene8074936 failed the auxiliary planning hotspots: test_foundation_acceptance_and_execution_limit_are_required9.24->9.20 and validate_review_boundary8.82->8.80. New D47/completed P4 checks increase future editing effort but preserve direct owner acceptance/prerequisite refusal. Nineteen planning tests,9 negative cases and independent standards/spec review passed. No production file changed, no functional validator defect remains and the owner excludes auxiliary tools/tests from independent metric targets; no score-only split or suppression. Other two CodeScene gates passed. | Next actual execution-boundary change or a concrete validator defect, including the later real seventh-crate adoption after qualification. Preserve rejection tests and source-spec protection. |
| P3-01-CS-D50 | CodeScene8090195 on759afbb failed two gates: auxiliary Complex Method(verify8.75->8.72, test9.15->9.13), test Bumpy Road(10.00->9.38), and checked_submit Bumpy Road(runtime7.61->7.29);8090320 retains those findings with runtime7.07 after the notification correction. 8090428 reports runtime7.16 and adds wait_checkpoint to checked_submit; its identity-selection branches explicitly refuse known failure, skipped operations and later success under the same bounded wait. The nested async/poll loop retains one pinned I/O future across one wait and checks authority before every resume; changing those ownership boundaries only for the score has no demonstrated behavior benefit. The maintainability risk is future modification of deadline/retry paths. Independent inspection and focused negative/real-TCP tests support keeping the explicit structure. Real notification and failed-operation retry defects are corrected separately under mandatory fresh account/platform checks; this disposition does not defer them. Auxiliary/test scores are excluded as independent metric targets. Raw service failure is retained, without suppression. | P3-01 until checked completion; re-evaluate before P3-02 changes submission/processor paths, or immediately for a concrete authority/deadline/cancellation defect. |
| P3-01-CS-RUNTIME | CodeScene8076431 failed new-file health(runtime7.81) and critical Bumpy Road in serve;8081708 reports7.61 and additionally flags Binding.check. Large/Complex Method, finish branching, overall complexity and worker/job argument counts identify minor future maintenance risk. Source and independent standards/spec inspection confirm one owned JoinSet, bounded channel/permits, common cleanup, per-resume deadline/authority checks and actual5s abort/join/socket-release tests. Binding.check adds only D49's explicit transport/address refusal before signed binding equality; its bounded red/green refusal and explicit UDP/TCP positives preserve this required distinction. No current functional defect follows from those scores; immediate restructuring has no demonstrated behavior benefit and would move already audited ownership paths. All three service gates remain failed; no suppression/score-only split. The separate wildcard defect received the owner-accepted D49 correction and a clean linked-account corrective review; platform/final acceptance remains separate. | Before P3-02 changes runtime lifecycle/processor paths, or immediately on a concrete cancellation/deadline/admission/resource-release defect. Preserve behavior and all negative tests. |
| P3-01-CS-WIRE | CodeScene8076431/8081708 flags wire7.91 parse Complex Method/Conditional and compound answer/encode guards. Minor maintenance impact when extending accepted protocol boundaries; current guards directly enforce header counts, original OPT-byte accounting, canonical policy names and bounded encoded question/ID/length. Independent fixtures and source review found no current bypass; splitting merely for the score could obscure the security boundary. No immediate functional repair is indicated by this finding; gate failure is retained. | Before expanding opcodes/classes/EDNS/options/response semantics in P3-02..04, or a concrete parser/encoder defect. |
| P3-01-CS-AUX-RUNTIME | CodeScene8076431 planning hotspots declined test_foundation...9.20->9.18 and validate_review_boundary8.80->8.77 from explicit D48 owner-decision refusal checks;8081708 reports9.15/8.75 after the equivalent D49 refusal checks. These excluded auxiliary tools/tests retain19 passing planning tests and9 negative cases; no concrete validator defect was found. Owner-selected scope excludes independent score cleanup; no suppression or threshold change. | A real authorization/inventory defect or the next execution-boundary change; keep refusal cases and source specifications unchanged. |

## Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| Forged SNI/unrestricted gateway | Critical SSRF/open proxy | Independent ingress authorization/address pinning, P4-01/P4-02/P10-05 |
| Dynamic IP reassignment/shared NAT | All peers at a still-authorized IP may share access; former address may be reassigned | Explicit group scope, bounded expiry, immediate replacement/revocation, quotas; no automatic ownership-detection claim |
| DNS-only expectations/ECH/QUIC/SVCB | Wrong route or false promises | Compatibility validation and prominent honest UI |
| NAT/IPv6/client DNS bypass | False per-device access or traffic guarantee | Trusted scope and supported-path tests, P2-02/P4-08/P10-05 |
| Proxy origin re-resolution/unsafe target | Reserved-range pivot | Check/pin actual dial target through selected connector, P4-05 |
| Inconsistent publication/old TTL | Outage/unsafe path | Generation/journal/recovery and denied revoked routes, P1-06/P3-06 |
| Key loss/admin compromise | Loss of recovery/control | MFA/RBAC/last-owner guard/separate key restore, P1-07/P6-07 |
| Premature engine/helper implementation | Expanded privilege/scope | MVP delivery closure validator; P5/P10-01 gated after P11-06 |
| Later AWG/TUN/Xray/helper risks | Post-MVP integration/security | Retained P5-10 actual-engine/segmentation/helper acceptance |
| External quality service unavailable | Missing external evidence | Local gates continue; explicit activation blockers |

## P3-02 forwarding review dispositions

| Item | Finding, impact, evidence and temporary disposition | Owner / revisit trigger |
|---|---|---|
| P3-02-EMPTY-RDATA | Actual final account review01a19124-734f-72b3-a02b-f4ae61f70efc found a real compatibility defect. Proto0.26.3 Message::read_records431–435 rejects a non-OPT zero-length record before caller validation. Legal empty NULL/unknown records in **any section of any otherwise valid response**, including ordinary A or NXDOMAIN, can cause configured fallback or SERVFAIL. The NOERROR preservation probe failed and remains failed; a caller allowlist was ineffective and removed. New tests characterize bounded failure, not successful preservation. The required11 record matrices pass. Separate spec review finds no effect on authorization, destination checks, work bounds or cleanup, and classifies this narrow defect as minor under QUALITY_STRATEGY's existing functional-deferral policy. Defer immediate repair because a vendor patch/another profile requires a separate owner decision forbidden by current D53; no permanent exception to D53's preservation requirement is adopted. | P3 maintainer, P3-02 compatibility follow-up. Revisit before claiming complete RR transparency or empty-NULL/unknown support, at the next Proto/client qualification, or immediately upon concrete user impact. Qualify an owner-approved exact fix before adoption; retain all failed evidence. |
| P3-02-EMPTY-OPT | The same review's non-root empty OPT finding is not confirmed. Pinned Record::read296–300 rejects the owner before reaching zero-length decoding at348–349. An independent exact vector gets EdnsNameNotRoot, and the actual malformed-UDP-TC case never authorizes TCP. No redundant check or library patch is applied. | Recheck this invariant at any Proto upgrade; keep both regressions. |

These dispositions apply the standing minor-finding policy. They do not authorize
a vendor patch, reclassify valid empty RDATA as malformed, claim full wire
compatibility, waive a required existing test or replace current-head review/CI.

[CodeScene8216781](https://codescene.io/projects/86145/delta/results/8216781) on
PR115 head060b13e reports two failed gates: eight new files below10.00 and four
files with critical complexity patterns. Its third gate passes. Raw failure is
retained; no suppression, required-check exception or protection change applies.
The following findings are minor maintenance risks after direct source inspection,
negative/real-socket evidence and completed account implementation review
01a1911a-27e2-7fb3-a827-07f5666321ba found no confirmed functional defect. These
dispositions do not defer the independently failed Windows candidate fixture,
current-head platform proof or a serious future finding.

| Finding | Impact, evidence and reason to defer immediate restructuring | Owner / revisit trigger |
|---|---|---|
| Forwarder.answer / run: complexity, arguments, large method;7.27 | Future edits must preserve selected group, original authority, serial attempts and joined cleanup. Explicit arguments expose those resources; tests prove RCODE order, TC deadlines, revocation/expiry and no fallback after loss. Extracting branches solely for a score has no demonstrated behavior benefit. The test-only fixture conditional is outside release code. | P3 maintainer; before cache/transport/fallback changes or immediately for a concrete ordering defect. |
| Expected.new / accepts: conditionals, overall complexity, Bumpy Road;8.03 | Complete original-frame validation deliberately keeps question, section counts, classes and one OPT state together. Foreign/trailing/malformed/oversized and exact candidate regressions exercise this boundary. No reported pattern identifies an accepted invalid frame; splitting it now would move audited parser state. | P3 maintainer; before changing accepted wire types/EDNS or an actual validation defect. |
| Live.poll_caller / new: complexity, Bumpy Road, arguments;8.61 | State transitions coordinate one checkpoint wait and two caller roles. Corrected cancellation/waker/progress regressions and actual core authority tests support the explicit state machine. Maintainability remains a risk; no current defect is deferred. | P3 maintainer; any checkpoint/cancellation/authority transition change. |
| Inventory.read_native: complexity, Bumpy Road;9.54 | Child status, bounded pipe reader, timeout/cancellation and kill/wait have different cleanup obligations. Current platform/parsing/ownership tests and source inspection support retaining one owner. No privileged operation or arbitrary command is accepted. | P3 maintainer; any command/output/cleanup change or concrete child-lifetime defect. |
| Upstream public_address / Member.try_from / parse: complexity;8.77 | Explicit special-prefix exclusions and strict bounded resource validation are security requirements. Boundary/shape/hash/LKG tests pass; reducing those predicates would weaken validation. | Configuration maintainer; changed prefix policy or resource schema. |
| Registry.start: complex conditional;9.69 | One locked admission checks shutdown, node8 and actual network-group2 limits. An8-entry bounded scan avoids a second count index; cancellation-retention/exhaustion tests prove it. | P3 maintainer; changing slot/group accounting or an actual release/count defect. |
| Test-only forwarding.rs5.51 and fixture methods in io.rs8.20, mod.rs and live.rs | Large/duplicated assertion blocks, nesting, argument and file/method size reflect independent failure matrices and explicit real-socket cleanup. Tests/fixtures are excluded as independent metric targets by owner policy. Preserve behavior checks; no score-only rewrite. | Owning test change or concrete fixture defect, including the separate Windows delivery-witness correction. |

Historical co-change suggestions for planning-verification/OPEN_DECISIONS and
core deployment/Linux tests identify correlation, not a missing behavior change.
The current planning boundary and Linux activation/admission suites are checked;
no durable activation mechanism changed with the weak live-check API. Revisit
when changing actual durability semantics. This disposition requires current-head
CodeScene findings to be checked again; it does not turn a failed result green.

Final implementation head `2a2fe8b` was rechecked against
[CodeScene8217152](https://codescene.io/projects/86145/delta/results/8217152).
The existing findings above retain their specific scope. Additional runtime.rs
Overall Code Complexity and serve Large/Complex Method/Bumpy Road findings map
to the existing P3-01-CS-RUNTIME/D50 [runtime dispositions](#p3-01-review-dispositions):
the supervisor only receives the same private Refresh context, without changing
production first-poll startup, checkpoint, rate or shutdown behavior. Source review
and clean current-head/exact-main platform regressions support deferring a score-only
rewrite. Owner: P3 maintainer; revisit before changing those lifecycle paths or on
a concrete cancellation/admission/deadline defect. New test-only size/complexity
patterns remain outside independent metric targets. The raw result stays failed;
the separate empty-RDATA defect above remains unfixed. [Final application evidence](P3_02_FORWARDING_REVIEW.md#completed-implementation-and-normal-merge)
records the actual reviews, normal merge and exact-main checks.

## P3-03 cache review dispositions

Initial [CodeScene8220425](https://codescene.io/projects/86145/delta/results/8220425)
on PR117 head e17e6b7 fails two maintenance gates; its decline gate passes.
The service remains failed. Corrected-head01fe380 [CodeScene8220469](https://codescene.io/projects/86145/delta/results/8220469)
was read back with the same findings, Forwarder.answer7.25->6.54 and completed
actual account review without findings. Current platform/mutation evidence supports
the maintenance dispositions below. No suppression, metric-only rewrite or
required-check waiver is authorized. Recheck on subsequent heads.

| Item | Finding, source assessment and scope | Owner / revisit trigger |
|---|---|---|
| P3-03-CS-TEMPLATE | Template.build8.42 has complex/bumpy eligibility and bounded emission. The branches retain the complete-response SOA/RCODE/TTL and lossless encoding conditions together. Pure SOA/expiry cases, real transport/section vectors and removed-check mutations support the current behavior; no functional defect is inferred from the score. Maintenance-only extraction is deferred with checked01fe380 account review and current platform evidence, without weakening any condition. | P3 maintainer; before new eligibility/record/DNSSEC modes, an encoder change, or immediately on a concrete classification/TTL defect. |
| P3-03-CS-FIFO | Cache.insert9.35 has complex/bumpy bounded eviction. One finite scan performs expiry/retirement, duplicate-key protection, scope accounting and FIFO victim selection, including counter exhaustion. Capacity/concurrency/transition tests and the scope-cap mutation support this fixed-storage model. Splitting scans solely for the score could obscure the one-pass bound; no concrete data/isolation defect is established. | P3 maintainer; before capacity/index/eviction/generation changes, or immediately for incorrect accounting or stale-data reuse. |
| P3-03-CS-FORWARD | Forwarder.answer7.25->6.55 is complex/bumpy around original authority, selected resources, slots, cleanup and cache integration. Source review independently found and fixed the shared checkpoint-wait ownership issue; it is not deferred as a metric finding. Corrected-head regressions and completed01fe380 account review support the remaining maintenance disposition. | P3 maintainer; review after the shared-gate correction and before lifecycle/transport/cache admission changes; any serious functional finding blocks merge. |
| P3-03-CS-FIXTURE | The raw fixture data builder8.76 has two complexity rules. It deliberately assembles independent positive, negative, oversized and legal empty-RDATA vectors; tests/fixtures are excluded as independent score targets. Concrete fixture defects still require fixes; the original TXT RDLENGTH typo was fixed and the failed attempt retained. | Owning tests when adding a vector or investigating a false pass/failure; do not alter raw expectations to improve scores. |

These are maintenance assessments, not completed external review or P3-03
acceptance. The [owning evidence](P3_03_CACHE_REVIEW.md) records actual gates and
the still-deferred P3-02 empty-RDATA defect remains separate.

## P3-04 review dispositions

[CodeScene 8227388](https://codescene.io/projects/86145/delta/results/8227388)
on PR122 head `e724798` remains failed: its hotspot gate reports a large
`verify_planning.py` boundary function with no health decline, and its new-code
gate reports a large test in `policy.rs`. The application `local_answer`
complexity and critical-rule findings from 8227241 no longer appear. The
remaining findings identify no concrete functional defect: the planning test
suite checks authorization-boundary rejection, and the DNS test checks
profile isolation, A/AAAA/CNAME and missing-type behavior. Tests and auxiliary
planning tools are not independent metric targets. Maintainers should revisit
these areas when changing planning authorization or local-record behavior, or
when a concrete defect is found. No suppression, required-check waiver or
successful CodeScene result is claimed; recheck each new head.

## P3-05 review dispositions

[CodeScene 8236255](https://codescene.io/projects/86145/delta/results/8236255)
failed on implementation head `bc687a4`: the auxiliary planning validator's
`validate_review_boundary` declined from 8.72 to 8.67 for a complex method.
The DNS `answer` method improved; the other two gates passed. The validator's
new checks preserve the explicit authorization and prerequisite boundary, with
planning self-tests and 21 planning-tool tests passing. No functional defect is
identified by the metric. The P3 maintainer defers score-only restructuring of
this auxiliary tool; revisit before its next authorization-boundary change or on
a concrete defect. The failure remains failed, and GitHub reported this check
as not required for PR124. This disposition does not waive any required check
or substitute for review on a new head.

## Development guidance maintenance, 2026-10-23

Owner-authorized documentation maintenance implements the seven reviewed proposals.
AGENTS now contains standing rules, authority navigation and three focused review
rules; per-PR metrics and superseded holds remain in task evidence/history.
QUALITY_STRATEGY explicitly records minor external-finding dispositions without
changing raw failed statuses, mandatory checks, review or branch protections.
Security documents distinguish completed component evidence from pending product
acceptance; SECURITY.md defines private reporting and no guaranteed response SLA.
The owner chose enabling GitHub Private Vulnerability Reporting; the API confirmed
enabled on 2026-10-23. No base specification, ADR acceptance status, dependency,
runtime behavior, deployment scope or existing security requirement was changed.
See [the maintenance record](EXECUTION_STATUS.md#development-guidance-maintenance-2026-10-23).

Concrete navigation-tool limitation: tools/build_doc_graph.py --refresh-planning
uses a historical AST baseline and proposed reducing the existing 4944-node graph
to 1381 nodes, including unrelated source nodes. Its safety guard refused the write;
graph.json remains intact but changed documentation headings may be stale. Defer
baseline repair to a graph-tooling task before relying on it for these changed docs;
use current Markdown/source inspection meanwhile. This is supplementary navigation,
not an application acceptance or security-control failure; no forced overwrite or
unrelated tool rewrite is part of this documentation change.
