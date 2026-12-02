# D01 private management authentication

The owner accepted this profile on 2026-12-02 for [P6-01](https://github.com/romanpodg/DRouteX/issues/61).
The private HTTPS listener starts on an unprivileged loopback socket with an
explicit HTTPS origin. Clients use the same origin through the existing private
management link. The service validates Host and Origin and ignores forwarded
identity headers. P6-02 owns the broader API, P6-08 owns access and audit
administration, and P10-02 owns product privilege acceptance.

## Setup and authority

The installer provisions a 32-byte random claim in a protected file. The
browser supplies the encoded claim over private HTTPS, enrolls TOTP and saves
one-time recovery codes offline. Confirming a valid TOTP step atomically writes
the owner, encrypted factor, recovery verifiers, audit entry and durable setup
marker through the existing SQLite writer. Concurrent confirmations can commit
only once. Restarting the process or supplying another installer claim cannot
reopen setup after the marker commits. The operator can remove the claim file
after confirming setup.

| Permission | Owner | Admin | Operator |
|---|---|---|---|
| View redacted status and run approved diagnostics | Yes | Yes | Yes |
| Edit and publish policy within owner-set access limits | Yes | Yes | No |
| Grant roles, manage accounts and access grants, and change security settings | Yes | No | No |

Fresh MFA is required for account, role and security mutations. An owner
delivers one-time invitations privately. The invite is bound to the intended
login and role and expires in 30 minutes. Account removal uses disabling so
the account ID remains available for audit. SQLite guards the last enabled
owner against disabling, demotion or deletion. Role/status changes revoke the
target's sessions and outstanding invitations. No role grants OS privileges
or directly authorizes a DNS or gateway flow. Later policy endpoints must
enforce both the role check and the applicable owner-set access limits.

## MFA, sessions and recovery

- The password profile is Argon2id v19, 64 MiB, three iterations, one lane,
  random 16-byte salt and a 32-byte verifier. It accepts 15 Unicode characters
  or more, up to 256 UTF-8 bytes. At most two password jobs run at once.
- All accounts use app-compatible six-digit TOTP, 30-second steps and one
  adjacent step on each side. Confirmation and login consume the matched step
  under the same writer. The encrypted factor uses the P1-07 external keyring
  and a management-only purpose that cannot enter a Data Plane snapshot.
  Enrollment tokens can be redeemed for 10 minutes. Starting a new enrollment
  removes expired entries. Pending factors remain encrypted.
  A failed confirmation requires starting enrollment again.
- Login mints independent opaque session and CSRF tokens. The server persists
  only verifiers. The host-only Secure session cookie is HttpOnly and SameSite
  Strict. The companion CSRF cookie is readable by same-origin application
  code. Authenticated requests echo its value in `X-DRouteX-CSRF`. Browser
  requests must also send the exact configured Origin. Idle sessions expire
  after 15 minutes and absolute lifetime is eight hours. Both durations and MFA
  freshness use the monotonic service clock. Authenticated access
  checks current account state. Access changes require a session established
  with MFA within five minutes. Sessions also expire on service restart.
- A valid password and one offline code open only factor replacement. Successful
  confirmation replaces the TOTP secret and recovery codes, invalidates existing
  sessions and consumes the submitted code atomically. The next login requires
  a fresh TOTP step. Losing both the enrolled factor and all saved codes for the
  sole owner requires a separate owner decision. No email or SMS service is used.
- Credential attempts are bounded per login and across the private API.
  Secrets are excluded from audit entries. Responses carrying credentials are
  served with `Cache-Control: no-store`.

## Running the management component

Run `droutex-api serve LISTEN ORIGIN STORAGE BACKUP_ROOT KEYRING CERT_DER KEY_PKCS8_DER [CLAIM_FILE]`
as the unprivileged service account. Use a loopback address, a port at least
1024 and its matching explicit browser origin, such as
`127.0.0.1:8443 https://droutex-admin.internal:8443`. Dedicate that hostname to
this management service. Browser cookies are shared across ports on the same
hostname. Install the trusted certificate and
matching PKCS#8 private key before startup. Place the keyring, TLS private key
and raw claim in service-owned 0600 files under protected directories outside
the storage and backup roots. The bootstrap request uses the unpadded base64url
encoding of the raw claim. Manage authorization and forward the existing
management link separately from DNS and gateway listeners.

The accepted dependency candidates are `argon2` 0.6.0, `totp-rs` 6.0.0,
Axum 0.8.9, Rustls 0.23.46 and Tokio-Rustls 0.26.6 with AWS-LC, subject to
vector, dependency and applicable CI checks.
[Management API](../../api/openapi/management-auth.yaml)

Qualification updated the existing transitive `ctutils` lock from 0.4.3 to
0.4.4 in the workspace and the standalone storage qualifier. Current locked
advisory, license, source and ban checks pass for both lockfiles.
[RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html)

Debian tests cover the Argon2id and TOTP vectors, concurrent owner setup,
transaction rollback, session fixation, Origin and CSRF validation, role
denials, last-owner races, clock rollback and recovery. The unprivileged
management binary also passed setup, TOTP login and restart revocation over
verified loopback HTTPS.

On PR #131 head `60c4a86`, the unprivileged Debian workspace passed 441
all-feature tests and 406 no-default-feature tests. Two manually invoked
gateway tests stayed ignored in the all-feature run. The listener follow-up
passed all six API tests, including the worker-cleanup regression.

[CodeScene findings and follow-up](OPEN_DECISIONS.md#p6-01-codescene-findings)
