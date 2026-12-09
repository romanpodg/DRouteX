mod crypto;
mod web;

use self::crypto::{Passwords, equal, new_token, token_digest};
use droutex_security::{EncryptedSecret, Keyring};
use droutex_storage::{
    ManagementCredential, ManagementEnrollment, ManagementRecovery, RECOVERY_CODE_COUNT,
    Repository, StorageError, StorageErrorCode,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub(crate) use web::router;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Failure {
    Invalid,
    Denied,
    Throttled,
    Conflict,
    SetupClosed,
    LastOwner,
    Unavailable,
}

impl From<StorageError> for Failure {
    fn from(error: StorageError) -> Self {
        match error.code() {
            StorageErrorCode::ManagementDenied => Self::Denied,
            StorageErrorCode::ManagementSetupClosed => Self::SetupClosed,
            StorageErrorCode::ManagementLastOwner => Self::LastOwner,
            StorageErrorCode::Conflict => Self::Conflict,
            StorageErrorCode::QueueFull => Self::Throttled,
            _ => Self::Unavailable,
        }
    }
}

pub(crate) struct Auth {
    repository: Repository,
    keyring: Keyring,
    claim: Option<[u8; 32]>,
    instance: [u8; 32],
    started: Instant,
    clock: fn() -> Result<i64, Failure>,
    passwords: Passwords,
    pending: Mutex<HashMap<[u8; 32], Pending>>,
    attempts: Mutex<Attempts>,
}

enum Enrollment {
    Bootstrap,
    Invite([u8; 32]),
    Recovery {
        credential: ManagementCredential,
        code: [u8; 32],
    },
}

struct Pending {
    expires: Instant,
    login: String,
    factor: EncryptedSecret,
    recovery: [[u8; 32]; RECOVERY_CODE_COUNT],
    enrollment: Enrollment,
}

#[derive(Serialize)]
struct SetupCeremony {
    enrollment_token: String,
    otpauth_uri: String,
    recovery_codes: Vec<String>,
}

impl Auth {
    pub(crate) fn new(
        repository: Repository,
        keyring: Keyring,
        claim: Option<[u8; 32]>,
    ) -> Result<Self, Failure> {
        Ok(Self {
            repository,
            keyring,
            claim,
            instance: crypto::random()?,
            started: Instant::now(),
            clock: instant_now,
            passwords: Passwords::new()?,
            pending: Mutex::new(HashMap::new()),
            attempts: Mutex::new(Attempts::new()),
        })
    }

    async fn bootstrap(&self, login: String, claim: &str) -> Result<SetupCeremony, Failure> {
        self.attempt(&login)?;
        let digest = token_digest(claim)?;
        if !self.claim.is_some_and(|expected| equal(&expected, &digest)) {
            return Err(Failure::Denied);
        }
        if !self.repository.management_setup_open().await? {
            return Err(Failure::SetupClosed);
        }
        self.prepare(login, Enrollment::Bootstrap)
    }

    async fn invite_enrollment(
        &self,
        login: String,
        invitation: &str,
    ) -> Result<SetupCeremony, Failure> {
        self.attempt(&login)?;
        let digest = token_digest(invitation)?;
        if !self
            .repository
            .management_invite_open(login.clone(), digest, (self.clock)()?)
            .await?
        {
            return Err(Failure::Denied);
        }
        self.prepare(login, Enrollment::Invite(digest))
    }

    async fn recovery(
        &self,
        login: String,
        password: Zeroizing<String>,
        code: &str,
    ) -> Result<SetupCeremony, Failure> {
        let credential = self.verify_password(&login, password).await?;
        let code = token_digest(code)?;
        if !self
            .repository
            .management_recovery_available(credential.user, code)
            .await?
        {
            return Err(Failure::Denied);
        }
        self.prepare(login, Enrollment::Recovery { credential, code })
    }

    fn prepare(&self, login: String, enrollment: Enrollment) -> Result<SetupCeremony, Failure> {
        let (enrollment_token, token) = new_token()?;
        let (factor, otpauth_uri) = {
            let factor = crypto::new_totp(&login)?;
            let uri = factor.to_url().map_err(|_| Failure::Unavailable)?;
            (crypto::encrypt_totp(&self.keyring, &factor)?, uri)
        };
        let mut recovery = [[0; 32]; RECOVERY_CODE_COUNT];
        let mut recovery_codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        for digest in &mut recovery {
            let (code, code_digest) = new_token()?;
            *digest = code_digest;
            recovery_codes.push(code);
        }

        let now = Instant::now();
        let mut pending = self.pending.lock().map_err(|_| Failure::Unavailable)?;
        pending.retain(|_, entry| entry.expires > now);
        if pending.len() >= 64 {
            return Err(Failure::Throttled);
        }
        pending.insert(
            token,
            Pending {
                expires: now + Duration::from_secs(10 * 60),
                login,
                factor,
                recovery,
                enrollment,
            },
        );
        Ok(SetupCeremony {
            enrollment_token,
            otpauth_uri,
            recovery_codes,
        })
    }

    async fn complete(
        &self,
        token: &str,
        otp: &str,
        password: Option<Zeroizing<String>>,
    ) -> Result<(), Failure> {
        self.attempt("enrollment")?;
        let digest = token_digest(token)?;
        let pending = self
            .pending
            .lock()
            .map_err(|_| Failure::Unavailable)?
            .remove(&digest)
            .filter(|pending| pending.expires > Instant::now())
            .ok_or(Failure::Denied)?;
        let now = (self.clock)()?;
        let factor = pending.factor;
        let step = {
            let totp = crypto::decrypt_totp(
                &self.keyring,
                factor.context().reference,
                &factor,
                &pending.login,
            )?;
            crypto::totp_step(&totp, otp, now)?
        };
        match pending.enrollment {
            Enrollment::Recovery { credential, code } => {
                if password.is_some() {
                    return Err(Failure::Invalid);
                }
                self.repository
                    .recover_management(ManagementRecovery {
                        user: credential.user,
                        expected_factor: credential.factor,
                        consumed_code: code,
                        factor,
                        step,
                        now,
                        recovery: pending.recovery,
                    })
                    .await?;
            }
            Enrollment::Bootstrap | Enrollment::Invite(_) => {
                let password_hash = self
                    .passwords
                    .hash(password.ok_or(Failure::Invalid)?)
                    .await?;
                let enrollment = ManagementEnrollment {
                    id: crypto::user_id()?,
                    login: pending.login,
                    password_hash,
                    factor,
                    step,
                    recovery: pending.recovery,
                };
                match pending.enrollment {
                    Enrollment::Bootstrap => {
                        self.repository
                            .bootstrap_management(enrollment, now)
                            .await?
                    }
                    Enrollment::Invite(invite) => {
                        self.repository
                            .accept_management_invite(enrollment, invite, (self.clock)()?)
                            .await?
                    }
                    Enrollment::Recovery { .. } => return Err(Failure::Unavailable),
                }
            }
        }
        Ok(())
    }

    async fn verify_password(
        &self,
        login: &str,
        password: Zeroizing<String>,
    ) -> Result<ManagementCredential, Failure> {
        self.attempt(login)?;
        let mut credential = self
            .repository
            .management_credential(login.to_owned())
            .await?;
        let expected = credential
            .as_mut()
            .map(|record| std::mem::take(&mut record.password_hash));
        self.passwords.verify(password, expected).await?;
        credential.ok_or(Failure::Denied)
    }

    fn session_time(&self) -> Result<i64, Failure> {
        let seconds = self.started.elapsed().as_secs().saturating_add(1);
        i64::try_from(seconds).map_err(|_| Failure::Unavailable)
    }

    fn attempt(&self, login: &str) -> Result<(), Failure> {
        validate_login(login)?;
        self.attempts
            .lock()
            .map_err(|_| Failure::Unavailable)?
            .count(login)
    }
}

fn validate_login(login: &str) -> Result<(), Failure> {
    let valid_length = (1..=64).contains(&login.len());
    let valid_bytes = login
        .bytes()
        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    if !valid_length || !valid_bytes {
        return Err(Failure::Invalid);
    }
    Ok(())
}

struct Attempts {
    start: Instant,
    total: u16,
    by_login: HashMap<String, u8>,
}

impl Attempts {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            total: 0,
            by_login: HashMap::new(),
        }
    }

    fn count(&mut self, login: &str) -> Result<(), Failure> {
        if self.start.elapsed() >= Duration::from_secs(60) {
            *self = Self::new();
        }
        if self.total >= 48 {
            return Err(Failure::Throttled);
        }
        let attempts = self.by_login.entry(login.to_owned()).or_default();
        if *attempts >= 8 {
            return Err(Failure::Throttled);
        }
        self.total += 1;
        *attempts += 1;
        Ok(())
    }
}

pub(super) fn instant_now() -> Result<i64, Failure> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::Unavailable)?;
    i64::try_from(now.as_secs()).map_err(|_| Failure::Unavailable)
}
