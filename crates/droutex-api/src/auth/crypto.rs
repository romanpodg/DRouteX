use super::Failure;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, Version};
use aws_lc_rs::{constant_time::verify_slices_are_equal, rand::fill};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use droutex_common::{SecretRefId, UserId};
use droutex_security::{
    EncryptedSecret, Keyring, SecretBytes, SecretContext, SecretPurpose, sha256,
};
use std::sync::Arc;
use tokio::sync::Semaphore;
use totp_rs::{Algorithm as TotpAlgorithm, Builder, Totp};
use zeroize::Zeroizing;

const PASSWORD_MEMORY_KIB: u32 = 65_536;
const PASSWORD_ITERATIONS: u32 = 3;

pub(super) fn random<const N: usize>() -> Result<[u8; N], Failure> {
    let mut bytes = [0; N];
    fill(&mut bytes).map_err(|_| Failure::Unavailable)?;
    Ok(bytes)
}

fn uuid() -> Result<[u8; 16], Failure> {
    let mut bytes = random::<16>()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(bytes)
}

pub(super) fn user_id() -> Result<UserId, Failure> {
    UserId::from_bytes(uuid()?).map_err(|_| Failure::Unavailable)
}

pub(super) fn new_token() -> Result<(String, [u8; 32]), Failure> {
    let secret = Zeroizing::new(random::<32>()?);
    Ok((
        URL_SAFE_NO_PAD.encode(secret.as_slice()),
        sha256(secret.as_slice()),
    ))
}

pub(super) fn token_digest(encoded: &str) -> Result<[u8; 32], Failure> {
    if encoded.len() != 43 {
        return Err(Failure::Denied);
    }
    let mut decoded = Zeroizing::new([0; 33]);
    let len = URL_SAFE_NO_PAD
        .decode_slice(encoded, &mut *decoded)
        .map_err(|_| Failure::Denied)?;
    if len != 32 {
        return Err(Failure::Denied);
    }
    Ok(sha256(&decoded[..len]))
}

pub(super) fn equal(left: &[u8], right: &[u8]) -> bool {
    verify_slices_are_equal(left, right).is_ok()
}

pub(super) fn new_totp(login: &str) -> Result<Totp, Failure> {
    totp(random::<20>()?.to_vec(), login)
}

fn totp(seed: Vec<u8>, login: &str) -> Result<Totp, Failure> {
    Builder::new()
        .with_algorithm(TotpAlgorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(seed)
        .with_account_name(login)
        .with_issuer(Some("DRouteX"))
        .build()
        .map_err(|_| Failure::Unavailable)
}

pub(super) fn totp_step(factor: &Totp, otp: &str, now: i64) -> Result<i64, Failure> {
    if otp.len() != 6 || !otp.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Failure::Denied);
    }
    let now = u64::try_from(now).map_err(|_| Failure::Unavailable)?;
    let step = factor.check(otp, now).ok_or(Failure::Denied)?;
    i64::try_from(step).map_err(|_| Failure::Unavailable)
}

pub(super) fn encrypt_totp(keyring: &Keyring, factor: &Totp) -> Result<EncryptedSecret, Failure> {
    let reference = SecretRefId::from_bytes(uuid()?).map_err(|_| Failure::Unavailable)?;
    let context = factor_context(reference);
    let bytes = SecretBytes::from_owned_bytes(factor.secret().as_bytes().to_vec())
        .map_err(|_| Failure::Unavailable)?;
    keyring
        .seal(context, bytes)
        .map_err(|_| Failure::Unavailable)
}

pub(super) fn decrypt_totp(
    keyring: &Keyring,
    reference: SecretRefId,
    encrypted: &EncryptedSecret,
    login: &str,
) -> Result<Totp, Failure> {
    let plain = keyring
        .open(factor_context(reference), encrypted)
        .map_err(|_| Failure::Unavailable)?;
    if plain.expose_secret().len() != 20 {
        return Err(Failure::Unavailable);
    }
    totp(plain.expose_secret().to_vec(), login)
}

fn factor_context(reference: SecretRefId) -> SecretContext {
    SecretContext {
        reference,
        purpose: SecretPurpose::AdministratorTotp,
    }
}

pub(super) struct Passwords {
    slots: Arc<Semaphore>,
    dummy: [u8; 16],
}

impl Passwords {
    pub(super) fn new() -> Result<Self, Failure> {
        Ok(Self {
            slots: Arc::new(Semaphore::new(2)),
            dummy: random()?,
        })
    }

    pub(super) async fn hash(&self, password: Zeroizing<String>) -> Result<String, Failure> {
        validate_password(&password)?;
        self.work(move || hash(&password, &random::<16>()?)).await
    }

    pub(super) async fn verify(
        &self,
        password: Zeroizing<String>,
        expected: Option<String>,
    ) -> Result<(), Failure> {
        validate_password(&password).map_err(|_| Failure::Denied)?;
        let dummy = self.dummy;
        self.work(move || verify(&password, expected, &dummy)).await
    }

    async fn work<T: Send + 'static>(
        &self,
        operation: impl FnOnce() -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure::Throttled)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            operation()
        })
        .await
        .map_err(|_| Failure::Unavailable)?
    }
}

fn validate_password(password: &str) -> Result<(), Failure> {
    if password.len() > 256 || password.chars().count() < 15 {
        return Err(Failure::Invalid);
    }
    Ok(())
}

fn hash(password: &str, salt: &[u8]) -> Result<String, Failure> {
    let params = Params::new(PASSWORD_MEMORY_KIB, PASSWORD_ITERATIONS, 1, Some(32))
        .map_err(|_| Failure::Unavailable)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_with_salt(password.as_bytes(), salt)
        .map(|phc| phc.to_string())
        .map_err(|_| Failure::Unavailable)
}

fn verify(password: &str, expected: Option<String>, dummy: &[u8; 16]) -> Result<(), Failure> {
    let Some(expected) = expected else {
        hash(password, dummy)?;
        return Err(Failure::Denied);
    };
    let parsed = PasswordHash::new(&expected).map_err(|_| Failure::Unavailable)?;
    let salt = parsed.salt.ok_or(Failure::Unavailable)?;
    if salt.as_ref().len() != 16 {
        return Err(Failure::Unavailable);
    }
    // Recompute the fixed profile. A malformed record cannot request more memory or iterations.
    let actual = hash(password, salt.as_ref())?;
    if !equal(actual.as_bytes(), expected.as_bytes()) {
        return Err(Failure::Denied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD_NO_PAD;

    #[test]
    fn application_argon2id_profile_matches_openssl() {
        let salt = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let expected = [
            0x12, 0x17, 0xec, 0x25, 0x03, 0xb8, 0x35, 0xca, 0x51, 0x65, 0xe4, 0x0a, 0x39, 0x5a,
            0x37, 0xaa, 0x23, 0x99, 0x82, 0xe3, 0xbf, 0x1c, 0x43, 0x3a, 0x13, 0xc4, 0x38, 0x29,
            0xea, 0xf1, 0x5f, 0x7b,
        ];
        let phc = hash("qualification passphrase", &salt).unwrap();
        assert_eq!(
            phc,
            format!(
                "$argon2id$v=19$m=65536,t=3,p=1${}${}",
                STANDARD_NO_PAD.encode(salt),
                STANDARD_NO_PAD.encode(expected)
            )
        );
    }

    #[test]
    fn sha1_totp_matches_truncated_rfc6238_vector() {
        let factor = totp(b"12345678901234567890".to_vec(), "vector").unwrap();
        assert_eq!(totp_step(&factor, "287082", 59), Ok(1));
        assert_eq!(totp_step(&factor, "287082", 90), Err(Failure::Denied));
        assert_eq!(totp_step(&factor, "94287082", 59), Err(Failure::Denied));
    }
}
