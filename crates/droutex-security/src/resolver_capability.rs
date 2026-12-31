//! Personal DNS bearer material and its protected verifier representation.

use crate::{
    EncryptedSecret, Keyring, SecretBytes, SecretContext, SecretError, SecretErrorCode,
    SecretPurpose,
};
use aws_lc_rs::{
    constant_time::verify_slices_are_equal,
    digest::{Context, SHA256},
    rand::fill,
};
use droutex_common::SecretRefId;
use std::fmt;
use zeroize::Zeroizing;

const RANDOM_BYTES: usize = 24;
const ENCODED_BYTES: usize = RANDOM_BYTES * 2;
const VERIFIER_TAG: &[u8] = b"DRouteX resolver capability v1\0";
const LOOKUP_TAG: &[u8] = b"DRouteX resolver lookup v1\0";
const FORMAT: u8 = 1;
const VERIFIER_BYTES: usize = 32;
const HEX: &[u8; 16] = b"0123456789abcdef";

/// The 48 lowercase hex digits fit in one DNS label. The raw capability is
/// kept out of `Debug` and can be encoded only through explicit access.
pub struct ResolverCapability(Zeroizing<[u8; RANDOM_BYTES]>);

impl ResolverCapability {
    /// Generate 192 bits of independent random bearer material.
    pub fn generate() -> Result<Self, SecretError> {
        let mut bytes = Zeroizing::new([0; RANDOM_BYTES]);
        fill(bytes.as_mut()).map_err(|_| SecretError(SecretErrorCode::RandomUnavailable))?;
        Ok(Self(bytes))
    }

    /// Parse only the canonical path or DNS label spelling. Callers handling
    /// DNS names apply case folding to the label before passing it here.
    pub fn from_encoded(encoded: &[u8]) -> Result<Self, SecretError> {
        if encoded.len() != ENCODED_BYTES {
            return Err(SecretError(SecretErrorCode::InvalidMaterial));
        }
        let mut bytes = Zeroizing::new([0; RANDOM_BYTES]);
        for (byte, pair) in bytes.iter_mut().zip(encoded.as_chunks::<2>().0) {
            *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        Ok(Self(bytes))
    }

    /// Return the bearer spelling for an authorized provisioning response.
    pub fn encode_secret(&self) -> SecretBytes {
        let mut encoded = Zeroizing::new(vec![0; ENCODED_BYTES]);
        for (byte, pair) in self.0.iter().zip(encoded.as_chunks_mut::<2>().0) {
            pair[0] = HEX[usize::from(byte >> 4)];
            pair[1] = HEX[usize::from(byte & 0x0f)];
        }
        SecretBytes(encoded)
    }

    /// A one-way verifier identifies bearer material. It conveys no endpoint,
    /// listener, transport, generation or gateway authority.
    pub fn verifier(&self) -> ResolverVerifier {
        let mut hash = Context::new(&SHA256);
        hash.update(VERIFIER_TAG);
        hash.update(self.0.as_ref());
        let mut bytes = Zeroizing::new([0; VERIFIER_BYTES]);
        bytes.copy_from_slice(hash.finish().as_ref());
        ResolverVerifier(bytes)
    }
}

impl fmt::Debug for ResolverCapability {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("ResolverCapability([REDACTED])")
    }
}

fn nibble(byte: u8) -> Result<u8, SecretError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(SecretError(SecretErrorCode::InvalidMaterial)),
    }
}

/// A confidential one-way digest of a high-entropy resolver capability.
pub struct ResolverVerifier(Zeroizing<[u8; VERIFIER_BYTES]>);

impl ResolverVerifier {
    /// Derive an index key without exposing the stored verifier bytes.
    pub fn lookup_key(&self) -> ResolverLookupKey {
        let mut hash = Context::new(&SHA256);
        hash.update(LOOKUP_TAG);
        hash.update(self.0.as_ref());
        let mut bytes = [0; VERIFIER_BYTES];
        bytes.copy_from_slice(hash.finish().as_ref());
        ResolverLookupKey(bytes)
    }

    /// Seal the verifier using the resolver-only secret context and format.
    pub fn seal(
        &self,
        keyring: &Keyring,
        reference: SecretRefId,
    ) -> Result<EncryptedSecret, SecretError> {
        let mut plaintext = Zeroizing::new(vec![FORMAT; VERIFIER_BYTES + 1]);
        plaintext[1..].copy_from_slice(self.0.as_ref());
        keyring.seal(context(reference), SecretBytes(plaintext))
    }

    /// Authenticate and interpret the exact resolver verifier envelope.
    pub fn open(
        keyring: &Keyring,
        reference: SecretRefId,
        record: &EncryptedSecret,
    ) -> Result<Self, SecretError> {
        let plaintext = keyring.open(context(reference), record)?;
        let [FORMAT, bytes @ ..] = plaintext.expose_secret() else {
            return Err(SecretError(SecretErrorCode::InvalidMaterial));
        };
        if bytes.len() != VERIFIER_BYTES {
            return Err(SecretError(SecretErrorCode::InvalidMaterial));
        }
        let mut decoded = Zeroizing::new([0; VERIFIER_BYTES]);
        decoded.copy_from_slice(bytes);
        Ok(Self(decoded))
    }
}

impl PartialEq for ResolverVerifier {
    fn eq(&self, other: &Self) -> bool {
        verify_slices_are_equal(self.0.as_ref(), other.0.as_ref()).is_ok()
    }
}

impl Eq for ResolverVerifier {}

impl fmt::Debug for ResolverVerifier {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("ResolverVerifier([REDACTED])")
    }
}

/// An index key derived independently from the protected verifier digest.
#[derive(PartialEq, Eq, Hash)]
pub struct ResolverLookupKey([u8; VERIFIER_BYTES]);

impl fmt::Debug for ResolverLookupKey {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("ResolverLookupKey([REDACTED])")
    }
}

fn context(reference: SecretRefId) -> SecretContext {
    SecretContext {
        reference,
        purpose: SecretPurpose::ResolverVerifier,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &[u8] = b"abababababababababababababababababababababababab";

    fn ring() -> Keyring {
        let mut bytes = b"RTKEY\0\0\x01\x01".to_vec();
        bytes.extend_from_slice(&[1; 16]);
        bytes.extend_from_slice(&[1; 16]);
        bytes.extend_from_slice(&[2; 32]);
        Keyring::from_owned_bytes(bytes).unwrap()
    }

    #[test]
    fn canonical_decoding_keeps_capabilities_out_of_errors_and_debug() {
        let capability = ResolverCapability::from_encoded(TOKEN).unwrap();
        assert_eq!(capability.encode_secret().expose_secret(), TOKEN);
        assert_eq!(format!("{capability:?}"), "ResolverCapability([REDACTED])");
        for invalid in [
            &TOKEN[..47],
            b"ABCDEF",
            &[b'A'; 48],
            &[b'%'; 48],
            &[0xff; 48],
        ] {
            let error = ResolverCapability::from_encoded(invalid).unwrap_err();
            assert_eq!(error.code(), SecretErrorCode::InvalidMaterial);
            assert_eq!(error.to_string(), "secret InvalidMaterial");
        }
        let first = ResolverCapability::generate().unwrap().encode_secret();
        let second = ResolverCapability::generate().unwrap().encode_secret();
        assert_ne!(first.expose_secret(), second.expose_secret());
        assert!(ResolverCapability::from_encoded(first.expose_secret()).is_ok());
    }

    #[test]
    fn domain_separated_verifier_roundtrips_with_pinned_envelope_context() {
        let verifier = ResolverCapability::from_encoded(TOKEN).unwrap().verifier();
        assert_eq!(
            verifier.0.as_ref(),
            &[
                0x7c, 0x7e, 0xc1, 0x97, 0xcc, 0xbf, 0xbd, 0xe5, 0x30, 0x94, 0xb1, 0x03, 0xe2, 0x15,
                0x91, 0xfb, 0x40, 0x4f, 0xa3, 0xb3, 0x80, 0xcd, 0x27, 0x58, 0x68, 0xb2, 0x65, 0x90,
                0xee, 0x45, 0x0e, 0x37
            ]
        );
        assert_eq!(format!("{verifier:?}"), "ResolverVerifier([REDACTED])");
        let ring = ring();
        let context_a = "06060606-0606-4606-8606-060606060606".parse().unwrap();
        let context_b = "07070707-0707-4707-8707-070707070707".parse().unwrap();
        let record = verifier.seal(&ring, context_a).unwrap();
        let restored = ResolverVerifier::open(&ring, context_a, &record).unwrap();
        assert_eq!(verifier, restored);
        let malformed = ring
            .seal(
                context(context_a),
                SecretBytes::from_owned_bytes(vec![2; 33]).unwrap(),
            )
            .unwrap();
        assert_eq!(
            ResolverVerifier::open(&ring, context_a, &malformed)
                .unwrap_err()
                .code(),
            SecretErrorCode::InvalidMaterial
        );

        assert_eq!(
            ResolverVerifier::open(&ring, context_b, &record)
                .unwrap_err()
                .code(),
            SecretErrorCode::ContextMismatch,
        );
        let different = ResolverCapability::from_encoded(&[b'0'; 48])
            .unwrap()
            .verifier();
        assert_ne!(verifier, different);
        let mut digests = std::collections::HashSet::new();
        assert!(digests.insert(verifier.lookup_key()));
        assert!(!digests.insert(restored.lookup_key()));
        assert!(digests.insert(different.lookup_key()));
        assert_eq!(
            format!("{:?}", restored.lookup_key()),
            "ResolverLookupKey([REDACTED])"
        );
    }
}
