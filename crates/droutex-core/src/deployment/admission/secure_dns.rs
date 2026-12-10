//! Credential selection from a single authenticated deployment generation.

use super::{
    AdmissionCode, AdmissionError, Decision, Deployment, Result, io::check_current_leases,
};
use crate::deployment::state::Generation;
use droutex_common::{DnsProfileBinding, ListenerId, ResolverCredentialId};
use droutex_config::{
    Configuration, CredentialState, DnsAccess, ListenerTransport, MAX_RESOURCE_ENTRIES,
    snapshot::{SnapshotMetadata, SnapshotResource},
};
use droutex_security::{
    EncryptedSecret, Keyring, ResolverCapability, ResolverLookupKey, ResolverVerifier,
    SecretPurpose,
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::SocketAddr,
    sync::{Arc, Weak},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecureDnsTransport {
    Doh,
    Dot,
}

impl SecureDnsTransport {
    fn listener_transport(self) -> ListenerTransport {
        match self {
            Self::Doh => ListenerTransport::Doh,
            Self::Dot => ListenerTransport::Dot,
        }
    }
}

type Listeners = HashMap<ListenerId, (ListenerTransport, SocketAddr)>;
type Bindings = HashMap<(ListenerId, ResolverCredentialId), DnsProfileBinding>;
type Verifiers = HashMap<ResolverLookupKey, ResolverCredentialId>;

/// Lookup state derived from signed bindings and authenticated resolver verifiers.
/// Keep only one per runtime generation. Its lookup alone supplies no network
/// permission or reusable grant.
pub struct SecureDnsIndex {
    generation: Weak<Generation>,
    metadata: SnapshotMetadata,
    verifiers: Verifiers,
    listeners: Listeners,
    bindings: Bindings,
}

impl fmt::Debug for SecureDnsIndex {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SecureDnsIndex").finish_non_exhaustive()
    }
}

impl Deployment {
    /// Build a bounded lookup from the current signed generation. Call this from
    /// a blocking context and retain the result for that generation's lifetime.
    pub fn secure_dns_index(&self, keyring: &Keyring) -> Result<SecureDnsIndex> {
        let decision = self
            .pin()
            .map_err(|_| AdmissionError(AdmissionCode::Unavailable))?;
        let document = decision.dns_configuration().document();
        if document.schema_version != 2 {
            return Err(AdmissionError(AdmissionCode::Unavailable));
        }
        let listeners: HashMap<_, _> = document
            .listeners
            .iter()
            .filter(|listener| {
                listener.enabled
                    && matches!(
                        listener.transport,
                        ListenerTransport::Doh | ListenerTransport::Dot
                    )
            })
            .map(|listener| (listener.id, (listener.transport, listener.bind)))
            .collect();
        let bindings = scoped_bindings(document, &listeners)?;
        let verifiers = open_verifiers(&decision, keyring, &bindings)?;
        check_current_leases(&self.published, &self.admission, &decision.generation, &[])?;
        Ok(SecureDnsIndex {
            generation: Arc::downgrade(&decision.generation),
            metadata: decision.metadata(),
            verifiers,
            listeners,
            bindings,
        })
    }
}

fn scoped_bindings(document: &Configuration, listeners: &Listeners) -> Result<Bindings> {
    let active: HashSet<_> = document
        .resolver_credentials
        .iter()
        .filter(|credential| credential.state == CredentialState::Active)
        .map(|credential| credential.id)
        .collect();
    let mut bindings = HashMap::new();
    for endpoint in document
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.enabled)
    {
        let scope = DnsProfileBinding {
            endpoint: endpoint.id,
            profile: endpoint.profile,
        };
        for access in &endpoint.access {
            let (listener, credentials) = match access {
                DnsAccess::Doh {
                    listener,
                    credentials,
                }
                | DnsAccess::Dot {
                    listener,
                    credentials,
                } => (listener, credentials),
                DnsAccess::Udp { .. } | DnsAccess::Tcp { .. } => continue,
            };
            if !listeners.contains_key(listener) {
                continue;
            }
            for credential in credentials
                .iter()
                .filter(|credential| active.contains(credential))
            {
                if bindings.len() == MAX_RESOURCE_ENTRIES {
                    return Err(AdmissionError(AdmissionCode::Scope));
                }
                if bindings.insert((*listener, *credential), scope).is_some() {
                    return Err(AdmissionError(AdmissionCode::Scope));
                }
            }
        }
    }
    Ok(bindings)
}

fn open_verifiers(
    decision: &Decision<'_>,
    keyring: &Keyring,
    bindings: &Bindings,
) -> Result<Verifiers> {
    let mut referenced: HashSet<_> = bindings.keys().map(|(_, credential)| *credential).collect();
    if referenced.is_empty() {
        return Ok(HashMap::new());
    }
    let links = decision.generation.content().credential_links();
    let mut verifiers = HashMap::with_capacity(links.len());
    // A retained inactive credential still owns its bearer. Allowing an
    // active record to reuse it would let the revoked bearer authenticate.
    for link in links {
        let artifact = decision
            .artifact(SnapshotResource::Secret {
                reference: link.reference,
                purpose: SecretPurpose::ResolverVerifier,
            })
            .ok_or(AdmissionError(AdmissionCode::Unavailable))?;
        let unusable = |_| AdmissionError(AdmissionCode::Unavailable);
        let record = EncryptedSecret::from_owned_bytes(artifact.to_vec()).map_err(unusable)?;
        let verifier =
            ResolverVerifier::open(keyring, link.reference, &record).map_err(unusable)?;
        if verifiers
            .insert(verifier.lookup_key(), link.credential)
            .is_some()
        {
            return Err(AdmissionError(AdmissionCode::Scope));
        }
    }
    verifiers.retain(|_, credential| referenced.remove(credential));
    if !referenced.is_empty() {
        return Err(AdmissionError(AdmissionCode::Unavailable));
    }
    Ok(verifiers)
}

/// Scoped authentication evidence pins the selected generation for the caller.
/// The result supplies no quota, socket or gateway authorization.
pub struct SecureDnsIdentity<'store> {
    credential: ResolverCredentialId,
    scope: DnsProfileBinding,
    decision: Decision<'store>,
}

impl fmt::Debug for SecureDnsIdentity<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SecureDnsIdentity")
            .finish_non_exhaustive()
    }
}

impl SecureDnsIdentity<'_> {
    pub fn credential(&self) -> ResolverCredentialId {
        self.credential
    }

    pub fn scope(&self) -> DnsProfileBinding {
        self.scope
    }

    pub fn decision(&self) -> &Decision<'_> {
        &self.decision
    }

    /// Check the same generation again after waiting or before using the scope.
    pub fn verify_current(&self) -> Result<()> {
        let deployment = self.decision._owner;
        check_current_leases(
            &deployment.published,
            &deployment.admission,
            &self.decision.generation,
            &[],
        )
    }
}

impl SecureDnsIndex {
    pub fn metadata(&self) -> SnapshotMetadata {
        self.metadata
    }

    /// Compare trusted socket facts from the serving adapter to the signed binding.
    /// Both the selected generation and its owning deployment must still match.
    pub fn authenticate<'store>(
        &self,
        deployment: &'store Deployment,
        listener: ListenerId,
        transport: SecureDnsTransport,
        bound: SocketAddr,
        capability: &ResolverCapability,
    ) -> Result<SecureDnsIdentity<'store>> {
        let scope_error = AdmissionError(AdmissionCode::Scope);
        if self.listeners.get(&listener) != Some(&(transport.listener_transport(), bound)) {
            return Err(scope_error);
        }
        let credential = *self
            .verifiers
            .get(&capability.verifier().lookup_key())
            .ok_or(scope_error)?;
        let scope = *self
            .bindings
            .get(&(listener, credential))
            .ok_or(scope_error)?;
        let generation = self
            .generation
            .upgrade()
            .ok_or(AdmissionError(AdmissionCode::Retired))?;
        let identity = SecureDnsIdentity {
            credential,
            scope,
            decision: Decision {
                generation,
                _owner: deployment,
            },
        };
        identity.verify_current()?;
        Ok(identity)
    }
}
