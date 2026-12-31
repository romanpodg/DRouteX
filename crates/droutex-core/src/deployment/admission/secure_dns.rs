//! Credential selection from a single authenticated deployment generation.

use super::{AdmissionCode, AdmissionError, Decision, Deployment, DnsIoCheck, Result, io};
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
    fn from_config(transport: ListenerTransport) -> Option<Self> {
        match transport {
            ListenerTransport::Doh => Some(Self::Doh),
            ListenerTransport::Dot => Some(Self::Dot),
            _ => None,
        }
    }
}

/// Listener facts supplied by the serving adapter from its configuration and
/// prebound socket. Do not populate them from the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecureDnsListener {
    pub id: ListenerId,
    pub transport: SecureDnsTransport,
    pub local: SocketAddr,
}

type Listeners = HashMap<ListenerId, SecureDnsListener>;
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
        let listeners: Listeners = document
            .listeners
            .iter()
            .filter(|listener| listener.enabled)
            .filter_map(|listener| {
                Some((
                    listener.id,
                    SecureDnsListener {
                        id: listener.id,
                        transport: SecureDnsTransport::from_config(listener.transport)?,
                        local: listener.bind,
                    },
                ))
            })
            .collect();
        let bindings = scoped_bindings(document, &listeners)?;
        let verifiers = open_verifiers(&decision, keyring, &bindings)?;
        io::check_current_leases(&self.published, &self.admission, &decision.generation, &[])?;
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
        let keys = endpoint
            .access
            .iter()
            .filter_map(|access| secure_access(access, listeners))
            .flat_map(|(listener, credentials)| {
                credentials
                    .iter()
                    .map(move |&credential| (listener, credential))
            });
        for key in keys.filter(|(_, credential)| active.contains(credential)) {
            if bindings.len() == MAX_RESOURCE_ENTRIES || bindings.insert(key, scope).is_some() {
                return Err(AdmissionError(AdmissionCode::Scope));
            }
        }
    }
    Ok(bindings)
}

fn secure_access<'config>(
    access: &'config DnsAccess,
    listeners: &Listeners,
) -> Option<(ListenerId, &'config [ResolverCredentialId])> {
    let (listener, transport, credentials) = match access {
        DnsAccess::Doh {
            listener,
            credentials,
        } => (listener, SecureDnsTransport::Doh, credentials),
        DnsAccess::Dot {
            listener,
            credentials,
        } => (listener, SecureDnsTransport::Dot, credentials),
        DnsAccess::Udp { .. } | DnsAccess::Tcp { .. } => return None,
    };
    (listeners.get(listener)?.transport == transport).then_some((*listener, credentials))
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
/// A persistent connection authenticates again for each query. Its idle state
/// holds no identity or request, so it cannot keep a retired generation pinned.
pub struct SecureDnsIdentity<'store> {
    credential: ResolverCredentialId,
    scope: DnsProfileBinding,
    listener: SecureDnsListener,
    decision: Decision<'store>,
}

impl fmt::Debug for SecureDnsIdentity<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SecureDnsIdentity")
            .finish_non_exhaustive()
    }
}

impl<'store> SecureDnsIdentity<'store> {
    pub fn credential(&self) -> ResolverCredentialId {
        self.credential
    }

    pub fn scope(&self) -> DnsProfileBinding {
        self.scope
    }

    pub fn listener(&self) -> SecureDnsListener {
        self.listener
    }

    pub fn decision(&self) -> &Decision<'_> {
        &self.decision
    }

    /// Check the same generation again after waiting or before using the scope.
    pub fn verify_current(&self) -> Result<()> {
        let deployment = self.decision._owner;
        io::check_current_leases(
            &deployment.published,
            &deployment.admission,
            &self.decision.generation,
            &[],
        )
    }

    /// Reserve one query against this credential and the shared node DNS quota.
    /// The serving adapter supplies wire and deadline limits for the request.
    pub fn authorize_query(&self) -> Result<SecureDnsRequest<'store>> {
        let owner = self.decision._owner;
        io::with_current(
            &owner.published,
            &owner.admission,
            &self.decision.generation,
            |state| {
                if state.publication_paused {
                    return Err(AdmissionError(AdmissionCode::Unavailable));
                }
                let now = state.interval_many(&[])?.elapsed;
                state.quotas.acquire_credential(self.credential, now)
            },
        )?;
        Ok(SecureDnsRequest {
            lifetime: Arc::new(()),
            reservation: SecureDnsReservation(Self {
                credential: self.credential,
                scope: self.scope,
                listener: self.listener,
                decision: Decision {
                    generation: Arc::clone(&self.decision.generation),
                    _owner: owner,
                },
            }),
        })
    }
}

struct SecureDnsReservation<'store>(SecureDnsIdentity<'store>);
impl Drop for SecureDnsReservation<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.decision._owner.admission.lock() {
            state.quotas.release_credential(self.0.credential);
        }
    }
}

/// A single encrypted DNS query authorized under one signed generation.
pub struct SecureDnsRequest<'store> {
    // Drop the sole liveness token before releasing concurrency.
    lifetime: Arc<()>,
    reservation: SecureDnsReservation<'store>,
}
impl fmt::Debug for SecureDnsRequest<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SecureDnsRequest").finish_non_exhaustive()
    }
}
impl SecureDnsRequest<'_> {
    pub fn credential(&self) -> ResolverCredentialId {
        self.reservation.0.credential()
    }

    pub fn scope(&self) -> DnsProfileBinding {
        self.reservation.0.scope()
    }

    pub fn listener(&self) -> SecureDnsListener {
        self.reservation.0.listener()
    }

    pub fn decision(&self) -> &Decision<'_> {
        self.reservation.0.decision()
    }

    pub fn verify_current(&self) -> Result<()> {
        self.reservation.0.verify_current()
    }

    /// Check liveness at every asynchronous DNS I/O resume.
    pub fn dns_io_check(&self) -> DnsIoCheck {
        DnsIoCheck::new(&self.lifetime, self.decision(), None)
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
        listener: SecureDnsListener,
        capability: &ResolverCapability,
    ) -> Result<SecureDnsIdentity<'store>> {
        let scope_error = AdmissionError(AdmissionCode::Scope);
        if self.listeners.get(&listener.id) != Some(&listener) {
            return Err(scope_error);
        }
        let credential = *self
            .verifiers
            .get(&capability.verifier().lookup_key())
            .ok_or(scope_error)?;
        let scope = *self
            .bindings
            .get(&(listener.id, credential))
            .ok_or(scope_error)?;
        let generation = self
            .generation
            .upgrade()
            .ok_or(AdmissionError(AdmissionCode::Retired))?;
        let identity = SecureDnsIdentity {
            credential,
            scope,
            listener,
            decision: Decision {
                generation,
                _owner: deployment,
            },
        };
        identity.verify_current()?;
        Ok(identity)
    }
}
