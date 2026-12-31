use super::{AdmissionCode as Code, AdmissionError as Error, Plane, Result};
use droutex_common::{NetworkGroupId, ResolverCredentialId};
use droutex_config::{Configuration, CredentialState};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const MAX_SCOPES: usize = droutex_config::MAX_RESOURCE_ENTRIES;
const DNS_LIMITS: Limits = Limits {
    local_rate: 100,
    local_burst: 200,
    local_inflight: 64,
    node_rate: 2000,
    node_burst: 4000,
    node_inflight: 512,
};
const GATEWAY_LIMITS: Limits = Limits {
    local_rate: 20,
    local_burst: 40,
    local_inflight: 64,
    node_rate: 200,
    node_burst: 400,
    node_inflight: 1024,
};

#[derive(Default)]
pub(in crate::deployment) struct QuotaScopes {
    pub(super) groups: BTreeSet<NetworkGroupId>,
    pub(super) credentials: BTreeSet<ResolverCredentialId>,
}
impl QuotaScopes {
    pub(in crate::deployment) fn from_config(document: &Configuration) -> Self {
        Self {
            groups: document
                .network_groups
                .iter()
                .map(|group| group.id)
                .collect(),
            credentials: document
                .resolver_credentials
                .iter()
                .filter(|credential| credential.state == CredentialState::Active)
                .map(|credential| credential.id)
                .collect(),
        }
    }
}

struct Limits {
    local_rate: u128,
    local_burst: u128,
    local_inflight: usize,
    node_rate: u128,
    node_burst: u128,
    node_inflight: usize,
}

struct Bucket {
    credits: u128,
    last: Duration,
}
impl Bucket {
    fn empty(now: Duration) -> Self {
        Self {
            credits: 0,
            last: now,
        }
    }
    fn replenish(&mut self, now: Duration, rate: u128, burst: u128) -> Result<()> {
        let elapsed = now
            .checked_sub(self.last)
            .ok_or(Error(Code::Clock))?
            .as_nanos();
        self.credits = self
            .credits
            .checked_add(elapsed.checked_mul(rate).ok_or(Error(Code::State))?)
            .ok_or(Error(Code::State))?
            .min(burst * 1_000_000_000);
        self.last = now;
        Ok(())
    }
}
struct Counter {
    bucket: Bucket,
    inflight: usize,
}
impl Counter {
    fn new(now: Duration) -> Self {
        Self {
            bucket: Bucket::empty(now),
            inflight: 0,
        }
    }
}
struct Group {
    dns: Counter,
    gateway: Counter,
}
pub(super) struct Quotas {
    groups: BTreeMap<NetworkGroupId, Group>,
    credentials: BTreeMap<ResolverCredentialId, Counter>,
    dns: Counter,
    gateway: Counter,
}
impl Quotas {
    pub fn new() -> Self {
        Self {
            groups: BTreeMap::new(),
            credentials: BTreeMap::new(),
            dns: Counter::new(Duration::ZERO),
            gateway: Counter::new(Duration::ZERO),
        }
    }
    pub fn preflight(&self, scopes: &QuotaScopes) -> Result<()> {
        let ids = &scopes.groups;
        let retained = self
            .groups
            .iter()
            .filter(|(id, g)| !ids.contains(id) && (g.dns.inflight != 0 || g.gateway.inflight != 0))
            .count();
        if ids
            .len()
            .checked_add(retained)
            .is_none_or(|total| total > MAX_SCOPES)
        {
            return Err(Error(Code::Quota));
        }
        Ok(())
    }
    pub fn reconcile(&mut self, scopes: &QuotaScopes, now: Duration) {
        let ids = &scopes.groups;
        self.groups
            .retain(|id, g| ids.contains(id) || g.dns.inflight != 0 || g.gateway.inflight != 0);
        for id in ids {
            self.groups.entry(*id).or_insert_with(|| Group {
                dns: Counter::new(now),
                gateway: Counter::new(now),
            });
        }
        // The signed resource limit bounds active IDs. The shared node quota
        // bounds retired IDs still held by requests, even during rotation.
        self.credentials
            .retain(|id, counter| scopes.credentials.contains(id) || counter.inflight != 0);
        for id in &scopes.credentials {
            self.credentials
                .entry(*id)
                .or_insert_with(|| Counter::new(now));
        }
    }
    pub fn acquire(&mut self, group: NetworkGroupId, plane: Plane, now: Duration) -> Result<()> {
        let g = self.groups.get_mut(&group).ok_or(Error(Code::Scope))?;
        match plane {
            Plane::Dns => acquire(&mut g.dns, &mut self.dns, DNS_LIMITS, now),
            Plane::Gateway => acquire(&mut g.gateway, &mut self.gateway, GATEWAY_LIMITS, now),
        }
    }
    pub fn acquire_credential(
        &mut self,
        credential: ResolverCredentialId,
        now: Duration,
    ) -> Result<()> {
        let local = self
            .credentials
            .get_mut(&credential)
            .ok_or(Error(Code::Scope))?;
        acquire(local, &mut self.dns, DNS_LIMITS, now)
    }
    pub fn release_credential(&mut self, credential: ResolverCredentialId) {
        if let Some(local) = self.credentials.get_mut(&credential) {
            release(local, &mut self.dns);
        }
    }
    pub fn release(&mut self, group: NetworkGroupId, plane: Plane) {
        if let Some(g) = self.groups.get_mut(&group) {
            let (local, global) = match plane {
                Plane::Dns => (&mut g.dns, &mut self.dns),
                Plane::Gateway => (&mut g.gateway, &mut self.gateway),
            };
            release(local, global);
        }
    }
}

fn acquire(local: &mut Counter, node: &mut Counter, limits: Limits, now: Duration) -> Result<()> {
    local
        .bucket
        .replenish(now, limits.local_rate, limits.local_burst)?;
    node.bucket
        .replenish(now, limits.node_rate, limits.node_burst)?;
    if local.inflight >= limits.local_inflight
        || node.inflight >= limits.node_inflight
        || local.bucket.credits < 1_000_000_000
        || node.bucket.credits < 1_000_000_000
    {
        return Err(Error(Code::Quota));
    }
    local.bucket.credits -= 1_000_000_000;
    node.bucket.credits -= 1_000_000_000;
    local.inflight += 1;
    node.inflight += 1;
    Ok(())
}

fn release(local: &mut Counter, node: &mut Counter) {
    // Only a successful acquire constructs an owner.
    local.inflight = local.inflight.saturating_sub(1);
    node.inflight = node.inflight.saturating_sub(1);
}
