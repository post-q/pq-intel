use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;

use pq_core::evidence::FreshnessRequirement;
use pq_core::evidence::collectors::ct::{CtCollector, CtRequest, CtShRow};
use pq_core::evidence::collectors::ctdb::{CertwatchConfig, CtdbCollector, CtdbRequest, DbRow};
use pq_core::evidence::key::CollectionRequest;
use pq_core::evidence::observation::StoredObservation;

use crate::config::Config;
use crate::model::{Certificate, Provenance};

use super::ct;
use pq_core::evidence::collectors::ctdb;

/// Map's env-parsed CT knobs, as the core certwatch config.
fn certwatch_cfg(cfg: &Config) -> CertwatchConfig {
    CertwatchConfig {
        host: cfg.db_host.clone(),
        port: cfg.db_port,
        user: cfg.db_user.clone(),
        dbname: cfg.db_name.clone(),
        connect_timeout: std::time::Duration::from_secs(cfg.db_connect_timeout),
        query_timeout: std::time::Duration::from_secs(cfg.db_query_timeout),
        retries: cfg.retries,
        retry_delay: cfg.retry_delay,
    }
}

pub struct FetchOutcome {
    pub certs: BTreeMap<String, Certificate>,
    pub provenance: Provenance,
    /// "db" or "http" for a fresh snapshot; None when served from the store.
    pub source: Option<&'static str>,
}

/// CT snapshot via the store: certwatch DB first, crt.sh HTTP fallback,
/// the store's last success as the stale fallback. The file caches are
/// gone; freshness is the store's job (`--refresh` → `Refresh`, else the
/// 30-day policy).
pub async fn obtain(
    domain: &str,
    cfg: &Config,
    refresh: bool,
    ev: &crate::store::MapEvidence,
) -> Result<FetchOutcome, Error> {
    let owned = domain.to_string();
    let cfg = cfg.clone();
    let rt = tokio::runtime::Handle::current();
    let ev = ev.clone();
    tokio::task::spawn_blocking(move || obtain_blocking(&owned, &cfg, refresh, &ev, &rt))
        .await
        .map_err(|_| Error::Join)?
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("task join failed")]
    Join,
    #[error("no CT data available")]
    NoCtData,
}

fn obtain_blocking(
    domain: &str,
    cfg: &Config,
    refresh: bool,
    ev: &crate::store::MapEvidence,
    rt: &tokio::runtime::Handle,
) -> Result<FetchOutcome, Error> {
    let requirement = if refresh {
        FreshnessRequirement::Refresh
    } else {
        FreshnessRequirement::MaxAge(std::time::Duration::from_secs(cfg.cache_ttl))
    };

    // 1. Certwatch DB path (its own collection; retry/backoff live in ctdb).
    let Some(db_req) = CtdbRequest::new(domain) else {
        return Err(Error::NoCtData);
    };
    let db_collector = CtdbCollector::new(
        certwatch_cfg(cfg),
        Arc::new(pq_core::evidence::collectors::ctdb::Drive::Handle(
            rt.clone(),
        )),
    );
    match ev
        .scan
        .collect(&db_collector, db_req.clone(), requirement.clone())
    {
        Ok(outcome) => {
            let Some(rows) = outcome.data else {
                eprintln!("CT: certwatch DB returned no usable certificates");
                return http_fallback(domain, ev, requirement);
            };
            let certs = ct::certificates_from_db(&rows, Utc::now());
            if certs.is_empty() {
                eprintln!("CT: certwatch DB returned no usable certificates");
                return http_fallback(domain, ev, requirement);
            }
            let certs = attach_chains(certs, outcome.observation.as_ref(), ev);
            return Ok(FetchOutcome {
                certs,
                provenance: Provenance::Fresh,
                source: Some("db"),
            });
        }
        Err(e) => eprintln!("CT: falling back to crt.sh HTTP: {e}"),
    }
    http_fallback(domain, ev, requirement)
}

/// crt.sh HTTP via the shared CT collector, then the store's last success
/// as the stale fallback.
fn http_fallback(
    domain: &str,
    ev: &crate::store::MapEvidence,
    requirement: FreshnessRequirement,
) -> Result<FetchOutcome, Error> {
    let req = CtRequest::domain(domain).map_err(|_| Error::NoCtData)?;
    let collector = CtCollector {
        http: ev.http.clone(),
    };
    let outcome = match ev.scan.collect(&collector, req.clone(), requirement) {
        Ok(outcome) if outcome.failure.is_none() => outcome,
        Ok(outcome) => {
            eprintln!(
                "CT: crt.sh HTTP collection failed: {:?}",
                outcome.failure.map(|f| f.status)
            );
            return stale_fallback(domain, ev);
        }
        Err(e) => {
            eprintln!("CT: {e}");
            return stale_fallback(domain, ev);
        }
    };
    {
        let stored = outcome.observation.ok_or(Error::NoCtData)?;
        let artifact = stored
            .artifact_by_role("ct_response")
            .ok_or(Error::NoCtData)?;
        let bytes = ev
            .store
            .read_artifact(artifact)
            .map_err(|_| Error::NoCtData)?;
        let rows: Vec<CtShRow> = serde_json::from_slice(&bytes).map_err(|_| Error::NoCtData)?;
        let certs = ct::certificates(&rows, Utc::now());
        if certs.is_empty() {
            eprintln!("CT: crt.sh returned no certificates for {domain}");
        }
        Ok(FetchOutcome {
            certs,
            provenance: Provenance::Fresh,
            source: Some("http"),
        })
    }
}

/// Both live sources failed: the store keeps the last success, per source.
fn stale_fallback(domain: &str, ev: &crate::store::MapEvidence) -> Result<FetchOutcome, Error> {
    for (kind, req_key) in [
        ("ct-db", CtdbRequest::new(domain).map(|r| r.key())),
        ("ct", CtRequest::domain(domain).ok().map(|r| r.key())),
    ] {
        let Some(key) = req_key else { continue };
        if let Ok(history) = ev.store.observation_history(&key, 1)
            && let Some(obs) = history.first()
            && let Some(certs) = certs_from_stored(ev, kind, obs)
        {
            let age = obs
                .observed_at_time()
                .map(|t| (Utc::now() - t).num_seconds().max(0) as u64);
            eprintln!(
                "WARNING: CT sources unavailable; using stored {kind} snapshot from {}s ago",
                age.unwrap_or(0)
            );
            return Ok(FetchOutcome {
                certs: ct::revive_certs(certs.into_values().collect(), Utc::now()),
                provenance: Provenance::Stale { age_secs: age },
                source: None,
            });
        }
    }
    Err(Error::NoCtData)
}

/// Read a stored CT observation back into certificates, per source kind.
fn certs_from_stored(
    ev: &crate::store::MapEvidence,
    kind: &str,
    obs: &StoredObservation,
) -> Option<BTreeMap<String, Certificate>> {
    let now = Utc::now();
    match kind {
        "ct-db" => {
            let rows: Vec<DbRow> = serde_json::from_slice(
                &ev.store
                    .read_artifact(obs.artifact_by_role("ct_rows")?)
                    .ok()?,
            )
            .ok()?;
            let mut certs = ct::certificates_from_db(&rows, now);
            // The chain walk rode the same crawl: leaf id → signing path,
            // stored as the observation's `ct_chains` artifact.
            if let Ok(chains) = ctdb::chains_from_observation(&ev.store, obs) {
                for cert in certs.values_mut() {
                    if let Some(id) = cert.ct_ids.first() {
                        cert.chain = chains.get(id).cloned().unwrap_or_default();
                    }
                }
            }
            (!certs.is_empty()).then_some(certs)
        }
        "ct" => {
            let rows: Vec<CtShRow> = serde_json::from_slice(
                &ev.store
                    .read_artifact(obs.artifact_by_role("ct_response")?)
                    .ok()?,
            )
            .ok()?;
            let certs = ct::certificates(&rows, now);
            (!certs.is_empty()).then_some(certs)
        }
        _ => None,
    }
}

/// Attach the signing paths of the snapshot's own observation: the chain
/// walk rode the same crawl and connection (see `CtdbCollector`), stored
/// as the `ct_chains` artifact. No second query, no second connection.
/// `None` (or a pre-chain-walk observation) leaves the chains empty.
fn attach_chains(
    mut certs: BTreeMap<String, Certificate>,
    db_obs: Option<&StoredObservation>,
    ev: &crate::store::MapEvidence,
) -> BTreeMap<String, Certificate> {
    let Some(obs) = db_obs else {
        return certs;
    };
    match ctdb::chains_from_observation(&ev.store, obs) {
        Ok(chains) => {
            for cert in certs.values_mut() {
                if let Some(id) = cert.ct_ids.first() {
                    cert.chain = chains.get(id).cloned().unwrap_or_default();
                }
            }
        }
        Err(e) => eprintln!("CT: chains artifact unreadable, proceeding without chains: {e}"),
    }
    certs
}
