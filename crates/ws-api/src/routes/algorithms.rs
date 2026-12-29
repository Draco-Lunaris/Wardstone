//! `GET /api/v1/algorithms` — the algorithm registry as the UI shows it —
//! and the status helpers the CA and profile DTOs share.
//!
//! The registry (`ws_core::algorithms`) is the only source of facts: this
//! module renders it. Any authenticated actor may read it; it names no
//! tenant data.

use axum::routing::get;
use axum::{Json, Router};
use chrono::Datelike;
use serde::Serialize;
use uuid::Uuid;

use ws_core::algorithms::{KeyAlg, Status};
use ws_core::models::ca::CaModel;

use crate::auth_middleware::AuthActor;
use crate::state::AppState;

/// The year NIST IR 8547 disallows the quantum-vulnerable signatures.
const DISALLOWED_AFTER: i32 = 2035;

pub fn router() -> Router<AppState> {
    Router::new().route("/", get(list_algorithms))
}

/// One registry row, as a DTO.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct AlgorithmResponse {
    pub id: &'static str,
    pub status: &'static str,
    pub deprecated_after: Option<u16>,
    pub leaf: bool,
    pub ca: bool,
    pub pq: bool,
}

/// The stable lowercase label of a registry status.
pub fn status_label(status: Status) -> &'static str {
    match status {
        Status::Recommended => "recommended",
        Status::Acceptable => "acceptable",
        Status::Deprecated { .. } => "deprecated",
        Status::Refused { .. } => "refused",
    }
}

/// Weakness order: a larger rank is a weaker status.
fn rank(status: Status) -> u8 {
    match status {
        Status::Recommended => 0,
        Status::Acceptable => 1,
        Status::Deprecated { .. } => 2,
        Status::Refused { .. } => 3,
    }
}

/// The registry status label of a stored key type (an unregistered id is
/// reported `refused` — it cannot be issued from).
pub fn key_status(key_type: &str) -> &'static str {
    key_type
        .parse::<KeyAlg>()
        .map(|alg| status_label(alg.entry().status))
        .unwrap_or("refused")
}

fn status_of(key_type: &str) -> Status {
    key_type
        .parse::<KeyAlg>()
        .map(|alg| alg.entry().status)
        .unwrap_or(Status::Refused {
            reason: "unregistered key type",
        })
}

/// The weakest status label along a CA's chain (the CA and each ancestor
/// in `cas`), optionally folded with one more key type (a profile's pinned
/// leaf key). A chain longer than the CA set is a cycle and stops there.
pub fn chain_weakest(cas: &[CaModel], start: Option<Uuid>, extra: Option<&str>) -> &'static str {
    let mut weakest = extra.map(status_of).unwrap_or(Status::Recommended);
    let mut next = start;
    for _ in 0..=cas.len() {
        let Some(id) = next else { break };
        let Some(ca) = cas.iter().find(|ca| ca.id == id) else {
            break;
        };
        let status = status_of(ca.key_type.as_str());
        if rank(status) > rank(weakest) {
            weakest = status;
        }
        next = ca.parent_id;
    }
    status_label(weakest)
}

/// The advisory for a CA whose deprecated key is certified past the NIST
/// disallow year, or `None`.
pub fn advisory(ca: &CaModel) -> Option<String> {
    let deprecated = matches!(ca.key_type.entry().status, Status::Deprecated { .. });
    (deprecated && ca.not_after.year() > DISALLOWED_AFTER).then(|| {
        format!(
            "this CA's {} key is certified until {}, past {DISALLOWED_AFTER} when NIST IR 8547 \
             disallows it; plan a successor",
            ca.key_type.as_str(),
            ca.not_after.year()
        )
    })
}

/// `GET /api/v1/algorithms`: every registered key algorithm, registry
/// order. Authentication only; no capability.
async fn list_algorithms(_auth: AuthActor) -> Json<Vec<AlgorithmResponse>> {
    Json(
        KeyAlg::ALL
            .iter()
            .map(|alg| {
                let entry = alg.entry();
                AlgorithmResponse {
                    id: entry.id,
                    status: status_label(entry.status),
                    deprecated_after: match entry.status {
                        Status::Deprecated { after } => after,
                        _ => None,
                    },
                    leaf: entry.leaf,
                    ca: entry.ca,
                    pq: entry.pq,
                }
            })
            .collect(),
    )
}
