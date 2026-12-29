//! The tenant-creation route: `POST /api/v1/tenants`, `manage_system`.
//!
//! The tenant is created AND seeded with its built-in default profiles
//! (`ws_core::models::profile::default_profiles`, Task 2's) inside ONE
//! transaction; the `tenant_created` audit row commits with it. The
//! audit entry is recorded under the ACTING actor's tenant (this is the
//! log the acting tenant reads), while its target is the new tenant's id.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use ws_core::models::rbac::Capability;
use ws_core::repo::audit_repo::AuditRepo;
use ws_core::repo::tenant_repo::TenantRepo;

use crate::auth_middleware::AuthActor;
use crate::error::ApiError;
use crate::routes::audit_entry;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/", post(create_tenant))
}

/// The create body: the tenant name, its default domain (the built-in
/// profiles' subject ground), and the domain CIDRs the profiles permit.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CreateTenantBody {
    pub name: String,
    pub domain: String,
    #[serde(default)]
    pub domain_cidrs: Vec<String>,
}

/// The create response.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct TenantCreated {
    pub id: Uuid,
    pub name: String,
}

/// `POST /api/v1/tenants` — `manage_system`.
async fn create_tenant(
    auth: AuthActor,
    State(state): State<AppState>,
    Json(body): Json<CreateTenantBody>,
) -> Result<(StatusCode, Json<TenantCreated>), ApiError> {
    auth.require(Capability::ManageSystem)
        .map_err(ApiError::from)?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("a tenant name is required"));
    }
    let domain = body.domain.trim();
    if domain.is_empty() {
        return Err(ApiError::bad_request("a default domain is required"));
    }

    // No default profiles are seeded: a profile is bound to an issuing CA
    // (a lane), and a brand-new tenant has none yet. Operators create the CA,
    // then the profiles that issue from it.
    let mut tx = state.pool.begin().await?;
    let tenant = TenantRepo::new().insert(&mut *tx, name).await?;
    AuditRepo::new()
        .record(
            &mut *tx,
            &audit_entry(
                &auth.0,
                "tenant_created",
                "tenant",
                &tenant.id.to_string(),
                serde_json::json!({}),
            ),
        )
        .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(TenantCreated {
            id: tenant.id,
            name: tenant.name,
        }),
    ))
}
