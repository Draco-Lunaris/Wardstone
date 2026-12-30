//! DB-gated coverage of migration 013's lane schema (PQC Task 7): a
//! profile revision is bound to an issuing CA of ITS OWN tenant, every
//! non-legacy revision carries one, and the CA key-type spelling is the
//! registry's hyphen form.
//!
//! The API-level lane behaviors (lifetime refusal, inactive profile) need
//! the ws-api stack and live in `crates/ws-api/tests/api_test.rs`.
//!
//! ```sh
//! DATABASE_URL=postgres://wardstone:wardstone@localhost:5432/wardstone_test \
//!     cargo test -p ws-core --test lane_test -- --include-ignored
//! ```

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::sync::Mutex;
use uuid::Uuid;
use ws_core::algorithms::KeyAlg;
use ws_core::db::connect;
use ws_core::models::ca::CaModel;
use ws_core::models::profile::{ProfileModel, ProfileRevisionModel};
use ws_core::repo::ca_repo::CaRepo;
use ws_core::repo::profile_repo::ProfileRepo;
use ws_core::repo::tenant_repo::TenantRepo;

/// Advisory-lock key for this suite: "WARDST" family, marker 0x0021.
const ADVISORY_KEY: i64 = 0x0057_4144_5354_0021;
const TENANT_A: &str = "lane-test-a";
const TENANT_B: &str = "lane-test-b";

static DB_TEST_LOCK: tokio::sync::OnceCell<Mutex<()>> = tokio::sync::OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://wardstone:wardstone@localhost:5432/wardstone_test".to_string()
    })
}

fn now() -> DateTime<Utc> {
    Utc::now()
}

/// Sweep both tenants' rows (profiles before cas — the revision FK to
/// `cas` is deferred, but the order keeps the sweep legal either way).
async fn sweep(pool: &PgPool) {
    for sql in [
        "DELETE FROM profiles WHERE tenant_id IN (SELECT id FROM tenants WHERE name = ANY($1))",
        "DELETE FROM cas WHERE tenant_id IN (SELECT id FROM tenants WHERE name = ANY($1))",
        "DELETE FROM tenants WHERE name = ANY($1)",
    ] {
        sqlx::query(sql)
            .bind(vec![TENANT_A.to_string(), TENANT_B.to_string()])
            .execute(pool)
            .await
            .expect("sweep lane-suite rows");
    }
}

fn ca_model(tenant_id: Uuid, name: &str) -> CaModel {
    CaModel {
        id: Uuid::new_v4(),
        tenant_id,
        name: name.to_string(),
        subject: format!("CN={name}"),
        is_root: true,
        parent_id: None,
        key_type: KeyAlg::Ed25519,
        not_before: now(),
        not_after: now() + chrono::Duration::days(3650),
        cert_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_string(),
        key_file: format!("ca/{name}.key"),
        created_at: now(),
    }
}

fn profile_model(tenant_id: Uuid) -> ProfileModel {
    ProfileModel {
        id: Uuid::new_v4(),
        tenant_id,
        name: "lane-profile".to_string(),
        description: None,
        current_revision_id: None,
        created_at: now(),
        active: true,
    }
}

fn revision_model(
    tenant_id: Uuid,
    profile_id: Uuid,
    issuing_ca_id: Option<Uuid>,
) -> ProfileRevisionModel {
    ProfileRevisionModel {
        id: Uuid::new_v4(),
        profile_id,
        tenant_id,
        issuing_ca_id,
        revision: 1,
        name: "lane-profile".to_string(),
        key_type: "ecdsa-p256".to_string(),
        key_usages: vec!["digital_signature".to_string()],
        eku: vec!["server_auth".to_string()],
        lifetime_days: 30,
        san_patterns: vec!["example.test".to_string()],
        is_legacy: false,
        created_at: now(),
        actor_id: "tests:lane".to_string(),
    }
}

/// Connect, take both fences, sweep, and make the two tenants.
async fn fixture() -> (
    tokio::sync::MutexGuard<'static, ()>,
    PgPool,
    sqlx::pool::PoolConnection<sqlx::Postgres>,
    Uuid,
    Uuid,
) {
    let guard = DB_TEST_LOCK
        .get_or_init(|| async { Mutex::new(()) })
        .await
        .lock()
        .await;
    let pool = connect(&database_url())
        .await
        .expect("connect applies the embedded migrations");
    let mut lock = pool.acquire().await.expect("acquire the lock connection");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(ADVISORY_KEY)
        .execute(&mut *lock)
        .await
        .expect("take the advisory lock");
    sweep(&pool).await;
    let a = TenantRepo::new()
        .insert(&pool, TENANT_A)
        .await
        .expect("tenant A");
    let b = TenantRepo::new()
        .insert(&pool, TENANT_B)
        .await
        .expect("tenant B");
    (guard, pool, lock, a.id, b.id)
}

async fn finish(pool: &PgPool, mut lock: sqlx::pool::PoolConnection<sqlx::Postgres>) {
    sweep(pool).await;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(ADVISORY_KEY)
        .execute(&mut *lock)
        .await
        .expect("release the advisory lock");
}

/// A revision naming ANOTHER tenant's CA is rejected when the transaction
/// commits (the composite FK is deferred); the same revision naming its
/// own tenant's CA commits.
#[tokio::test]
#[ignore = "requires a live Postgres; run with --include-ignored and DATABASE_URL set"]
async fn revision_issuing_ca_must_belong_to_the_profiles_tenant() {
    let (_guard, pool, lock, tenant_a, tenant_b) = fixture().await;
    let own_ca = ca_model(tenant_a, "lane-own");
    let foreign_ca = ca_model(tenant_b, "lane-foreign");
    CaRepo::new().insert(&pool, &own_ca).await.expect("own CA");
    CaRepo::new()
        .insert(&pool, &foreign_ca)
        .await
        .expect("foreign CA");

    let profile = profile_model(tenant_a);
    ProfileRepo::new()
        .insert_profile(&pool, &profile)
        .await
        .expect("profile row");

    let mut tx = pool.begin().await.expect("begin");
    ProfileRepo::new()
        .insert_revision(
            &mut *tx,
            &revision_model(tenant_a, profile.id, Some(foreign_ca.id)),
        )
        .await
        .expect("the deferred FK lets the INSERT itself through");
    let cross_tenant = tx.commit().await;

    let mut tx = pool.begin().await.expect("begin");
    ProfileRepo::new()
        .insert_revision(
            &mut *tx,
            &revision_model(tenant_a, profile.id, Some(own_ca.id)),
        )
        .await
        .expect("own-tenant revision insert");
    let own_tenant = tx.commit().await;

    finish(&pool, lock).await;
    assert!(
        cross_tenant.is_err(),
        "another tenant's CA must be refused at commit"
    );
    assert!(own_tenant.is_ok(), "{own_tenant:?}");
}

/// A non-legacy revision with no issuing CA violates the CHECK at INSERT.
#[tokio::test]
#[ignore = "requires a live Postgres; run with --include-ignored and DATABASE_URL set"]
async fn non_legacy_revision_requires_an_issuing_ca() {
    let (_guard, pool, lock, tenant_a, _) = fixture().await;
    let profile = profile_model(tenant_a);
    ProfileRepo::new()
        .insert_profile(&pool, &profile)
        .await
        .expect("profile row");

    let unbound = ProfileRepo::new()
        .insert_revision(&pool, &revision_model(tenant_a, profile.id, None))
        .await;
    let mut legacy = revision_model(tenant_a, profile.id, None);
    legacy.is_legacy = true;
    let legacy_unbound = ProfileRepo::new().insert_revision(&pool, &legacy).await;

    finish(&pool, lock).await;
    assert!(
        unbound.is_err(),
        "an unbound non-legacy revision is refused"
    );
    assert!(
        legacy_unbound.is_ok(),
        "a legacy display-only revision may stay unbound: {legacy_unbound:?}"
    );
}

/// The migration's first statement rewrites an old `ecdsa_p256` CA row to
/// the registry spelling (the statement is lifted from the migration file
/// itself, so the test cannot drift from what ships).
#[tokio::test]
#[ignore = "requires a live Postgres; run with --include-ignored and DATABASE_URL set"]
async fn old_ecdsa_underscore_cas_rows_are_migrated() {
    let (_guard, pool, lock, tenant_a, _) = fixture().await;
    let ca = ca_model(tenant_a, "lane-old-ecdsa");
    CaRepo::new().insert(&pool, &ca).await.expect("CA row");
    sqlx::query("UPDATE cas SET key_type = 'ecdsa_p256' WHERE id = $1")
        .bind(ca.id)
        .execute(&pool)
        .await
        .expect("rewrite the row to the pre-013 spelling");

    let sql = include_str!("../migrations/013_lanes.sql");
    let statement = sql
        .lines()
        .find(|l| l.starts_with("UPDATE cas SET key_type"))
        .expect("the migration's key-type normalisation statement");
    sqlx::query(statement)
        .execute(&pool)
        .await
        .expect("run the normalisation");
    let migrated: String = sqlx::query_scalar("SELECT key_type FROM cas WHERE id = $1")
        .bind(ca.id)
        .fetch_one(&pool)
        .await
        .expect("read the key type");
    let loaded = CaRepo::new().get(&pool, ca.id).await;

    finish(&pool, lock).await;
    assert_eq!(migrated, "ecdsa-p256");
    assert!(
        matches!(&loaded, Ok(Some(row)) if row.key_type == KeyAlg::EcdsaP256),
        "{loaded:?}"
    );
}
