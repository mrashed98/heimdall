//! Bifröst: the HTTP routes through which SBOMs, cluster inventory and image
//! SBOMs enter Heimdall.

use std::collections::HashSet;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::auth::{require, Authed, Scope};
pub use crate::error::ApiError;
use crate::ingest::sbom;
use crate::inventory::store::{
    record_image_failure, replace_components, replace_components_in, store_image_components,
    upsert_service, ComponentFacts, InventoryItem,
};
use crate::model::Source;
use crate::purl::name_key;
use crate::AppState;

/// Ingest bodies (SBOMs can be big) are capped at 20 MB. With at most
/// `MAX_CONCURRENT_UPLOADS` read at once, uploads stay well inside 1 GB.
pub const BODY_LIMIT: usize = 20 * 1024 * 1024;

/// One of the `MAX_CONCURRENT_UPLOADS` upload slots, held until the handler
/// returns. As an extractor it runs before the body is read (the body is
/// always the last extractor), so a waiting upload holds no body in memory.
pub struct UploadSlot {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl FromRequestParts<AppState> for UploadSlot {
    type Rejection = ApiError;

    async fn from_request_parts(_: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        // `acquire_owned` needs the Arc itself so the permit can outlive
        // this borrow of the state.
        let permit = state
            .uploads
            .clone()
            .acquire_owned()
            .await
            .map_err(anyhow::Error::from)?;
        Ok(UploadSlot { _permit: permit })
    }
}

/// What Sight (the cluster scanner) posts: every service it saw in a realm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterInventory {
    pub realm: String,
    pub services: Vec<ClusterService>,
    /// What reported it: absent for a Kubernetes cluster, `docker:<host>`
    /// for a Docker host. An ingest only empties services of its own origin,
    /// so a realm can hold a cluster and Docker hosts side by side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterService {
    pub name: String,
    pub items: Vec<ClusterItem>,
}

/// Wire form of `InventoryItem` (which is a plain store type, not serde).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterItem {
    pub purl: String,
    #[serde(default)]
    pub cpes: Vec<String>,
    #[serde(default)]
    pub direct: bool,
    #[serde(default)]
    pub via_image_digest: Option<String>,
}

/// Where an SBOM upload belongs. Shared with the gate (Hofund).
#[derive(Debug, Clone, Deserialize)]
pub struct SbomQuery {
    pub service: String,
    pub realm: String,
    pub branch: String,
    pub default_branch: String,
    /// Accept an SBOM with no components. Without it such an upload is a
    /// 400: a broken SBOM generator would otherwise empty the service.
    #[serde(default)]
    pub allow_empty: bool,
}

/// What one SBOM upload did to the inventory.
#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub source: Source,
    pub added: usize,
    pub removed: usize,
    pub skipped_without_purl: usize,
    /// Every component purl in the SBOM, in SBOM order.
    pub purls: Vec<String>,
}

#[derive(Deserialize)]
struct SbomUpload {
    /// Kept as raw JSON text: the SBOM parser reads it once, straight into
    /// its own structs, with no `Value` tree or second serialization in
    /// between (an SBOM can be tens of MB).
    sbom: Box<serde_json::value::RawValue>,
    #[serde(default)]
    direct: Vec<String>,
}

#[derive(Deserialize)]
struct ImageQuery {
    image_ref: String,
}

#[derive(Serialize)]
struct PendingImage {
    digest: String,
    image_ref: String,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/ingest/sbom", post(ingest_sbom))
        .route("/api/v1/ingest/cluster", post(ingest_cluster))
        .route("/api/v1/ingest/image/{digest}", post(ingest_image))
        .route("/api/v1/images/pending", get(pending_images))
        .route("/api/v1/images/{digest}/failed", post(image_failed))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

fn check_realm(state: &AppState, realm: &str) -> Result<(), ApiError> {
    if state.cfg.realms.iter().any(|r| r == realm) {
        Ok(())
    } else {
        Err(ApiError::BadRequest(format!("unknown realm {realm:?}")))
    }
}

/// The body is taken as raw bytes and parsed by hand so every malformed
/// body is a 400 with our own message.
async fn ingest_sbom(
    State(state): State<AppState>,
    authed: Authed,
    Query(q): Query<SbomQuery>,
    _slot: UploadSlot,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&authed, Scope::Ingest)?;
    let out = ingest_sbom_inner(&state, &q, &body).await?;
    Ok(Json(serde_json::json!({
        "source": out.source,
        "added": out.added,
        "removed": out.removed,
        "skipped_without_purl": out.skipped_without_purl,
    })))
}

/// The SBOM upload itself, shared by `/ingest/sbom` and the gate: check the
/// realm, parse `{"sbom": ..., "direct": [...]}` and replace the service's
/// git (default branch) or ci component set. The caller checks the scope.
pub async fn ingest_sbom_inner(
    state: &AppState,
    q: &SbomQuery,
    body: &[u8],
) -> Result<IngestOutcome, ApiError> {
    check_realm(state, &q.realm)?;
    let upload: SbomUpload = serde_json::from_slice(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid body: {e}")))?;
    let parsed = sbom::parse(upload.sbom.get().as_bytes())
        .map_err(|e| ApiError::BadRequest(format!("{e:#}")))?;
    // An SBOM with nothing in it is almost always a broken generator; taken
    // as is, it would empty the service and resolve all its findings.
    if parsed.components.is_empty() && !q.allow_empty {
        return Err(ApiError::BadRequest(
            "empty SBOM: no components with a purl (pass allow_empty=true to accept it)".into(),
        ));
    }

    let direct: HashSet<&str> = upload.direct.iter().map(|s| s.as_str()).collect();
    let purls: Vec<String> = parsed.components.iter().map(|c| c.purl.clone()).collect();
    let items: Vec<InventoryItem> = parsed
        .components
        .into_iter()
        .map(|c| InventoryItem {
            direct: name_key(&c.purl).is_ok_and(|k| direct.contains(k.as_str())),
            purl: c.purl,
            cpes: c.cpes,
            licenses: c.licenses,
            via_image_digest: None,
        })
        .collect();

    let source = if q.branch == q.default_branch {
        Source::Git
    } else {
        Source::Ci
    };
    let service_id = upsert_service(&state.pool, &q.realm, &q.service).await?;
    let report = replace_components(&state.pool, service_id, source, &items).await?;
    Ok(IngestOutcome {
        source,
        added: report.added,
        removed: report.removed,
        skipped_without_purl: parsed.skipped_without_purl,
        purls,
    })
}

#[derive(Debug, Default, Deserialize)]
struct ClusterQuery {
    /// Accept an inventory with no services. Without it such an upload is a
    /// 400: a failed scan would otherwise empty every cluster service.
    #[serde(default)]
    allow_empty: bool,
}

async fn ingest_cluster(
    State(state): State<AppState>,
    authed: Authed,
    Query(q): Query<ClusterQuery>,
    Json(inv): Json<ClusterInventory>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&authed, Scope::Ingest)?;
    let out = ingest_cluster_inner(&state, &inv, q.allow_empty).await?;
    Ok(Json(serde_json::json!({
        "services": out.services,
        "added": out.added,
        "removed": out.removed,
        "skipped": out.skipped,
    })))
}

/// What one cluster inventory did to the inventory.
#[derive(Debug, Clone)]
pub struct ClusterOutcome {
    pub services: usize,
    pub added: usize,
    pub removed: usize,
    /// Reported services another origin (the cluster, another Docker host)
    /// already holds: left alone, and logged.
    pub skipped: usize,
}

/// The cluster ingest itself, shared by `/ingest/cluster` and Sight's
/// in-process mode: check the realm, replace each reported service's cluster
/// component set and empty the ones that vanished. The caller checks the scope.
/// An inventory with no services is refused unless `allow_empty`: it would
/// empty every cluster service of the realm.
///
/// It is all one transaction: a failure half-way must not leave some
/// services replaced and the rest emptied, which would resolve findings and
/// re-open them on the next run.
pub async fn ingest_cluster_inner(
    state: &AppState,
    inv: &ClusterInventory,
    allow_empty: bool,
) -> Result<ClusterOutcome, ApiError> {
    check_realm(state, &inv.realm)?;
    let origin = match inv.origin.as_deref() {
        None => "",
        Some(o) => {
            let host = o.strip_prefix("docker:").unwrap_or_default();
            if host.trim().is_empty()
                || host.contains('/')
                || o.len() > 200
                || o.chars().any(char::is_control)
            {
                return Err(ApiError::BadRequest(
                    "origin must be `docker:<id>` (no `/`, at most 200 characters)".into(),
                ));
            }
            o
        }
    };
    if inv.services.is_empty() && !allow_empty {
        return Err(ApiError::BadRequest(
            "empty cluster inventory: no services (pass allow_empty=true to accept it)".into(),
        ));
    }
    let mut tx = state.pool.begin().await?;
    // One cluster ingest per realm at a time: two origins reporting one
    // name at once would both pass the ownership check below.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ingest-cluster|' || $1))")
        .bind(&inv.realm)
        .execute(&mut *tx)
        .await?;

    let mut added = 0;
    let mut removed = 0;
    let mut skipped = 0;
    let mut listed: HashSet<String> = HashSet::new();
    for svc in &inv.services {
        // A name another origin still reports (it has cluster rows) is
        // theirs: taking it over would swap its components, and their sweep
        // could then never empty it.
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT s.origin FROM services s WHERE s.realm = $1 AND s.name = $2 \
             AND s.origin <> $3 AND EXISTS (SELECT 1 FROM service_components sc \
             WHERE sc.service_id = s.id AND sc.source = 'cluster')",
        )
        .bind(&inv.realm)
        .bind(&svc.name)
        .bind(origin)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(owner) = owner {
            tracing::warn!(realm = %inv.realm, service = %svc.name, owner = %owner, origin = %origin,
                "a service with this name is reported by another origin; skipped (give the Docker host a unique name)");
            skipped += 1;
            continue;
        }
        listed.insert(svc.name.clone());
        let items: Vec<InventoryItem> = svc
            .items
            .iter()
            .map(|i| InventoryItem {
                purl: i.purl.clone(),
                cpes: i.cpes.clone(),
                licenses: vec![],
                direct: i.direct,
                via_image_digest: i.via_image_digest.clone(),
            })
            .collect();
        let id = upsert_service(&mut *tx, &inv.realm, &svc.name).await?;
        sqlx::query("UPDATE services SET origin = $2 WHERE id = $1")
            .bind(id)
            .bind(origin)
            .execute(&mut *tx)
            .await?;
        let r = replace_components_in(&mut tx, id, Source::Cluster, &items).await?;
        added += r.added;
        removed += r.removed;
    }

    // Services of this origin that still have cluster rows but were not
    // reported have left: replace their cluster set with nothing. Other
    // origins (the cluster, other Docker hosts) are not touched.
    let known: Vec<(i64, String)> = sqlx::query_as(
        "SELECT DISTINCT s.id, s.name FROM services s \
         JOIN service_components sc ON sc.service_id = s.id \
         WHERE s.realm = $1 AND sc.source = 'cluster' AND s.origin = $2",
    )
    .bind(&inv.realm)
    .bind(origin)
    .fetch_all(&mut *tx)
    .await?;
    for (id, name) in known {
        if !listed.contains(&name) {
            let r = replace_components_in(&mut tx, id, Source::Cluster, &[]).await?;
            removed += r.removed;
        }
    }
    tx.commit().await?;

    Ok(ClusterOutcome {
        services: inv.services.len() - skipped,
        added,
        removed,
        skipped,
    })
}

/// `sha256:` followed by 64 hex characters.
fn is_valid_digest(d: &str) -> bool {
    d.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

async fn ingest_image(
    State(state): State<AppState>,
    authed: Authed,
    Path(digest): Path<String>,
    Query(q): Query<ImageQuery>,
    _slot: UploadSlot,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&authed, Scope::Ingest)?;
    if !is_valid_digest(&digest) {
        return Err(ApiError::BadRequest(
            "digest must be sha256:<64 hex characters>".into(),
        ));
    }
    let parsed = sbom::parse(&body).map_err(|e| ApiError::BadRequest(format!("{e:#}")))?;
    let components: Vec<ComponentFacts> = parsed
        .components
        .into_iter()
        .map(|c| ComponentFacts {
            purl: c.purl,
            cpes: c.cpes,
            licenses: c.licenses,
        })
        .collect();
    store_image_components(&state.pool, &digest, &q.image_ref, &components).await?;
    Ok(Json(serde_json::json!({
        "digest": digest,
        "components": components.len(),
        "skipped_without_purl": parsed.skipped_without_purl,
    })))
}

#[derive(Deserialize)]
struct ScanFailure {
    error: String,
}

/// scan-images reports an image it could not scan; the digest moves to the
/// back of the pending queue (see `pending_image_digests`).
async fn image_failed(
    State(state): State<AppState>,
    authed: Authed,
    Path(digest): Path<String>,
    Json(body): Json<ScanFailure>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&authed, Scope::Ingest)?;
    if !is_valid_digest(&digest) {
        return Err(ApiError::BadRequest(
            "digest must be sha256:<64 hex characters>".into(),
        ));
    }
    record_image_failure(&state.pool, &digest, &body.error).await?;
    Ok(Json(serde_json::json!({ "digest": digest })))
}

async fn pending_images(
    State(state): State<AppState>,
    authed: Authed,
) -> Result<Json<Vec<PendingImage>>, ApiError> {
    require(&authed, Scope::Ingest)?;
    let rows = crate::inventory::store::pending_image_digests(&state.pool).await?;
    Ok(Json(
        rows.into_iter()
            .map(|(digest, image_ref)| PendingImage { digest, image_ref })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use http_body_util::BodyExt;
    use sqlx::PgPool;
    use tower::ServiceExt;

    use super::*;
    use crate::auth::{create_key, Scope};
    use crate::config::HeimdallConfig;
    use crate::inventory::store::effective_components;
    use crate::{server, AppState};

    const GOOD: &str = include_str!("../../tests/fixtures/sbom/go-service.cdx.json");

    async fn setup(pool: PgPool) -> (Router, String, PgPool) {
        let (app, key, pool, _) = setup_with_state(pool).await;
        (app, key, pool)
    }

    async fn setup_with_state(pool: PgPool) -> (Router, String, PgPool, AppState) {
        let key = create_key(&pool, &[], "ci", Scope::Ingest).await.unwrap();
        let cfg = HeimdallConfig::load(std::path::Path::new("heimdall.example.yaml")).unwrap();
        let state = AppState::new(pool.clone(), Arc::new(cfg), reqwest::Client::new());
        (server::router(state.clone()), key, pool, state)
    }

    async fn call(
        app: &Router,
        key: &str,
        method: &str,
        uri: &str,
        body: Vec<u8>,
    ) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    fn sbom_body(direct: &[&str]) -> Vec<u8> {
        let sbom: serde_json::Value = serde_json::from_str(GOOD).unwrap();
        serde_json::to_vec(&serde_json::json!({ "sbom": sbom, "direct": direct })).unwrap()
    }

    fn sbom_uri(branch: &str) -> String {
        format!("/api/v1/ingest/sbom?service=api&realm=dev-k3s&branch={branch}&default_branch=main")
    }

    /// Issue #44: an image SBOM's licenses show in the license list, the
    /// license search and a service's components; none means `unknown`.
    #[sqlx::test(migrations = "./migrations")]
    async fn image_sbom_licenses_show_in_the_api(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let read = create_key(&pool, &[], "viewer", Scope::Read).await.unwrap();
        let digest = format!("sha256:{}", "c".repeat(64));
        let image_sbom = serde_json::json!({"bomFormat": "CycloneDX", "components": [
            {"purl": "pkg:npm/mit-lib@1.0.0", "licenses": [{"license": {"id": "MIT"}}]},
            {"purl": "pkg:npm/gpl-lib@1.0.0", "licenses": [{"license": {"id": "GPL-3.0"}}]},
            {"purl": "pkg:npm/bare-lib@1.0.0"},
        ]});
        let uri = format!("/api/v1/ingest/image/{digest}?image_ref=reg.example/app");
        let (st, body) = call(
            &app,
            &key,
            "POST",
            &uri,
            serde_json::to_vec(&image_sbom).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        // The service runs the image; its own oci component has no license either.
        let cluster = serde_json::json!({"realm": "dev-k3s", "services": [{"name": "api", "items": [{
            "purl": "pkg:oci/app@sha256%3Acc?repository_url=reg.example/app",
            "direct": true, "via_image_digest": digest,
        }]}]});
        let body = serde_json::to_vec(&cluster).unwrap();
        let (st, _) = call(&app, &key, "POST", "/api/v1/ingest/cluster", body).await;
        assert_eq!(st, StatusCode::OK);

        let (st, licenses) = call(&app, &read, "GET", "/api/v1/licenses", vec![]).await;
        assert_eq!(st, StatusCode::OK, "{licenses}");
        assert_eq!(
            licenses,
            serde_json::json!([
                {"license": "unknown", "components": 2, "services": 1},
                {"license": "GPL-3.0", "components": 1, "services": 1},
                {"license": "MIT", "components": 1, "services": 1},
            ])
        );

        let uri = "/api/v1/components?license=GPL-3.0";
        let (st, rows) = call(&app, &read, "GET", uri, vec![]).await;
        assert_eq!(st, StatusCode::OK, "{rows}");
        assert_eq!(rows.as_array().unwrap().len(), 1, "{rows}");
        assert_eq!(rows[0]["purl"], "pkg:npm/gpl-lib@1.0.0");
        assert_eq!(rows[0]["licenses"], serde_json::json!(["GPL-3.0"]));
        assert_eq!(rows[0]["services"][0]["name"], "api");
        assert_eq!(rows[0]["images"], serde_json::json!(["reg.example/app"]));
        let (_, rows) = call(
            &app,
            &read,
            "GET",
            "/api/v1/components?license=unknown",
            vec![],
        )
        .await;
        let mut purls: Vec<&str> = rows
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["purl"].as_str().unwrap())
            .collect();
        purls.sort();
        assert_eq!(
            purls,
            [
                "pkg:npm/bare-lib@1.0.0",
                "pkg:oci/app@sha256%3Acc?repository_url=reg.example/app"
            ]
        );

        // A CI upload's licenses show on the service's components.
        let ci_sbom = serde_json::json!({"sbom": {"bomFormat": "CycloneDX", "components": [
            {"purl": "pkg:npm/ci-lib@2.0.0", "licenses": [{"expression": "MIT OR Apache-2.0"}]},
        ]}});
        let uri = "/api/v1/ingest/sbom?service=api&realm=dev-k3s&branch=pr-1&default_branch=main";
        let (st, body) = call(
            &app,
            &key,
            "POST",
            uri,
            serde_json::to_vec(&ci_sbom).unwrap(),
        )
        .await;
        assert_eq!(
            (st, body["source"].as_str()),
            (StatusCode::OK, Some("ci")),
            "{body}"
        );
        let id: i64 = sqlx::query_scalar("SELECT id FROM services WHERE name = 'api'")
            .fetch_one(&pool)
            .await
            .unwrap();
        // The API-key endpoint and the console's own.
        for uri in [
            format!("/api/v1/services/{id}/components"),
            format!("/api/v1/ui/services/{id}/components"),
        ] {
            let (st, rows) = call(&app, &read, "GET", &uri, vec![]).await;
            assert_eq!(st, StatusCode::OK, "{uri}: {rows}");
            let licenses_of = |purl: &str| {
                rows.as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["purl"] == purl)
                    .map(|r| r["licenses"].clone())
            };
            assert_eq!(
                licenses_of("pkg:npm/ci-lib@2.0.0"),
                Some(serde_json::json!(["MIT OR Apache-2.0"])),
                "{uri}"
            );
            assert_eq!(
                licenses_of("pkg:oci/app@sha256%3Acc?repository_url=reg.example/app"),
                Some(serde_json::json!([])),
                "{uri}"
            );
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn default_branch_upload_is_git(pool: PgPool) {
        let (app, key, _) = setup(pool).await;
        let (st, body) = call(&app, &key, "POST", &sbom_uri("main"), sbom_body(&[])).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["source"], "git");
        assert!(body["added"].as_u64().unwrap() > 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn feature_branch_upload_is_ci(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let (st, body) = call(&app, &key, "POST", &sbom_uri("feat-x"), sbom_body(&[])).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["source"], "ci");
        // CI uploads never count as effective inventory.
        assert!(effective_components(&pool, "dev-k3s")
            .await
            .unwrap()
            .is_empty());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn malformed_sbom_400_and_inventory_untouched(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let (st, _) = call(&app, &key, "POST", &sbom_uri("main"), sbom_body(&[])).await;
        assert_eq!(st, StatusCode::OK);
        let before = effective_components(&pool, "dev-k3s").await.unwrap().len();
        assert!(before > 0);
        let (st, _) = call(&app, &key, "POST", &sbom_uri("main"), b"{not json".to_vec()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // Valid envelope, but the sbom inside is not CycloneDX.
        let bad = br#"{"sbom":{"hello":1},"direct":[]}"#.to_vec();
        let (st, _) = call(&app, &key, "POST", &sbom_uri("main"), bad).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let after = effective_components(&pool, "dev-k3s").await.unwrap().len();
        assert_eq!(before, after);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn unknown_realm_and_missing_params_400(pool: PgPool) {
        let (app, key, _) = setup(pool).await;
        let uri = "/api/v1/ingest/sbom?service=api&realm=nope&branch=main&default_branch=main";
        let (st, _) = call(&app, &key, "POST", uri, sbom_body(&[])).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = call(
            &app,
            &key,
            "POST",
            "/api/v1/ingest/sbom?service=api",
            sbom_body(&[]),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn direct_flag_follows_direct_list(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let parsed = crate::ingest::sbom::parse(GOOD.as_bytes()).unwrap();
        let first = crate::purl::name_key(&parsed.components[0].purl).unwrap();
        call(
            &app,
            &key,
            "POST",
            &sbom_uri("main"),
            sbom_body(&[first.as_str()]),
        )
        .await;
        let eff = effective_components(&pool, "dev-k3s").await.unwrap();
        let direct: Vec<_> = eff.iter().filter(|e| e.direct).collect();
        assert!(!direct.is_empty());
        assert!(direct.iter().all(|e| e.name_key == first));
        assert!(eff.iter().any(|e| !e.direct));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn empty_sbom_rejected(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        call(&app, &key, "POST", &sbom_uri("main"), sbom_body(&[])).await;
        let before = effective_components(&pool, "dev-k3s").await.unwrap().len();
        assert!(before > 0);
        let empty = br#"{"sbom":{"bomFormat":"CycloneDX","components":[]},"direct":[]}"#;

        let (st, body) = call(&app, &key, "POST", &sbom_uri("main"), empty.to_vec()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(
            body["error"].as_str().unwrap().contains("empty SBOM"),
            "{body}"
        );
        let after = effective_components(&pool, "dev-k3s").await.unwrap().len();
        assert_eq!(before, after, "the inventory is untouched");

        // Asked for explicitly, an empty SBOM empties the service.
        let uri = format!("{}&allow_empty=true", sbom_uri("main"));
        let (st, _) = call(&app, &key, "POST", &uri, empty.to_vec()).await;
        assert_eq!(st, StatusCode::OK);
        assert!(effective_components(&pool, "dev-k3s")
            .await
            .unwrap()
            .is_empty());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn cluster_ingest_is_all_or_nothing(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let uri = "/api/v1/ingest/cluster";
        let (st, _) = call(&app, &key, "POST", uri, cluster_body(&["web", "worker"])).await;
        assert_eq!(st, StatusCode::OK);
        // Any write of the purl `pkg:npm/boom` fails.
        sqlx::query(
            "CREATE FUNCTION fail_boom() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN IF NEW.purl LIKE 'pkg:npm/boom@%' THEN RAISE EXCEPTION 'boom'; END IF; \
             RETURN NEW; END $$",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER fail_boom BEFORE INSERT ON components \
             FOR EACH ROW EXECUTE FUNCTION fail_boom()",
        )
        .execute(&pool)
        .await
        .unwrap();

        // `web` gets a new item first, then `api` fails; `worker` vanished.
        let body = serde_json::to_vec(&serde_json::json!({ "realm": "dev-k3s", "services": [
            { "name": "web", "items": [{ "purl": "pkg:npm/right-pad@2.0.0" }] },
            { "name": "api", "items": [{ "purl": "pkg:npm/boom@1.0.0" }] },
        ]}))
        .unwrap();
        let (st, _) = call(&app, &key, "POST", uri, body).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
        let mut eff: Vec<(String, String)> = effective_components(&pool, "dev-k3s")
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.service, e.purl))
            .collect();
        eff.sort();
        let left_pad = "pkg:npm/left-pad@1.0.0".to_string();
        assert_eq!(
            eff,
            vec![
                ("web".to_string(), left_pad.clone()),
                ("worker".to_string(), left_pad)
            ],
            "nothing of the failed ingest applied"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn oversized_body_413(pool: PgPool) {
        let (app, key, _) = setup(pool).await;
        let big = vec![b' '; 21 * 1024 * 1024];
        let (st, _) = call(&app, &key, "POST", &sbom_uri("main"), big).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn uploads_wait_for_a_free_slot(pool: PgPool) {
        let (app, key, _, state) = setup_with_state(pool).await;
        // Two uploads are already being handled.
        let held = state
            .uploads
            .clone()
            .acquire_many_owned(crate::MAX_CONCURRENT_UPLOADS as u32)
            .await
            .unwrap();
        let wait = std::time::Duration::from_millis(300);
        let image_uri = format!(
            "/api/v1/ingest/image/sha256:{}?image_ref=reg.example/app",
            "b".repeat(64)
        );
        let gate_uri = "/api/v1/gate?service=api&realm=dev-k3s&branch=main\
                        &default_branch=main&fail_on=high"
            .to_string();
        for uri in [sbom_uri("main"), image_uri.clone(), gate_uri] {
            let body = if uri == image_uri {
                GOOD.as_bytes().to_vec()
            } else {
                sbom_body(&[])
            };
            let third = call(&app, &key, "POST", &uri, body);
            assert!(
                tokio::time::timeout(wait, third).await.is_err(),
                "{uri} must wait"
            );
        }
        drop(held);
        let (st, _) = tokio::time::timeout(
            wait * 10,
            call(&app, &key, "POST", &sbom_uri("main"), sbom_body(&[])),
        )
        .await
        .expect("runs once a slot is free");
        assert_eq!(st, StatusCode::OK);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn ingest_requires_ingest_scope(pool: PgPool) {
        let (app, _, pool) = setup(pool).await;
        let read = create_key(&pool, &[], "viewer", Scope::Read).await.unwrap();
        let (st, _) = call(&app, &read, "POST", &sbom_uri("main"), sbom_body(&[])).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(&app, &read, "GET", "/api/v1/images/pending", vec![]).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    fn cluster_body(services: &[&str]) -> Vec<u8> {
        let services: Vec<_> = services
            .iter()
            .map(|n| {
                serde_json::json!({ "name": n, "items": [
                    { "purl": "pkg:npm/left-pad@1.0.0", "cpes": [],
                      "direct": true, "via_image_digest": null }
                ]})
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({ "realm": "dev-k3s", "services": services }))
            .unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn empty_cluster_inventory_rejected(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let uri = "/api/v1/ingest/cluster";
        let (st, _) = call(&app, &key, "POST", uri, cluster_body(&["web"])).await;
        assert_eq!(st, StatusCode::OK);
        let (st, body) = call(&app, &key, "POST", uri, cluster_body(&[])).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("empty cluster inventory"),
            "{body}"
        );
        // Nothing was emptied.
        assert_eq!(
            effective_components(&pool, "dev-k3s").await.unwrap().len(),
            1
        );
        // Asked for explicitly, it empties the realm.
        let uri = "/api/v1/ingest/cluster?allow_empty=true";
        let (st, body) = call(&app, &key, "POST", uri, cluster_body(&[])).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["removed"], 1);
        assert!(effective_components(&pool, "dev-k3s")
            .await
            .unwrap()
            .is_empty());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn cluster_ingest_empties_vanished_services(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let uri = "/api/v1/ingest/cluster";
        let (st, _) = call(&app, &key, "POST", uri, cluster_body(&["web", "worker"])).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            effective_components(&pool, "dev-k3s").await.unwrap().len(),
            2
        );
        // `worker` vanished from the cluster.
        let (st, body) = call(&app, &key, "POST", uri, cluster_body(&["web"])).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["removed"], 1);
        let eff = effective_components(&pool, "dev-k3s").await.unwrap();
        assert_eq!(eff.len(), 1);
        assert_eq!(eff[0].service, "web");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn image_scan_failure_is_recorded(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let digest = format!("sha256:{}", "c".repeat(64));
        let uri = format!("/api/v1/images/{digest}/failed");
        let body = br#"{"error":"syft exited with 1: pull denied"}"#.to_vec();
        let (st, _) = call(&app, &key, "POST", &uri, body.clone()).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call(&app, &key, "POST", &uri, body.clone()).await;
        assert_eq!(st, StatusCode::OK);
        let (attempts, error): (i32, String) = sqlx::query_as(
            "SELECT attempts, last_error FROM image_scan_attempts WHERE digest = $1",
        )
        .bind(&digest)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, 2);
        assert!(error.contains("pull denied"));

        let (st, _) = call(
            &app,
            &key,
            "POST",
            "/api/v1/images/nope/failed",
            body.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let read = create_key(&pool, &[], "viewer", Scope::Read).await.unwrap();
        let (st, _) = call(&app, &read, "POST", &uri, body).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn image_sbom_stored_and_pending_listed(pool: PgPool) {
        let (app, key, pool) = setup(pool).await;
        let digest = format!("sha256:{}", "a".repeat(64));
        // A cluster item references the image, so it is pending.
        let purl = "pkg:oci/app@sha256%3Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa?repository_url=reg.example/app";
        let cluster = serde_json::to_vec(&serde_json::json!({
            "realm": "dev-k3s",
            "services": [{ "name": "web", "items": [
                { "purl": purl, "cpes": [], "direct": true, "via_image_digest": digest }
            ]}]
        }))
        .unwrap();
        call(&app, &key, "POST", "/api/v1/ingest/cluster", cluster).await;
        let (st, pending) = call(&app, &key, "GET", "/api/v1/images/pending", vec![]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pending[0]["digest"], digest.as_str());
        assert!(pending[0]["image_ref"].as_str().unwrap().ends_with(&digest));

        let uri = format!("/api/v1/ingest/image/{digest}?image_ref=reg.example/app");
        let (st, _) = call(&app, &key, "POST", &uri, GOOD.as_bytes().to_vec()).await;
        assert_eq!(st, StatusCode::OK);
        let n: i64 = sqlx::query_scalar("select count(*) from image_components where digest = $1")
            .bind(&digest)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(n > 0);
        let (_, pending) = call(&app, &key, "GET", "/api/v1/images/pending", vec![]).await;
        assert_eq!(pending.as_array().unwrap().len(), 0);

        let (st, _) = call(
            &app,
            &key,
            "POST",
            "/api/v1/ingest/image/not-a-digest?image_ref=x",
            GOOD.as_bytes().to_vec(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    /// Cluster components per service of realm dev-k3s, by name.
    async fn cluster_services(pool: &PgPool) -> Vec<(String, i64)> {
        sqlx::query_as(
            "SELECT s.name, count(sc.component_id) FROM services s \
             LEFT JOIN service_components sc ON sc.service_id = s.id AND sc.source = 'cluster' \
             WHERE s.realm = 'dev-k3s' GROUP BY s.name ORDER BY s.name",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    fn inv(origin: Option<&str>, services: &[(&str, &str)]) -> ClusterInventory {
        ClusterInventory {
            realm: "dev-k3s".to_string(),
            origin: origin.map(str::to_string),
            services: services
                .iter()
                .map(|(name, purl)| ClusterService {
                    name: name.to_string(),
                    items: vec![ClusterItem {
                        purl: purl.to_string(),
                        cpes: vec![],
                        direct: false,
                        via_image_digest: None,
                    }],
                })
                .collect(),
        }
    }

    /// A cluster and Docker hosts share a realm: each ingest empties only
    /// the services of its own origin.
    #[sqlx::test(migrations = "./migrations")]
    async fn ingests_of_different_origins_leave_each_other_alone(pool: PgPool) {
        let (_, _, pool, st) = setup_with_state(pool).await;
        let k8s = |s| inv(None, s);
        let vm1 = |s| inv(Some("docker:vm1"), s);
        ingest_cluster_inner(&st, &k8s(&[("api", "pkg:generic/a@1")]), false)
            .await
            .unwrap();
        ingest_cluster_inner(&st, &vm1(&[("vm1/web", "pkg:generic/b@1")]), false)
            .await
            .unwrap();
        ingest_cluster_inner(
            &st,
            &inv(Some("docker:vm2"), &[("vm2/db", "pkg:generic/c@1")]),
            false,
        )
        .await
        .unwrap();
        // vm1 now runs nothing: only vm1's service empties.
        ingest_cluster_inner(&st, &vm1(&[]), true).await.unwrap();
        assert_eq!(
            cluster_services(&pool).await,
            [
                ("api".into(), 1),
                ("vm1/web".into(), 0),
                ("vm2/db".into(), 1)
            ]
        );
        // The cluster reports a new service: Docker services are kept.
        ingest_cluster_inner(&st, &k8s(&[("api2", "pkg:generic/d@1")]), false)
            .await
            .unwrap();
        assert_eq!(
            cluster_services(&pool).await,
            [
                ("api".into(), 0),
                ("api2".into(), 1),
                ("vm1/web".into(), 0),
                ("vm2/db".into(), 1)
            ]
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn origin_must_be_a_docker_host(pool: PgPool) {
        let (_, _, _, st) = setup_with_state(pool).await;
        for bad in [
            "k8s:x",
            "docker:a\nb",
            "docker:",
            "docker: ",
            "docker:a/b",
            "",
        ] {
            let err =
                ingest_cluster_inner(&st, &inv(Some(bad), &[("x", "pkg:generic/a@1")]), false)
                    .await
                    .unwrap_err();
            assert!(matches!(err, ApiError::BadRequest(_)), "{bad}: {err:?}");
        }
    }

    /// A name another origin still holds is skipped, not taken over: the
    /// cluster's `api` keeps its components when a Docker host reports `api`.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_name_another_origin_holds_is_skipped(pool: PgPool) {
        let (_, _, pool, st) = setup_with_state(pool).await;
        ingest_cluster_inner(&st, &inv(None, &[("api", "pkg:generic/a@1")]), false)
            .await
            .unwrap();
        let out = ingest_cluster_inner(
            &st,
            &inv(
                Some("docker:E"),
                &[("api", "pkg:generic/x@9"), ("vm/web", "pkg:generic/b@1")],
            ),
            false,
        )
        .await
        .unwrap();
        assert_eq!((out.services, out.skipped), (1, 1));
        let api: Vec<String> = sqlx::query_scalar(
            "SELECT c.purl FROM services s JOIN service_components sc ON sc.service_id = s.id \
             JOIN components c ON c.id = sc.component_id WHERE s.name = 'api'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(api, ["pkg:generic/a@1"]);
        let origin: String = sqlx::query_scalar("SELECT origin FROM services WHERE name = 'api'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(origin, "");
    }
}
