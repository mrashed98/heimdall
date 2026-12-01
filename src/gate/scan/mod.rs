//! `heimdall scan`: the gate without a server. A CI job checks an SBOM
//! against OSV (the GitHub Advisory Database when OSV is down) and a license
//! policy, and fails the build on its own.
//!
//! What a server adds (stored NVD severities, oaths, inventory) is absent;
//! an ignore file in `.trivyignore` form takes the place of oaths.
//!
//! - `cache`: OSV answers kept between CI runs.
//! - `ignore`: the ignore file.
//! - `output`: SARIF and the Markdown job summary.
//! - `run`: one CLI run (syft, the check, the output files).

pub mod cache;
mod ignore;
pub mod output;
mod run;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;

pub use cache::OsvCache;
pub use ignore::IgnoreList;
pub use run::{run, ScanRun};

use super::lookup::{checkable, fetch_records, ghsa_hits, osv_hits, Hit};
use super::{GateClients, Verdict};
use crate::ingest::sbom::ParsedSbom;
use crate::license::{LicensePolicy, LicenseViolation};
use crate::model::Severity;
use crate::purl::OsvPackage;
use crate::vuln::osv::OsvHit;
use crate::vuln::severity;

pub const SCAN_OSV_BUDGET: Duration = Duration::from_secs(120);
pub const SCAN_TOTAL_BUDGET: Duration = Duration::from_secs(300);

/// When OSV is down, cached answers this recent are used instead.
pub const CACHE_FALLBACK_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
/// A cached record whose current `modified` OSV did not report (a Debian
/// CVE record read through a DSA) is used for this long.
pub const CACHE_UNDATED_AGE: Duration = Duration::from_secs(24 * 3600);

/// What answered for the packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanSource {
    Osv,
    /// OSV was down; its answers from the cache were used.
    Cache,
    Ghsa,
}

/// syft source schemes: a target that starts with one is passed as is.
const SYFT_SCHEMES: [&str; 10] = [
    "dir",
    "file",
    "docker",
    "podman",
    "containerd",
    "registry",
    "oci-archive",
    "oci-dir",
    "docker-archive",
    "singularity",
];

/// What a scan reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanTarget {
    /// A directory, relative to the working directory when it is inside it.
    Dir(PathBuf),
    /// An image: syft reads it from the local Docker daemon, else the registry,
    /// and never from a directory of the same name.
    Image(String),
    /// A syft source with its scheme (`registry:REF`, `oci-archive:FILE`).
    Source(String),
    /// A CycloneDX JSON SBOM; syft does not run.
    Sbom(PathBuf),
}

impl ScanTarget {
    /// `dir:PATH`, a path starting with `/` or `.`, a syft `scheme:` source,
    /// else an image reference.
    pub fn parse(target: &str, cwd: &Path) -> ScanTarget {
        if let Some(dir) = target.strip_prefix("dir:") {
            return ScanTarget::Dir(relative(Path::new(dir), cwd));
        }
        if let Some((scheme, _)) = target.split_once(':') {
            if SYFT_SCHEMES.contains(&scheme) {
                return ScanTarget::Source(target.to_string());
            }
        }
        if target.starts_with('/') || target.starts_with('.') {
            return ScanTarget::Dir(relative(Path::new(target), cwd));
        }
        ScanTarget::Image(target.to_string())
    }

    /// syft's arguments before `-o` (none for an SBOM, which syft never reads).
    pub fn syft_args(&self) -> Vec<String> {
        match self {
            ScanTarget::Dir(d) => vec![format!("dir:{}", d.display())],
            ScanTarget::Image(i) => [i.as_str(), "--from", "docker", "--from", "registry"]
                .map(String::from)
                .to_vec(),
            ScanTarget::Source(s) => vec![s.clone()],
            ScanTarget::Sbom(_) => Vec::new(),
        }
    }

    /// The target as reports name it.
    pub fn label(&self) -> String {
        match self {
            ScanTarget::Dir(d) => format!("dir:{}", d.display()),
            ScanTarget::Image(s) | ScanTarget::Source(s) => s.clone(),
            ScanTarget::Sbom(p) => p.display().to_string(),
        }
    }
}

/// `path` under `cwd` without the `cwd` part, `.` for `cwd` itself; other
/// paths as given, without a leading `./`.
pub fn relative(path: &Path, cwd: &Path) -> PathBuf {
    let rel = match path.strip_prefix(cwd) {
        Ok(r) if path.is_absolute() => r,
        _ => path.strip_prefix(".").unwrap_or(path),
    };
    if rel.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        rel.to_path_buf()
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Lowest severity that fails the build; None reports without failing.
    pub fail_on: Option<Severity>,
    /// Leave out findings with no fixed version to move to.
    pub ignore_unfixed: bool,
    pub ignore: IgnoreList,
    pub licenses: LicensePolicy,
    pub cache: Option<OsvCache>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanFinding {
    pub advisory: String,
    /// The advisory's other names (CVE, GO-, PYSEC-, DSA- ids).
    pub aliases: Vec<String>,
    pub severity: Severity,
    pub purl: String,
    pub fixed: Option<String>,
    /// Listed in the ignore file: reported, never fails the build.
    pub ignored: bool,
    /// Files syft found the package in.
    pub locations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanReport {
    /// What was scanned (`ScanTarget::label`).
    pub target: String,
    /// The scanned directory, for SARIF paths.
    #[serde(skip)]
    pub dir: Option<PathBuf>,
    pub verdict: Verdict,
    pub source: ScanSource,
    /// With `source` cache: when OSV gave the oldest answer used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_at: Option<DateTime<Utc>>,
    /// Components in the SBOM (with a purl).
    pub components: usize,
    /// Components an advisory database answered for.
    pub checked: usize,
    pub findings: Vec<ScanFinding>,
    pub licenses: Vec<LicenseViolation>,
    /// Purls nothing could vouch for: OSV failed for them (or a record of
    /// theirs could not be read in time) and the fallback did not cover them.
    pub unverified: Vec<String>,
}

/// Check every component of `sbom` and decide.
pub async fn scan(
    clients: &GateClients,
    target: &ScanTarget,
    sbom: &ParsedSbom,
    opts: &ScanOptions,
    now: DateTime<Utc>,
) -> anyhow::Result<ScanReport> {
    let today = now.date_naive();
    let cache = opts.cache.as_ref();
    let started = Instant::now();
    let purls: Vec<String> = sbom.components.iter().map(|c| c.purl.clone()).collect();
    let checked = checkable(&purls);
    let pkgs: Vec<OsvPackage> = checked.iter().map(|c| c.pkg.clone()).collect();

    let batch = tokio::time::timeout(clients.osv_budget, clients.osv.query_batch(&pkgs)).await;
    let left = || clients.total_budget.saturating_sub(started.elapsed());
    let (source, cached_at, hits, unverified) = match batch {
        Ok(Ok(all)) => {
            if let Some(c) = cache {
                for (pkg, vulns) in pkgs.iter().zip(&all) {
                    c.put_package(pkg, vulns, now);
                }
            }
            let known = cached_records(cache, &all);
            let (hits, unverified, records) = osv_hits(
                &HashMap::new(),
                &known,
                &clients.osv,
                &checked,
                &all,
                left(),
            )
            .await;
            store_new(cache, &records, &known, now);
            let debian = DebianRecords {
                cache,
                now,
                max_age: CACHE_UNDATED_AGE,
            };
            let hits = split_debian(clients, &debian, hits, &records, left()).await;
            (ScanSource::Osv, None, hits, unverified)
        }
        failed => {
            let why = match failed {
                Ok(Err(e)) => format!("failed ({e:#})"),
                _ => "timed out".to_string(),
            };
            match cache.and_then(|c| cached_answers(c, &pkgs, now)) {
                Some((all, oldest)) => {
                    eprintln!("heimdall scan: osv {why}; using its answers cached since {oldest}");
                    // OSV is down: nothing is fetched, a record missing from
                    // the cache leaves its package unverified.
                    let known = cached_records(cache, &all);
                    let (hits, unverified, records) = osv_hits(
                        &HashMap::new(),
                        &known,
                        &clients.osv,
                        &checked,
                        &all,
                        Duration::ZERO,
                    )
                    .await;
                    let debian = DebianRecords {
                        cache,
                        now,
                        max_age: cache::KEEP,
                    };
                    let hits = split_debian(clients, &debian, hits, &records, Duration::ZERO).await;
                    (ScanSource::Cache, Some(oldest), hits, unverified)
                }
                None => {
                    eprintln!("heimdall scan: osv {why}; falling back to the github advisory db");
                    let (hits, unverified) =
                        ghsa_hits(None, clients.ghsa.as_ref(), &checked, left()).await?;
                    (ScanSource::Ghsa, None, hits, unverified)
                }
            }
        }
    };

    let locations: HashMap<&str, &[String]> = sbom
        .components
        .iter()
        .map(|c| (c.purl.as_str(), c.locations.as_slice()))
        .collect();
    let all: Vec<ScanFinding> = hits
        .into_iter()
        .map(|h| ScanFinding {
            ignored: h.oath_ids.iter().any(|id| opts.ignore.covers(id, today)),
            locations: locations
                .get(h.purl.as_str())
                .map(|l| l.to_vec())
                .unwrap_or_default(),
            aliases: h
                .oath_ids
                .iter()
                .filter(|id| **id != h.advisory)
                .cloned()
                .collect(),
            advisory: h.advisory,
            severity: h.severity,
            purl: h.purl,
            fixed: h.fixed,
        })
        .collect();
    // Judged before --ignore-unfixed: a finding left out for having no fix
    // (often because its record could not be read) was not ignored.
    let still_unverified = still_unverified(&unverified, &all);
    let mut findings: Vec<ScanFinding> = all
        .into_iter()
        .filter(|f| !(opts.ignore_unfixed && f.fixed.is_none()))
        .collect();
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.advisory.cmp(&b.advisory))
            .then_with(|| a.purl.cmp(&b.purl))
    });
    let licenses = opts.licenses.violations(&sbom.components);

    Ok(ScanReport {
        target: target.label(),
        dir: match target {
            ScanTarget::Dir(d) => Some(d.clone()),
            _ => None,
        },
        verdict: verdict(&findings, &licenses, &still_unverified, opts.fail_on),
        source,
        cached_at,
        components: sbom.components.len(),
        checked: checked.len().saturating_sub(unverified.len()),
        findings,
        licenses,
        unverified,
    })
}

/// Cached answers for every package, and when the oldest was given; None
/// unless the cache has a recent answer for each one.
fn cached_answers(
    cache: &OsvCache,
    pkgs: &[OsvPackage],
    now: DateTime<Utc>,
) -> Option<(Vec<Vec<OsvHit>>, DateTime<Utc>)> {
    let mut all = Vec::with_capacity(pkgs.len());
    let mut oldest = now;
    for pkg in pkgs {
        let (vulns, asked_at) = cache.package(pkg, now, CACHE_FALLBACK_AGE)?;
        oldest = oldest.min(asked_at);
        all.push(vulns);
    }
    Some((all, oldest))
}

/// The cached records of the advisories in `all` that are as new as OSV
/// reports them.
fn cached_records(cache: Option<&OsvCache>, all: &[Vec<OsvHit>]) -> HashMap<String, Value> {
    let Some(c) = cache else {
        return HashMap::new();
    };
    all.iter()
        .flatten()
        .filter_map(|h| Some((h.id.clone(), c.record_as_new_as(&h.id, h.modified)?)))
        .collect()
}

/// Cache the records in `records` that did not come from it.
fn store_new(
    cache: Option<&OsvCache>,
    records: &HashMap<String, Value>,
    known: &HashMap<String, Value>,
    now: DateTime<Utc>,
) {
    if let Some(c) = cache {
        for (id, rec) in records.iter().filter(|(id, _)| !known.contains_key(*id)) {
            c.put_record(id, rec, now);
        }
    }
}

/// Where `split_debian` may find DEBIAN-CVE records before asking OSV.
struct DebianRecords<'a> {
    cache: Option<&'a OsvCache>,
    now: DateTime<Utc>,
    /// How old a cached one may be.
    max_age: Duration,
}

/// OSV's Debian advisories (DSA-, DLA-) carry no severity, and one of them
/// often fixes several CVEs. The `DEBIAN-CVE-` record of each CVE its
/// `upstream` lists has that CVE's severity. So a scan reports a Debian
/// advisory as one finding per CVE, named by the CVE, rated by its record,
/// with the advisory's fix; ignoring one CVE then leaves the others. For
/// newer releases OSV also reports the `DEBIAN-CVE-` record itself; it joins
/// the finding for its CVE, so each CVE is reported once. An advisory that
/// lists no `DEBIAN-CVE-` record stays as it is, and a CVE whose record
/// cannot be read in time is unknown.
async fn split_debian(
    clients: &GateClients,
    from: &DebianRecords<'_>,
    hits: Vec<Hit>,
    records: &HashMap<String, Value>,
    budget: Duration,
) -> Vec<Hit> {
    let debian_cves = |h: &Hit| -> Vec<String> {
        records
            .get(&h.advisory)
            .and_then(|r| r["upstream"].as_array())
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|id| id.starts_with("DEBIAN-CVE-"))
            .map(String::from)
            .collect()
    };
    let mut wanted: Vec<String> = Vec::new();
    for id in hits.iter().flat_map(debian_cves) {
        if !wanted.contains(&id) {
            wanted.push(id);
        }
    }
    let mut rated: HashMap<String, Value> = HashMap::new();
    let mut to_fetch = Vec::new();
    for id in wanted {
        let have = records.get(&id).cloned().or_else(|| {
            from.cache
                .and_then(|c| c.record_fetched_since(&id, from.now, from.max_age))
        });
        match have {
            Some(rec) => {
                rated.insert(id, rec);
            }
            None => to_fetch.push(id),
        }
    }
    if !to_fetch.is_empty() {
        let fetched = fetch_records(&clients.osv, to_fetch, budget).await;
        if let Some(c) = from.cache {
            for (id, rec) in &fetched {
                c.put_record(id, rec, from.now);
            }
        }
        rated.extend(fetched);
    }

    let mut out: Vec<Hit> = Vec::new();
    for h in hits {
        if h.advisory.starts_with("DEBIAN-CVE-") {
            let debian_id = h.advisory.clone();
            let names: Vec<String> = h.oath_ids.clone();
            add_cve(&mut out, &h, debian_id, h.severity, &names);
            continue;
        }
        let ids = debian_cves(&h);
        if ids.is_empty() {
            out.push(h);
            continue;
        }
        for debian_id in ids {
            let sev = rated
                .get(&debian_id)
                .map(severity::normalize)
                .unwrap_or(Severity::Unknown);
            add_cve(
                &mut out,
                &h,
                debian_id,
                sev,
                std::slice::from_ref(&h.advisory),
            );
        }
    }
    out
}

/// Add `debian_id`'s CVE on `h`'s package to `out`, or merge it into the
/// finding already there: the higher rating, a fix if it had none, and
/// `also` (the DSA/DLA that fixes it, or the record's own aliases) among its
/// names.
fn add_cve(out: &mut Vec<Hit>, h: &Hit, debian_id: String, sev: Severity, also: &[String]) {
    let cve = debian_id.trim_start_matches("DEBIAN-").to_string();
    let mut names: Vec<String> = vec![debian_id];
    for n in also {
        if !names.contains(n) && *n != cve {
            names.push(n.clone());
        }
    }
    match out
        .iter_mut()
        .find(|o| o.purl == h.purl && o.advisory == cve)
    {
        Some(o) => {
            o.severity = rated_max(o.severity, sev);
            if o.fixed.is_none() {
                o.fixed = h.fixed.clone();
            }
            for name in names {
                if !o.oath_ids.contains(&name) {
                    o.oath_ids.push(name);
                }
            }
        }
        None => out.push(Hit {
            advisory: cve.clone(),
            severity: sev,
            purl: h.purl.clone(),
            name_key: h.name_key.clone(),
            fixed: h.fixed.clone(),
            oath_ids: std::iter::once(cve).chain(names).collect(),
        }),
    }
}

/// The higher of two severities, where unknown means "not rated" and gives
/// way to any rating (`Severity`'s order puts unknown above low).
fn rated_max(a: Severity, b: Severity) -> Severity {
    match (a, b) {
        (Severity::Unknown, x) | (x, Severity::Unknown) => x,
        (a, b) => a.max(b),
    }
}

/// The unverified purls that could still fail the build: a purl whose
/// findings are all ignored is left out, since what could not be read about
/// it was ignored anyway. A purl with no finding (OSV did not answer) stays.
fn still_unverified(unverified: &[String], findings: &[ScanFinding]) -> Vec<String> {
    unverified
        .iter()
        .filter(|p| {
            let mine: Vec<&ScanFinding> = findings.iter().filter(|f| f.purl == **p).collect();
            mine.is_empty() || mine.iter().any(|f| !f.ignored)
        })
        .cloned()
        .collect()
}

/// `fail` on a license violation or an unignored finding at or above
/// `fail_on`; else `unverified` when something could not be checked and a
/// finding could have failed the build; else `pass`.
pub fn verdict(
    findings: &[ScanFinding],
    licenses: &[LicenseViolation],
    unverified: &[String],
    fail_on: Option<Severity>,
) -> Verdict {
    let failing =
        fail_on.is_some_and(|min| findings.iter().any(|f| !f.ignored && f.severity >= min));
    if failing || !licenses.is_empty() {
        Verdict::Fail
    } else if fail_on.is_some() && !unverified.is_empty() {
        Verdict::Unverified
    } else {
        Verdict::Pass
    }
}

/// `--fail-on`: a severity, or `none` to report without failing on
/// findings. A newtype because clap reads `Option<_>` as "flag may be absent".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailOn(pub Option<Severity>);

pub fn parse_fail_on(s: &str) -> Result<FailOn, String> {
    if s.eq_ignore_ascii_case("none") {
        return Ok(FailOn(None));
    }
    super::parse_severity(s)
        .map(|sev| FailOn(Some(sev)))
        .map_err(|e| format!("{e}, or none"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::license::LicenseReason;
    use crate::vuln::osv::OsvClient;

    const ADV: &str = "GHSA-h1gh-h1gh-h1gh";
    const NPM: &str = "pkg:npm/widget@1.2.0";
    const DEB: &str = "pkg:deb/debian/openssl@1.1.1d-0+deb10u3?distro=debian-10.6";

    fn day(s: &str) -> DateTime<Utc> {
        format!("{s}T00:00:00Z").parse().unwrap()
    }

    fn dot() -> ScanTarget {
        ScanTarget::Dir(".".into())
    }

    fn clients(osv: &MockServer) -> GateClients {
        GateClients {
            osv: OsvClient {
                base: Url::parse(&osv.uri()).unwrap(),
                http: reqwest::Client::new(),
            },
            ghsa: None,
            osv_budget: SCAN_OSV_BUDGET,
            total_budget: SCAN_TOTAL_BUDGET,
        }
    }

    /// One critical advisory for widget, also known as CVE-2026-1, fixed in
    /// 1.9.1 when `fixed`.
    async fn osv_with_critical(fixed: bool) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"vulns": [{"id": ADV, "modified": "2026-05-01T00:00:00Z"}]}]
            })))
            .mount(&server)
            .await;
        let mut events = vec![json!({"introduced": "0"})];
        if fixed {
            events.push(json!({"fixed": "1.9.1"}));
        }
        Mock::given(method("GET"))
            .and(path(format!("/v1/vulns/{ADV}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": ADV, "modified": "2026-05-01T00:00:00Z",
                "aliases": ["CVE-2026-1"],
                "database_specific": {"severity": "CRITICAL"},
                "affected": [{
                    "package": {"ecosystem": "npm", "name": "widget"},
                    "ranges": [{"type": "SEMVER", "events": events}]
                }]
            })))
            .mount(&server)
            .await;
        server
    }

    /// widget 1.2.0, GPL-3.0-only, found in /package-lock.json.
    fn sbom() -> ParsedSbom {
        let doc = json!({
            "bomFormat": "CycloneDX",
            "components": [{
                "purl": NPM,
                "licenses": [{"license": {"id": "GPL-3.0-only"}}],
                "properties": [{"name": "syft:location:0:path", "value": "/package-lock.json"}]
            }]
        });
        crate::ingest::sbom::parse(doc.to_string().as_bytes()).unwrap()
    }

    fn opts(fail_on: Option<Severity>) -> ScanOptions {
        ScanOptions {
            fail_on,
            ..ScanOptions::default()
        }
    }

    fn ignore(text: &str) -> IgnoreList {
        IgnoreList::parse(text).0
    }

    async fn run(osv: &MockServer, o: &ScanOptions) -> ScanReport {
        scan(&clients(osv), &dot(), &sbom(), o, day("2026-11-30"))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn critical_finding_fails_without_a_server() {
        let osv = osv_with_critical(true).await;
        let r = run(&osv, &opts(Some(Severity::High))).await;
        assert_eq!(r.verdict, Verdict::Fail);
        assert_eq!(r.source, ScanSource::Osv);
        assert_eq!(r.checked, 1);
        assert_eq!(
            r.findings,
            vec![ScanFinding {
                advisory: ADV.into(),
                aliases: vec!["CVE-2026-1".into()],
                severity: Severity::Critical,
                purl: NPM.into(),
                fixed: Some("1.9.1".into()),
                ignored: false,
                locations: vec!["/package-lock.json".into()],
            }]
        );
    }

    #[tokio::test]
    async fn fail_on_none_reports_without_failing() {
        let osv = osv_with_critical(true).await;
        let r = run(&osv, &opts(None)).await;
        assert_eq!(r.verdict, Verdict::Pass);
        assert_eq!(r.findings.len(), 1);
    }

    #[tokio::test]
    async fn ignore_file_matches_an_alias_until_it_expires() {
        let osv = osv_with_critical(true).await;
        let mut o = opts(Some(Severity::High));
        o.ignore = ignore("# accepted\nCVE-2026-1 exp:2026-12-31\n");
        let r = run(&osv, &o).await;
        assert_eq!(r.verdict, Verdict::Pass);
        assert!(r.findings[0].ignored);

        o.ignore = ignore("CVE-2026-1 exp:2026-11-30\n");
        let r = run(&osv, &o).await;
        assert_eq!(r.verdict, Verdict::Fail, "expired on the day it names");
    }

    #[tokio::test]
    async fn ignore_unfixed_drops_findings_without_a_fix() {
        let osv = osv_with_critical(false).await;
        let mut o = opts(Some(Severity::High));
        assert_eq!(run(&osv, &o).await.verdict, Verdict::Fail);
        o.ignore_unfixed = true;
        let r = run(&osv, &o).await;
        assert_eq!(r.verdict, Verdict::Pass);
        assert!(r.findings.is_empty());
    }

    #[tokio::test]
    async fn denied_license_fails_even_with_fail_on_none() {
        let osv = osv_with_critical(true).await;
        let mut o = opts(None);
        o.licenses.deny = vec!["GPL-*".into()];
        let r = run(&osv, &o).await;
        assert_eq!(r.verdict, Verdict::Fail);
        assert_eq!(
            r.licenses,
            vec![LicenseViolation {
                purl: NPM.into(),
                licenses: vec!["GPL-3.0-only".into()],
                reason: LicenseReason::Denied,
                locations: vec!["/package-lock.json".into()],
            }]
        );
    }

    #[tokio::test]
    async fn osv_down_without_ghsa_is_unverified_only_when_findings_could_fail() {
        let osv = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&osv)
            .await;
        let mut c = clients(&osv);
        c.osv_budget = Duration::from_secs(2);
        let at = day("2026-11-30");
        let r = scan(&c, &dot(), &sbom(), &opts(Some(Severity::High)), at)
            .await
            .unwrap();
        assert_eq!(r.verdict, Verdict::Unverified);
        assert_eq!(r.unverified, vec![NPM.to_string()]);
        assert_eq!(r.checked, 0);
        let r = scan(&c, &dot(), &sbom(), &opts(None), at).await.unwrap();
        assert_eq!(r.verdict, Verdict::Pass);
    }

    /// openssl on Debian 10 has DSA-1-1 (no severity) fixing CVE-2026-7
    /// (critical) and CVE-2026-8 (high), and DLA-2-1 fixing CVE-2026-8 again.
    async fn osv_with_debian_advisories() -> MockServer {
        let server = MockServer::start().await;
        let modified = "2026-05-01T00:00:00Z";
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"vulns": [
                    {"id": "DSA-1-1", "modified": modified},
                    {"id": "DLA-2-1", "modified": modified},
                ]}]
            })))
            .mount(&server)
            .await;
        let debian = |id: &str, upstream: Value| {
            json!({
                "id": id, "modified": modified, "upstream": upstream,
                "affected": [{"package": {"ecosystem": "Debian:10", "name": "openssl"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.1n-0+deb10u1"}]}]}]
            })
        };
        let cve = |id: &str, vector: &str| {
            json!({"id": id, "modified": modified,
                   "severity": [{"type": "CVSS_V3", "score": vector}]})
        };
        let records = [
            debian(
                "DSA-1-1",
                json!([
                    "CVE-2026-7",
                    "DEBIAN-CVE-2026-7",
                    "CVE-2026-8",
                    "DEBIAN-CVE-2026-8"
                ]),
            ),
            debian("DLA-2-1", json!(["CVE-2026-8", "DEBIAN-CVE-2026-8"])),
            cve(
                "DEBIAN-CVE-2026-7",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ),
            cve(
                "DEBIAN-CVE-2026-8",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H",
            ),
        ];
        for rec in records {
            Mock::given(method("GET"))
                .and(path(format!("/v1/vulns/{}", rec["id"].as_str().unwrap())))
                .respond_with(ResponseTemplate::new(200).set_body_json(rec))
                .mount(&server)
                .await;
        }
        server
    }

    async fn debian_scan(o: &ScanOptions) -> ScanReport {
        let osv = osv_with_debian_advisories().await;
        let doc = json!({"bomFormat": "CycloneDX", "components": [{"purl": DEB}]});
        let sbom = crate::ingest::sbom::parse(doc.to_string().as_bytes()).unwrap();
        let target = ScanTarget::Image("debian:10".into());
        scan(&clients(&osv), &target, &sbom, o, day("2026-11-30"))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn debian_advisories_become_one_finding_per_cve() {
        let r = debian_scan(&opts(Some(Severity::Critical))).await;
        let got: Vec<(&str, Severity, Vec<&str>)> = r
            .findings
            .iter()
            .map(|f| {
                let aliases = f.aliases.iter().map(String::as_str).collect();
                (f.advisory.as_str(), f.severity, aliases)
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "CVE-2026-7",
                    Severity::Critical,
                    vec!["DEBIAN-CVE-2026-7", "DSA-1-1"]
                ),
                (
                    "CVE-2026-8",
                    Severity::High,
                    vec!["DEBIAN-CVE-2026-8", "DSA-1-1", "DLA-2-1"]
                ),
            ]
        );
        assert_eq!(r.findings[0].fixed.as_deref(), Some("1.1.1n-0+deb10u1"));
        assert_eq!(r.verdict, Verdict::Fail);
    }

    #[tokio::test]
    async fn ignoring_one_cve_of_a_debian_advisory_keeps_the_others() {
        let mut o = opts(Some(Severity::Critical));
        o.ignore = ignore("CVE-2026-8");
        let r = debian_scan(&o).await;
        assert_eq!(
            r.verdict,
            Verdict::Fail,
            "CVE-2026-7 is critical and not ignored"
        );
        o.ignore = ignore("CVE-2026-7");
        assert_eq!(debian_scan(&o).await.verdict, Verdict::Pass);
        // Naming the advisory ignores every CVE it fixes.
        o.ignore = ignore("DSA-1-1");
        assert_eq!(debian_scan(&o).await.verdict, Verdict::Pass);
    }

    /// Debian 12 style: OSV also returns the DEBIAN-CVE record as a hit,
    /// before and after the DSA that fixes it.
    async fn osv_with_debian_cve_hits(cve_first: bool) -> MockServer {
        let server = MockServer::start().await;
        let modified = "2026-05-01T00:00:00Z";
        let mut vulns = vec![
            json!({"id": "DSA-3-1", "modified": modified}),
            json!({"id": "DEBIAN-CVE-2026-9", "modified": modified}),
        ];
        if cve_first {
            vulns.reverse();
        }
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"results": [{"vulns": vulns}]})),
            )
            .mount(&server)
            .await;
        let affected = json!([{"package": {"ecosystem": "Debian:12", "name": "openssl"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]}]}]);
        let records = [
            json!({"id": "DSA-3-1", "modified": modified,
                   "upstream": ["CVE-2026-9", "DEBIAN-CVE-2026-9"], "affected": affected}),
            json!({"id": "DEBIAN-CVE-2026-9", "modified": modified, "affected": affected,
                   "aliases": ["GHSA-dddd-eeee-ffff"],
                   "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H"}]}),
        ];
        for rec in records {
            Mock::given(method("GET"))
                .and(path(format!("/v1/vulns/{}", rec["id"].as_str().unwrap())))
                .respond_with(ResponseTemplate::new(200).set_body_json(rec))
                .mount(&server)
                .await;
        }
        server
    }

    #[tokio::test]
    async fn a_debian_cve_record_hit_joins_its_cve_finding() {
        let doc = json!({"bomFormat": "CycloneDX", "components": [
            {"purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=debian-12"}
        ]});
        let sbom = crate::ingest::sbom::parse(doc.to_string().as_bytes()).unwrap();
        let target = ScanTarget::Image("debian:12".into());
        for cve_first in [false, true] {
            let osv = osv_with_debian_cve_hits(cve_first).await;
            let mut o = opts(Some(Severity::High));
            let r = scan(&clients(&osv), &target, &sbom, &o, day("2026-11-30"))
                .await
                .unwrap();
            let got: Vec<(&str, Severity)> = r
                .findings
                .iter()
                .map(|f| (f.advisory.as_str(), f.severity))
                .collect();
            assert_eq!(
                got,
                vec![("CVE-2026-9", Severity::High)],
                "cve_first={cve_first}"
            );
            assert_eq!(r.findings[0].fixed.as_deref(), Some("3.0.11-1~deb12u2"));
            o.ignore = ignore("CVE-2026-9");
            let r = scan(&clients(&osv), &target, &sbom, &o, day("2026-11-30"))
                .await
                .unwrap();
            assert_eq!(r.verdict, Verdict::Pass, "cve_first={cve_first}");
            // The DEBIAN-CVE record's own aliases name the finding too.
            o.ignore = ignore("GHSA-dddd-eeee-ffff");
            let r = scan(&clients(&osv), &target, &sbom, &o, day("2026-11-30"))
                .await
                .unwrap();
            assert_eq!(r.verdict, Verdict::Pass, "cve_first={cve_first}");
        }
    }

    /// widget has ADV (critical, fixed, also CVE-2026-1) and GHSA-unre,
    /// whose record cannot be read.
    async fn osv_with_an_unreadable_record() -> MockServer {
        let server = osv_with_critical(true).await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"vulns": [
                    {"id": ADV, "modified": "2026-05-01T00:00:00Z"},
                    {"id": "GHSA-unre-unre-unre", "modified": "2026-05-01T00:00:00Z"},
                ]}]
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/GHSA-unre-unre-unre"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn an_unreadable_record_keeps_the_scan_unverified() {
        let osv = osv_with_an_unreadable_record().await;
        let mut o = opts(Some(Severity::High));
        o.ignore = ignore("CVE-2026-1");
        assert_eq!(run(&osv, &o).await.verdict, Verdict::Unverified);
        o.ignore_unfixed = true;
        assert_eq!(run(&osv, &o).await.verdict, Verdict::Unverified);
        // Ignoring the unreadable advisory too: nothing left to verify.
        o.ignore = ignore("CVE-2026-1\nGHSA-unre-unre-unre");
        assert_eq!(run(&osv, &o).await.verdict, Verdict::Pass);
    }

    #[test]
    fn a_purl_whose_findings_are_all_ignored_is_not_unverified() {
        let f = |purl: &str, ignored| ScanFinding {
            advisory: "A".into(),
            aliases: vec![],
            severity: Severity::Unknown,
            purl: purl.into(),
            fixed: None,
            ignored,
            locations: vec![],
        };
        let unverified = vec![
            "pkg:npm/a@1".to_string(),
            "pkg:npm/b@1".into(),
            "pkg:npm/c@1".into(),
        ];
        let findings = [
            f("pkg:npm/a@1", true),
            f("pkg:npm/b@1", true),
            f("pkg:npm/b@1", false),
        ];
        assert_eq!(
            still_unverified(&unverified, &findings),
            vec!["pkg:npm/b@1".to_string(), "pkg:npm/c@1".into()]
        );
    }

    /// OSV answering widget's critical ADV; its record may be read `reads`
    /// times at most (checked when the server is dropped).
    async fn osv_counting_reads(reads: u64) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"vulns": [{"id": ADV, "modified": "2026-05-01T00:00:00Z"}]}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/vulns/{ADV}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": ADV, "modified": "2026-05-01T00:00:00Z",
                "database_specific": {"severity": "CRITICAL"},
                "affected": [{"package": {"ecosystem": "npm", "name": "widget"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.1"}]}]}]
            })))
            .expect(0..=reads)
            .mount(&server)
            .await;
        server
    }

    async fn osv_down() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        server
    }

    fn cached(dir: &std::path::Path, fail_on: Severity) -> ScanOptions {
        ScanOptions {
            cache: Some(OsvCache::open(dir).unwrap()),
            ..opts(Some(fail_on))
        }
    }

    #[tokio::test]
    async fn a_cached_record_is_not_downloaded_again() {
        let dir = tempfile::tempdir().unwrap();
        let o = cached(dir.path(), Severity::High);
        let osv = osv_counting_reads(1).await;
        for _ in 0..2 {
            let r = scan(&clients(&osv), &dot(), &sbom(), &o, day("2026-11-30"))
                .await
                .unwrap();
            assert_eq!(r.source, ScanSource::Osv);
            assert_eq!(r.findings[0].severity, Severity::Critical);
            assert_eq!(r.verdict, Verdict::Fail);
        }
    }

    #[tokio::test]
    async fn osv_down_uses_recent_cached_answers() {
        let dir = tempfile::tempdir().unwrap();
        let o = cached(dir.path(), Severity::High);
        let osv = osv_counting_reads(1).await;
        scan(&clients(&osv), &dot(), &sbom(), &o, day("2026-11-30"))
            .await
            .unwrap();

        let mut c = clients(&osv_down().await);
        c.osv_budget = Duration::from_secs(2);
        let r = scan(&c, &dot(), &sbom(), &o, day("2026-12-03"))
            .await
            .unwrap();
        assert_eq!(r.source, ScanSource::Cache);
        assert_eq!(r.cached_at, Some(day("2026-11-30")));
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.unverified.is_empty());

        // A week later the answers are too old: the GitHub fallback (none
        // here) decides, so nothing is verified.
        let r = scan(&c, &dot(), &sbom(), &o, day("2026-12-08"))
            .await
            .unwrap();
        assert_eq!(r.source, ScanSource::Ghsa);
        assert_eq!(r.verdict, Verdict::Unverified);
    }

    #[tokio::test]
    async fn osv_down_with_a_package_missing_from_the_cache_does_not_use_it() {
        let dir = tempfile::tempdir().unwrap();
        let o = cached(dir.path(), Severity::High);
        let osv = osv_counting_reads(1).await;
        scan(&clients(&osv), &dot(), &sbom(), &o, day("2026-11-30"))
            .await
            .unwrap();
        let doc = json!({"bomFormat": "CycloneDX", "components": [
            {"purl": NPM}, {"purl": "pkg:npm/gadget@2.0.0"}
        ]});
        let two = crate::ingest::sbom::parse(doc.to_string().as_bytes()).unwrap();
        let mut c = clients(&osv_down().await);
        c.osv_budget = Duration::from_secs(2);
        let r = scan(&c, &dot(), &two, &o, day("2026-12-01")).await.unwrap();
        assert_eq!(r.source, ScanSource::Ghsa);
        assert_eq!(r.verdict, Verdict::Unverified);
    }

    #[test]
    fn rated_max_lets_any_rating_replace_unknown() {
        use Severity::*;
        assert_eq!(rated_max(Unknown, Low), Low);
        assert_eq!(rated_max(Low, Unknown), Low);
        assert_eq!(rated_max(Low, High), High);
        assert_eq!(rated_max(Unknown, Unknown), Unknown);
    }

    #[test]
    fn parse_fail_on_accepts_none() {
        assert_eq!(parse_fail_on("none"), Ok(FailOn(None)));
        assert_eq!(parse_fail_on("HIGH"), Ok(FailOn(Some(Severity::High))));
        assert!(parse_fail_on("severe").is_err());
    }

    #[test]
    fn target_is_an_image_unless_it_names_a_directory_or_source() {
        let cwd = Path::new("/work/repo");
        let t = |s: &str| ScanTarget::parse(s, cwd);
        assert_eq!(t("app"), ScanTarget::Image("app".into()));
        assert_eq!(
            t("localhost:5000/app:1"),
            ScanTarget::Image("localhost:5000/app:1".into())
        );
        assert_eq!(t("dir:web"), ScanTarget::Dir("web".into()));
        assert_eq!(t("./web/"), ScanTarget::Dir("web".into()));
        assert_eq!(t("."), ScanTarget::Dir(".".into()));
        assert_eq!(t("/work/repo/svc/api"), ScanTarget::Dir("svc/api".into()));
        assert_eq!(t("dir:/work/repo"), ScanTarget::Dir(".".into()));
        assert_eq!(t("/elsewhere"), ScanTarget::Dir("/elsewhere".into()));
        assert_eq!(
            t("registry:alpine:3.20"),
            ScanTarget::Source("registry:alpine:3.20".into())
        );
        assert_eq!(
            t("app").syft_args(),
            ["app", "--from", "docker", "--from", "registry"]
        );
        assert_eq!(t("dir:web").syft_args(), ["dir:web"]);
    }
}
