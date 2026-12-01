//! `heimdall scan`: the gate without a server. A CI job checks an SBOM
//! against OSV and a license policy, and fails the build on its own. When
//! OSV is down, the cache answers if it holds everything the scan needs,
//! else the GitHub Advisory Database.
//!
//! What a server adds (stored NVD severities, oaths, inventory) is absent;
//! an ignore file in `.trivyignore` form takes the place of oaths.
//!
//! - `cache`: OSV answers kept between CI runs.
//! - `debian`: Debian advisories split into their CVEs.
//! - `ignore`: the ignore file.
//! - `output`: SARIF and the Markdown job summary.
//! - `records`: where advisory records are read from.
//! - `run`: one CLI run (syft, the check, the output files).

mod cache;
mod debian;
mod ignore;
pub mod output;
mod records;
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

use super::lookup::{checkable, ghsa_hits, osv_hits, Checked, Hit};
use super::{GateClients, Verdict};
use crate::ingest::sbom::ParsedSbom;
use crate::license::{LicensePolicy, LicenseViolation};
use crate::model::Severity;
use crate::purl::OsvPackage;
use crate::vuln::osv::OsvHit;
use records::{blocking, Records, OFFLINE_AGE};

pub const SCAN_OSV_BUDGET: Duration = Duration::from_secs(120);
pub const SCAN_TOTAL_BUDGET: Duration = Duration::from_secs(300);

/// What answered for the packages. In the JSON report it is `source`, plus
/// `cached_at` for the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "source", rename_all = "lowercase")]
pub enum ScanSource {
    Osv,
    /// OSV was down; the cache's answers were used, the oldest package
    /// answer given by OSV at `cached_at`.
    Cache {
        cached_at: DateTime<Utc>,
    },
    Ghsa,
}

impl ScanSource {
    /// What the packages were checked against, for reports.
    pub fn describe(&self) -> String {
        match self {
            ScanSource::Osv => "OSV".to_string(),
            ScanSource::Cache { cached_at } => format!(
                "OSV's answers cached on {}, as OSV was down",
                cached_at.format("%Y-%m-%d %H:%M UTC")
            ),
            ScanSource::Ghsa => "the GitHub Advisory Database".to_string(),
        }
    }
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
    #[serde(flatten)]
    pub source: ScanSource,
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
    let deadline = Instant::now() + clients.total_budget;
    let purls: Vec<String> = sbom.components.iter().map(|c| c.purl.clone()).collect();
    let checked = checkable(&purls);
    let pkgs: Vec<OsvPackage> = checked.iter().map(|c| c.pkg.clone()).collect();

    let batch = tokio::time::timeout(clients.osv_budget, clients.osv.query_batch(&pkgs)).await;
    let (source, hits, unverified) = match batch {
        Ok(Ok(all)) => {
            let from = Records::Live {
                osv: &clients.osv,
                cache,
                deadline,
            };
            let (hits, unverified, records) = hits_from(&from, &checked, &all, now).await;
            if let Some(c) = cache.cloned() {
                let done: Vec<(OsvPackage, Vec<OsvHit>)> = pkgs
                    .into_iter()
                    .zip(all)
                    .filter(|(_, vulns)| complete(vulns, &records))
                    .collect();
                blocking(move || c.put_packages(done.iter().map(|(p, v)| (p, v.as_slice())), now))
                    .await;
            }
            (ScanSource::Osv, hits, unverified)
        }
        failed => {
            let why = match failed {
                Ok(Err(e)) => format!("failed ({e:#})"),
                _ => "timed out".to_string(),
            };
            match offline(cache, &checked, &pkgs, now).await {
                Some((hits, unverified, cached_at)) => {
                    eprintln!(
                        "heimdall scan: osv {why}; using its answers cached since {cached_at}"
                    );
                    (ScanSource::Cache { cached_at }, hits, unverified)
                }
                None => {
                    eprintln!("heimdall scan: osv {why}; falling back to the github advisory db");
                    let left = deadline.saturating_duration_since(Instant::now());
                    let (hits, unverified) =
                        ghsa_hits(None, clients.ghsa.as_ref(), &checked, left).await?;
                    (ScanSource::Ghsa, hits, unverified)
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
        components: sbom.components.len(),
        checked: checked.len().saturating_sub(unverified.len()),
        findings,
        licenses,
        unverified,
    })
}

/// Hits from OSV's answers `all`, with the records `from` has, each Debian
/// advisory split into its CVEs. Returns the hits, the unverified purls,
/// and the records read.
async fn hits_from(
    from: &Records<'_>,
    checked: &[Checked],
    all: &[Vec<OsvHit>],
    now: DateTime<Utc>,
) -> (Vec<Hit>, Vec<String>, HashMap<String, Value>) {
    let mut wanted: Vec<(String, Option<DateTime<Utc>>)> = Vec::new();
    for v in all.iter().flatten() {
        if !wanted.iter().any(|(id, _)| *id == v.id) {
            wanted.push((v.id.clone(), Some(v.modified)));
        }
    }
    let mut records = from.get(wanted, now).await;
    let (hits, mut unverified) = osv_hits(&HashMap::new(), &records, checked, all);
    let cves = debian::wanted(&hits, &records)
        .into_iter()
        .filter(|id| !records.contains_key(id))
        .map(|id| (id, None))
        .collect();
    records.extend(from.get(cves, now).await);
    let (hits, unrated) = debian::split(hits, &records);
    for purl in unrated {
        if !unverified.contains(&purl) {
            unverified.push(purl);
        }
    }
    (hits, unverified, records)
}

/// True when `records` has every record a package's answer `vulns` needs:
/// each advisory's, and each Debian CVE record those list.
fn complete(vulns: &[OsvHit], records: &HashMap<String, Value>) -> bool {
    vulns.iter().all(|v| {
        records
            .get(&v.id)
            .is_some_and(|r| debian::cve_records(r).all(|id| records.contains_key(id)))
    })
}

/// The scan from the cache alone, and when OSV gave the oldest package
/// answer used;
/// None unless the cache holds a recent answer for every package and every
/// record those answers need.
async fn offline(
    cache: Option<&OsvCache>,
    checked: &[Checked],
    pkgs: &[OsvPackage],
    now: DateTime<Utc>,
) -> Option<(Vec<Hit>, Vec<String>, DateTime<Utc>)> {
    let c = cache?;
    let (all, oldest) = {
        let (c, pkgs) = (c.clone(), pkgs.to_vec());
        blocking(move || c.packages(&pkgs, now, OFFLINE_AGE)).await?
    };
    let (hits, unverified, records) = hits_from(&Records::Offline(c), checked, &all, now).await;
    all.iter()
        .all(|vulns| complete(vulns, &records))
        .then_some((hits, unverified, oldest))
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
mod tests;
