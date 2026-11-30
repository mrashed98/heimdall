//! `heimdall scan`: the gate without a server. A CI job checks an SBOM
//! against OSV (the GitHub Advisory Database when OSV is down) and a license
//! policy, and fails the build on its own, so it can stand in for Trivy.
//!
//! What a server adds (stored NVD severities, oaths, inventory) is absent;
//! an ignore file in `.trivyignore` form takes the place of oaths.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use chrono::NaiveDate;
use serde::Serialize;
use serde_json::{json, Value};

use super::lookup::{checkable, fetch_records, ghsa_hits, osv_hits, Hit};
use super::{split_purl, CheckSource, GateClients, Verdict};
use crate::ingest::sbom::ParsedSbom;
use crate::license::{LicensePolicy, LicenseReason, LicenseViolation};
use crate::model::Severity;
use crate::purl::OsvPackage;
use crate::vuln::severity;

/// A CLI scan may take longer than the server's 60 s: an image can list
/// hundreds of packages, and nothing waits on an HTTP answer.
pub const SCAN_OSV_BUDGET: Duration = Duration::from_secs(120);
pub const SCAN_TOTAL_BUDGET: Duration = Duration::from_secs(300);

/// Most rows a job summary lists; GitHub caps a summary at 1 MiB.
const SUMMARY_ROWS: usize = 200;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Lowest severity that fails the build; None reports without failing.
    pub fail_on: Option<Severity>,
    /// Leave out findings with no fixed version to move to.
    pub ignore_unfixed: bool,
    pub ignore: IgnoreList,
    pub licenses: LicensePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanFinding {
    pub advisory: String,
    /// The advisory's other names (CVE, GO-, PYSEC- ids).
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
    /// What was scanned: the syft source or the SBOM path.
    pub target: String,
    pub verdict: Verdict,
    pub source: CheckSource,
    /// Components in the SBOM (with a purl).
    pub components: usize,
    pub findings: Vec<ScanFinding>,
    pub licenses: Vec<LicenseViolation>,
    /// Purls nothing could vouch for (OSV down, GHSA does not cover them).
    pub unverified: Vec<String>,
}

/// Check every component of `sbom` and decide.
pub async fn scan(
    clients: &GateClients,
    target: &str,
    sbom: &ParsedSbom,
    opts: &ScanOptions,
    today: NaiveDate,
) -> anyhow::Result<ScanReport> {
    let started = Instant::now();
    let purls: Vec<String> = sbom.components.iter().map(|c| c.purl.clone()).collect();
    let checked = checkable(&purls);
    let pkgs: Vec<OsvPackage> = checked.iter().map(|c| c.pkg.clone()).collect();

    let batch = tokio::time::timeout(clients.osv_budget, clients.osv.query_batch(&pkgs)).await;
    let left = || clients.total_budget.saturating_sub(started.elapsed());
    let (source, hits, unverified) = match batch {
        Ok(Ok(all)) => {
            let (mut hits, unverified, records) =
                osv_hits(&HashMap::new(), &clients.osv, &checked, &all, left()).await;
            rate_from_upstream(clients, &mut hits, &records, left()).await;
            (CheckSource::Osv, hits, unverified)
        }
        failed => {
            let why = match failed {
                Ok(Err(e)) => format!("failed ({e:#})"),
                _ => "timed out".to_string(),
            };
            eprintln!("heimdall scan: osv {why}; falling back to the github advisory db");
            let (hits, unverified) =
                ghsa_hits(None, clients.ghsa.as_ref(), &checked, left()).await?;
            (CheckSource::Ghsa, hits, unverified)
        }
    };

    let locations: HashMap<&str, &Vec<String>> = sbom
        .components
        .iter()
        .map(|c| (c.purl.as_str(), &c.locations))
        .collect();
    let mut findings: Vec<ScanFinding> = hits
        .into_iter()
        .filter(|h| !(opts.ignore_unfixed && h.fixed.is_none()))
        .map(|h| ScanFinding {
            ignored: h.oath_ids.iter().any(|id| opts.ignore.covers(id, today)),
            locations: locations
                .get(h.purl.as_str())
                .map(|l| l.to_vec())
                .unwrap_or_default(),
            aliases: h.oath_ids[1..].to_vec(),
            advisory: h.advisory,
            severity: h.severity,
            purl: h.purl,
            fixed: h.fixed,
        })
        .collect();
    // Worst first, so the table reads top-down.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.advisory.cmp(&b.advisory))
            .then_with(|| a.purl.cmp(&b.purl))
    });
    let licenses = opts.licenses.violations(&sbom.components);

    Ok(ScanReport {
        target: target.to_string(),
        verdict: verdict(&findings, &licenses, &unverified, opts.fail_on),
        source,
        components: sbom.components.len(),
        findings,
        licenses,
        unverified,
    })
}

/// OSV's Debian advisories (DSA-, DLA-) carry no severity; they list the
/// CVEs they fix in `upstream`, and the `DEBIAN-CVE-` record of each CVE has
/// one. The server gets these from NVD; a scan reads those records instead,
/// takes the highest, and adds the CVE ids so an ignore file can name them.
/// Records that cannot be read in time leave the hit unknown.
async fn rate_from_upstream(
    clients: &GateClients,
    hits: &mut [Hit],
    records: &HashMap<String, Value>,
    budget: Duration,
) {
    let upstream = |h: &Hit| -> Vec<String> {
        records
            .get(&h.advisory)
            .and_then(|r| r["upstream"].as_array())
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect()
    };
    let mut wanted: Vec<String> = Vec::new();
    for h in hits.iter().filter(|h| h.severity == Severity::Unknown) {
        for id in upstream(h) {
            if id.starts_with("DEBIAN-CVE-") && !wanted.contains(&id) {
                wanted.push(id);
            }
        }
    }
    if wanted.is_empty() {
        return;
    }
    let rated = fetch_records(&clients.osv, wanted, budget).await;
    for h in hits.iter_mut().filter(|h| h.severity == Severity::Unknown) {
        for id in upstream(h) {
            let sev = rated.get(&id).map(severity::normalize);
            if let Some(sev) = sev.filter(|s| *s != Severity::Unknown) {
                // `merge` ranks unknown above low, so the first rating
                // replaces unknown instead of merging with it.
                h.severity = if h.severity == Severity::Unknown {
                    sev
                } else {
                    severity::merge(h.severity, sev)
                };
            }
            if !h.oath_ids.contains(&id) {
                h.oath_ids.push(id);
            }
        }
    }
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

/// Advisory ids to ignore, in `.trivyignore` form: one id per line, `#`
/// starts a comment, and `exp:YYYY-MM-DD` after an id ends the ignore on
/// that date.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IgnoreList {
    entries: Vec<(String, Option<NaiveDate>)>,
}

impl IgnoreList {
    pub fn parse(text: &str) -> anyhow::Result<IgnoreList> {
        let mut entries = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut words = line.split_whitespace();
            let Some(id) = words.next() else { continue };
            let mut expires = None;
            for w in words {
                let Some(date) = w.strip_prefix("exp:") else {
                    anyhow::bail!(
                        "line {}: unexpected {w:?} (use: ID [exp:YYYY-MM-DD])",
                        n + 1
                    );
                };
                expires = Some(NaiveDate::parse_from_str(date, "%Y-%m-%d").map_err(|e| {
                    anyhow::anyhow!("line {}: exp:{date} is not YYYY-MM-DD ({e})", n + 1)
                })?);
            }
            entries.push((id.to_string(), expires));
        }
        Ok(IgnoreList { entries })
    }

    /// True when `id` is listed and its ignore has not expired by `today`.
    pub fn covers(&self, id: &str, today: NaiveDate) -> bool {
        self.entries
            .iter()
            .any(|(e, exp)| e.eq_ignore_ascii_case(id) && exp.is_none_or(|d| today < d))
    }
}

fn reason_text(r: LicenseReason) -> &'static str {
    match r {
        LicenseReason::Denied => "denied",
        LicenseReason::NotAllowed => "not allowed",
        LicenseReason::Unknown => "unknown",
    }
}

fn license_list(v: &LicenseViolation) -> String {
    if v.licenses.is_empty() {
        "(none)".to_string()
    } else {
        v.licenses.join(", ")
    }
}

/// SARIF 2.1.0 for GitHub code scanning. Ignored findings are left out.
pub fn sarif(r: &ScanReport) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut seen_rules: Vec<String> = Vec::new();
    let mut results: Vec<Value> = Vec::new();
    let mut rule = |id: &str, make: &dyn Fn() -> Value| {
        if !seen_rules.iter().any(|s| s == id) {
            seen_rules.push(id.to_string());
            rules.push(make());
        }
    };

    for f in r.findings.iter().filter(|f| !f.ignored) {
        let (package, version) = split_purl(&f.purl);
        let level = sarif_level(f.severity);
        rule(&f.advisory, &|| {
            json!({
                "id": f.advisory,
                "name": "Vulnerability",
                "shortDescription": {"text": format!("{} ({})", f.advisory, sev_word(f.severity))},
                "helpUri": format!("https://osv.dev/vulnerability/{}", f.advisory),
                "defaultConfiguration": {"level": level},
                "properties": {
                    "security-severity": security_severity(f.severity),
                    "tags": ["security", "vulnerability", sev_word(f.severity)],
                },
            })
        });
        let fix = match &f.fixed {
            Some(v) => format!(", fixed in {v}"),
            None => ", no fix yet".to_string(),
        };
        results.push(json!({
            "ruleId": f.advisory,
            "level": level,
            "message": {"text": format!(
                "{package} {version} is affected by {} ({}){fix}.",
                f.advisory, sev_word(f.severity)
            )},
            "locations": [location(r, &f.locations)],
            "partialFingerprints": {"heimdall/v1": format!("{}|{}", f.advisory, f.purl)},
        }));
    }

    for v in &r.licenses {
        let (package, version) = split_purl(&v.purl);
        let id = format!("license/{}", reason_text(v.reason).replace(' ', "-"));
        rule(&id, &|| {
            json!({
                "id": id,
                "name": "License",
                "shortDescription": {"text": format!("License {}", reason_text(v.reason))},
                "defaultConfiguration": {"level": "error"},
                "properties": {"tags": ["license"]},
            })
        });
        results.push(json!({
            "ruleId": id,
            "level": "error",
            "message": {"text": format!(
                "{package} {version}: license {} is {} by the policy.",
                license_list(v), reason_text(v.reason)
            )},
            "locations": [location(r, &v.locations)],
            "partialFingerprints": {"heimdall/v1": format!("{id}|{}", v.purl)},
        }));
    }

    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "Heimdall",
                "informationUri": "https://github.com/mrashed98/heimdall",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

/// Code scanning needs a file for every result: where syft found the
/// package, else the scanned target as a path. syft's paths are relative to
/// a scanned directory, so that directory is put in front of them.
fn location(r: &ScanReport, found_in: &[String]) -> Value {
    let dir = r
        .target
        .strip_prefix("dir:")
        .map(|d| d.trim_start_matches("./").trim_end_matches('/'))
        .filter(|d| !d.is_empty() && *d != ".");
    let uri = match (found_in.first(), dir) {
        (Some(p), Some(dir)) => format!("{dir}/{}", p.trim_start_matches('/')),
        (Some(p), None) => p.trim_start_matches('/').to_string(),
        (None, Some(dir)) => dir.to_string(),
        (None, None) if r.target.starts_with("dir:") => ".".to_string(),
        (None, None) => r.target.replace([':', '@'], "/"),
    };
    json!({"physicalLocation": {
        "artifactLocation": {"uri": uri},
        "region": {"startLine": 1},
    }})
}

fn sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Unknown => "note",
    }
}

/// GitHub ranks code scanning alerts by this CVSS-like score.
fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "2.0",
        Severity::Unknown => "5.0",
    }
}

fn sev_word(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Unknown => "unknown",
    }
}

/// Markdown for `$GITHUB_STEP_SUMMARY`.
pub fn summary(r: &ScanReport) -> String {
    let verdict = match r.verdict {
        Verdict::Pass => "✅ pass",
        Verdict::Fail => "❌ fail",
        Verdict::Unverified => "⚠️ unverified",
    };
    let source = match r.source {
        CheckSource::Osv => "OSV",
        CheckSource::Ghsa => "the GitHub Advisory Database",
    };
    let mut out = format!(
        "### Heimdall scan: `{}`\n\n**{verdict}**: {} components checked against {source}; {} vulnerabilities, {} license violations.\n\n",
        md(&r.target),
        r.components,
        r.findings.iter().filter(|f| !f.ignored).count(),
        r.licenses.len(),
    );
    if !r.findings.is_empty() {
        out.push_str(
            "| Severity | Advisory | Package | Version | Fixed in |\n|---|---|---|---|---|\n",
        );
        for f in r.findings.iter().take(SUMMARY_ROWS) {
            let (package, version) = split_purl(&f.purl);
            let advisory = if f.ignored {
                format!("~~{}~~ (ignored)", md(&f.advisory))
            } else {
                format!("[{0}](https://osv.dev/vulnerability/{0})", md(&f.advisory))
            };
            out.push_str(&format!(
                "| {} | {advisory} | `{}` | {} | {} |\n",
                sev_word(f.severity),
                md(&package),
                md(&version),
                f.fixed.as_deref().map(md).unwrap_or_else(|| "-".into()),
            ));
        }
        if r.findings.len() > SUMMARY_ROWS {
            out.push_str(&format!(
                "\n…and {} more; see the JSON or SARIF output.\n",
                r.findings.len() - SUMMARY_ROWS
            ));
        }
        out.push('\n');
    }
    if !r.licenses.is_empty() {
        out.push_str(
            "#### Licenses\n\n| Package | Version | License | Problem |\n|---|---|---|---|\n",
        );
        for v in r.licenses.iter().take(SUMMARY_ROWS) {
            let (package, version) = split_purl(&v.purl);
            out.push_str(&format!(
                "| `{}` | {} | {} | {} |\n",
                md(&package),
                md(&version),
                md(&license_list(v)),
                reason_text(v.reason)
            ));
        }
        out.push('\n');
    }
    if !r.unverified.is_empty() {
        out.push_str(&format!(
            "{} components could not be checked (the advisory databases did not answer for them).\n\n",
            r.unverified.len()
        ));
    }
    out
}

/// Keep table cells intact: pipes and newlines would end them.
fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::vuln::osv::OsvClient;

    const ADV: &str = "GHSA-h1gh-h1gh-h1gh";
    const NPM: &str = "pkg:npm/widget@1.2.0";

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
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

    /// widget 1.2.0 (GPL-3.0-only, in package-lock.json) has one critical
    /// advisory, also known as CVE-2026-1, fixed in 1.9.1 when `fixed`.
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

    async fn run(osv: &MockServer, o: &ScanOptions) -> ScanReport {
        scan(&clients(osv), "dir:.", &sbom(), o, day("2026-11-30"))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn critical_finding_fails_without_a_server() {
        let osv = osv_with_critical(true).await;
        let r = run(&osv, &opts(Some(Severity::High))).await;
        assert_eq!(r.verdict, Verdict::Fail);
        assert_eq!(r.source, CheckSource::Osv);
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
        o.ignore = IgnoreList::parse("# accepted\nCVE-2026-1 exp:2026-12-31\n").unwrap();
        let r = run(&osv, &o).await;
        assert_eq!(r.verdict, Verdict::Pass);
        assert!(r.findings[0].ignored);

        o.ignore = IgnoreList::parse("CVE-2026-1 exp:2026-11-30\n").unwrap();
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
        let r = scan(
            &c,
            "dir:.",
            &sbom(),
            &opts(Some(Severity::High)),
            day("2026-11-30"),
        )
        .await
        .unwrap();
        assert_eq!(r.verdict, Verdict::Unverified);
        assert_eq!(r.unverified, vec![NPM.to_string()]);
        let r = scan(&c, "dir:.", &sbom(), &opts(None), day("2026-11-30"))
            .await
            .unwrap();
        assert_eq!(r.verdict, Verdict::Pass);
    }

    /// OSV answers for a Debian package with a DSA that has no severity and
    /// fixes two CVEs: one rated critical, one with no DEBIAN-CVE record.
    async fn osv_with_debian_dsa() -> MockServer {
        let server = MockServer::start().await;
        let modified = "2026-05-01T00:00:00Z";
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{"vulns": [{"id": "DSA-1-1", "modified": modified}]}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/DSA-1-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "DSA-1-1", "modified": modified,
                "upstream": ["CVE-2026-7", "DEBIAN-CVE-2026-7", "DEBIAN-CVE-2026-8"],
                "affected": [{"package": {"ecosystem": "Debian:10", "name": "openssl"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.1n-0+deb10u1"}]}]}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/DEBIAN-CVE-2026-7"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "DEBIAN-CVE-2026-7", "modified": modified,
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
            })))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn debian_advisory_takes_the_severity_of_its_cves() {
        let osv = osv_with_debian_dsa().await;
        let doc = json!({"bomFormat": "CycloneDX", "components": [
            {"purl": "pkg:deb/debian/openssl@1.1.1d-0+deb10u3?distro=debian-10.6"}
        ]});
        let sbom = crate::ingest::sbom::parse(doc.to_string().as_bytes()).unwrap();
        let mut o = opts(Some(Severity::Critical));
        let r = scan(&clients(&osv), "alpine", &sbom, &o, day("2026-11-30"))
            .await
            .unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].severity, Severity::Critical);
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.findings[0].aliases.contains(&"CVE-2026-7".to_string()));

        // The upstream CVE id is enough to ignore it.
        o.ignore = IgnoreList::parse("CVE-2026-7").unwrap();
        let r = scan(&clients(&osv), "alpine", &sbom, &o, day("2026-11-30"))
            .await
            .unwrap();
        assert_eq!(r.verdict, Verdict::Pass);
    }

    #[test]
    fn ignore_list_rejects_unknown_words_and_bad_dates() {
        assert!(IgnoreList::parse("CVE-1 later").is_err());
        assert!(IgnoreList::parse("CVE-1 exp:31-12-2026").is_err());
        let l = IgnoreList::parse("  \n# only a comment\nghsa-aaaa # trailing\n").unwrap();
        assert!(l.covers("GHSA-AAAA", day("2030-01-01")));
    }

    #[test]
    fn parse_fail_on_accepts_none() {
        assert_eq!(parse_fail_on("none"), Ok(FailOn(None)));
        assert_eq!(parse_fail_on("HIGH"), Ok(FailOn(Some(Severity::High))));
        assert!(parse_fail_on("severe").is_err());
    }

    fn report() -> ScanReport {
        ScanReport {
            target: "nginx:1.27".into(),
            verdict: Verdict::Fail,
            source: CheckSource::Osv,
            components: 2,
            findings: vec![
                ScanFinding {
                    advisory: ADV.into(),
                    aliases: vec![],
                    severity: Severity::Critical,
                    purl: NPM.into(),
                    fixed: Some("1.9.1".into()),
                    ignored: false,
                    locations: vec!["/app/package-lock.json".into()],
                },
                ScanFinding {
                    advisory: "GHSA-skip-skip-skip".into(),
                    aliases: vec![],
                    severity: Severity::Low,
                    purl: NPM.into(),
                    fixed: None,
                    ignored: true,
                    locations: vec![],
                },
            ],
            licenses: vec![LicenseViolation {
                purl: "pkg:npm/gadget@2.0.0".into(),
                licenses: vec!["AGPL-3.0-only".into()],
                reason: LicenseReason::Denied,
                locations: vec![],
            }],
            unverified: vec![],
        }
    }

    #[test]
    fn sarif_has_a_rule_and_located_result_per_problem() {
        let s = sarif(&report());
        let run = &s["runs"][0];
        let rules: Vec<&str> = run["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(rules, vec![ADV, "license/denied"]);
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 2, "the ignored finding is left out");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "app/package-lock.json"
        );
        // No location from syft: the image reference, as a path.
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "nginx/1.27"
        );
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "9.5"
        );
    }

    #[test]
    fn sarif_paths_are_relative_to_the_repository() {
        let mut r = report();
        r.target = "dir:./web/".into();
        r.licenses[0].locations = vec!["/package-lock.json".into()];
        let s = sarif(&r);
        let uri = |i: usize| {
            s["runs"][0]["results"][i]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"]
                .clone()
        };
        assert_eq!(uri(0), "web/app/package-lock.json");
        assert_eq!(uri(1), "web/package-lock.json");
        r.target = "dir:.".into();
        r.licenses[0].locations = vec![];
        let s = sarif(&r);
        assert_eq!(
            s["runs"][0]["results"][1]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "."
        );
    }

    #[test]
    fn summary_lists_findings_and_licenses() {
        let s = summary(&report());
        assert!(s.contains("**❌ fail**: 2 components"), "{s}");
        assert!(s.contains("1 vulnerabilities, 1 license violations"), "{s}");
        assert!(s.contains(&format!("[{ADV}](https://osv.dev/vulnerability/{ADV})")));
        assert!(s.contains("~~GHSA-skip-skip-skip~~ (ignored)"));
        assert!(
            s.contains("| `pkg:npm/gadget` | 2.0.0 | AGPL-3.0-only | denied |"),
            "{s}"
        );
    }
}
