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
/// The records named in `unreadable` cannot be read.
async fn osv_with_debian_advisories(unreadable: &[&str]) -> MockServer {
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
        let id = rec["id"].as_str().unwrap();
        let response = if unreadable.contains(&id) {
            ResponseTemplate::new(500)
        } else {
            ResponseTemplate::new(200).set_body_json(&rec)
        };
        Mock::given(method("GET"))
            .and(path(format!("/v1/vulns/{id}")))
            .respond_with(response)
            .mount(&server)
            .await;
    }
    server
}

async fn scan_debian_on(c: &GateClients, o: &ScanOptions, at: &str) -> ScanReport {
    let doc = json!({"bomFormat": "CycloneDX", "components": [{"purl": DEB}]});
    let sbom = crate::ingest::sbom::parse(doc.to_string().as_bytes()).unwrap();
    let target = ScanTarget::Image("debian:10".into());
    scan(c, &target, &sbom, o, day(at)).await.unwrap()
}

async fn debian_scan(o: &ScanOptions) -> ScanReport {
    let osv = osv_with_debian_advisories(&[]).await;
    scan_debian_on(&clients(&osv), o, "2026-11-30").await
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
    let r = debian_scan(&o).await;
    assert_eq!(r.verdict, Verdict::Pass);
    let cve8 = r.findings.iter().find(|f| f.advisory == "CVE-2026-8");
    assert_eq!(
        cve8.map(|f| f.ignored),
        Some(false),
        "CVE-2026-8 stays in force"
    );
    // Naming the advisory ignores every CVE it fixes.
    o.ignore = ignore("DSA-1-1");
    let r = debian_scan(&o).await;
    assert_eq!(r.verdict, Verdict::Pass);
    assert!(r.findings.len() == 2 && r.findings.iter().all(|f| f.ignored));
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

/// OSV failing every query; a scan that then reads a record from it
/// fails the test.
async fn osv_down() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .expect(0)
        .mount(&server)
        .await;
    server
}

fn down(osv: &MockServer) -> GateClients {
    let mut c = clients(osv);
    c.osv_budget = Duration::from_secs(2);
    c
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

    let off = osv_down().await;
    let c = down(&off);
    let r = scan(&c, &dot(), &sbom(), &o, day("2026-12-03"))
        .await
        .unwrap();
    assert_eq!(
        r.source,
        ScanSource::Cache {
            cached_at: day("2026-11-30")
        }
    );
    assert_eq!(r.verdict, Verdict::Fail);
    assert!(r.unverified.is_empty());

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
    let off = osv_down().await;
    let c = down(&off);
    let r = scan(&c, &dot(), &two, &o, day("2026-12-01")).await.unwrap();
    assert_eq!(r.source, ScanSource::Ghsa);
    assert_eq!(r.verdict, Verdict::Unverified);
}

#[tokio::test]
async fn osv_down_splits_debian_advisories_from_the_cache_without_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let o = cached(dir.path(), Severity::Critical);
    let osv = osv_with_debian_advisories(&[]).await;
    let live = scan_debian_on(&clients(&osv), &o, "2026-11-30").await;
    let off = osv_down().await;
    let r = scan_debian_on(&down(&off), &o, "2026-12-03").await;
    assert_eq!(
        r.source,
        ScanSource::Cache {
            cached_at: day("2026-11-30")
        }
    );
    assert_eq!(r.findings, live.findings);
    assert_eq!(r.verdict, Verdict::Fail);
}

#[tokio::test]
async fn an_unreadable_debian_cve_record_is_unverified_and_never_cached() {
    let dir = tempfile::tempdir().unwrap();
    let o = cached(dir.path(), Severity::Critical);
    let osv = osv_with_debian_advisories(&["DEBIAN-CVE-2026-7"]).await;
    let r = scan_debian_on(&clients(&osv), &o, "2026-11-30").await;
    assert_eq!(r.verdict, Verdict::Unverified);
    assert_eq!(r.unverified, vec![DEB.to_string()]);
    let cve7 = r.findings.iter().find(|f| f.advisory == "CVE-2026-7");
    assert_eq!(cve7.map(|f| f.severity), Some(Severity::Unknown));

    let off = osv_down().await;
    let r = scan_debian_on(&down(&off), &o, "2026-12-01").await;
    assert_eq!(r.source, ScanSource::Ghsa);
    assert_eq!(r.verdict, Verdict::Unverified);
}

#[test]
fn report_json_names_the_source_and_when_the_cache_was_filled() {
    let r = ScanReport {
        target: ".".into(),
        dir: None,
        verdict: Verdict::Pass,
        source: ScanSource::Cache {
            cached_at: day("2026-11-30"),
        },
        components: 0,
        checked: 0,
        findings: vec![],
        licenses: vec![],
        unverified: vec![],
    };
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["source"], "cache");
    assert_eq!(v["cached_at"], "2026-11-30T00:00:00Z");
    let v = serde_json::to_value(ScanReport {
        source: ScanSource::Osv,
        ..r
    })
    .unwrap();
    assert_eq!(v["source"], "osv");
    assert!(v.get("cached_at").is_none());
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

#[tokio::test]
async fn a_package_whose_debian_cve_record_is_missing_is_not_cached() {
    let dir = tempfile::tempdir().unwrap();
    let o = cached(dir.path(), Severity::Critical);
    let osv = osv_with_debian_advisories(&["DEBIAN-CVE-2026-7"]).await;
    scan_debian_on(&clients(&osv), &o, "2026-11-30").await;
    let pkg = crate::purl::osv_package(DEB).unwrap();
    let cache = o.cache.as_ref().unwrap();
    assert_eq!(cache.packages(&[pkg], day("2026-11-30"), OFFLINE_AGE), None);
}

#[tokio::test]
async fn osv_down_with_an_expired_debian_cve_record_does_not_use_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let o = cached(dir.path(), Severity::Critical);
    let osv = osv_with_debian_advisories(&[]).await;
    let t = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
    let doc = json!({"bomFormat": "CycloneDX", "components": [{"purl": DEB}]});
    let sbom = crate::ingest::sbom::parse(doc.to_string().as_bytes()).unwrap();
    let target = ScanTarget::Image("debian:10".into());
    // The second scan reuses the DEBIAN-CVE records (under a day old) and
    // rewrites the package answer, so a week later the answer is still
    // fresh but the records it needs are not.
    for at in ["2026-11-23T00:00:00Z", "2026-11-23T20:00:00Z"] {
        scan(&clients(&osv), &target, &sbom, &o, t(at))
            .await
            .unwrap();
    }
    let off = osv_down().await;
    let r = scan(&down(&off), &target, &sbom, &o, t("2026-11-30T10:00:00Z"))
        .await
        .unwrap();
    assert_eq!(r.source, ScanSource::Ghsa);
    assert_eq!(r.verdict, Verdict::Unverified);
}
