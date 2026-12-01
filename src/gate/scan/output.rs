//! A scan report as SARIF 2.1.0 (GitHub code scanning) and as Markdown for
//! the job summary.

use serde_json::{json, Value};

use super::ScanReport;
use super::ScanSource;
use crate::gate::{split_purl, Verdict};
use crate::model::Severity;
use crate::notify::alert::severity_name;

/// Most rows of each table a job summary lists; GitHub caps a summary at 1 MiB.
const SUMMARY_ROWS: usize = 200;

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
        let sev = severity_name(f.severity);
        rule(&f.advisory, &|| {
            json!({
                "id": f.advisory,
                "name": "Vulnerability",
                "shortDescription": {"text": format!("{} ({sev})", f.advisory)},
                "helpUri": osv_link(&f.advisory),
                "defaultConfiguration": {"level": level},
                "properties": {
                    "security-severity": security_severity(f.severity),
                    "tags": ["security", "vulnerability", sev],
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
                "{package} {version} is affected by {} ({sev}){fix}.", f.advisory
            )},
            "locations": [location(r, &f.locations)],
            "partialFingerprints": {"heimdall/v1": format!("{}|{}", f.advisory, f.purl)},
        }));
    }

    for v in &r.licenses {
        let (package, version) = split_purl(&v.purl);
        let reason = v.reason.as_str();
        let id = format!("license/{}", reason.replace(' ', "-"));
        rule(&id, &|| {
            json!({
                "id": id,
                "name": "License",
                "shortDescription": {"text": format!("License {reason}")},
                "defaultConfiguration": {"level": "error"},
                "properties": {"tags": ["license"]},
            })
        });
        results.push(json!({
            "ruleId": id,
            "level": "error",
            "message": {"text": format!(
                "{package} {version}: license {} is {reason} by the policy.",
                v.license_list()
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
/// a scanned directory, so that directory is put in front of them. The
/// result is a URI reference, percent-encoded.
fn location(r: &ScanReport, found_in: &[String]) -> Value {
    let dir = r
        .dir
        .as_ref()
        .map(|d| d.to_string_lossy().trim_matches('/').to_string())
        .filter(|d| !d.is_empty() && d != ".");
    let path = match (found_in.first(), dir) {
        (Some(p), Some(dir)) => format!("{dir}/{}", p.trim_start_matches('/')),
        (Some(p), None) => p.trim_start_matches('/').to_string(),
        (None, Some(dir)) => dir,
        (None, None) if r.dir.is_some() => ".".to_string(),
        (None, None) => r.target.replace([':', '@'], "/"),
    };
    json!({"physicalLocation": {
        "artifactLocation": {"uri": encode_uri_path(&path)},
        "region": {"startLine": 1},
    }})
}

/// Percent-encode everything but unreserved characters and `/`.
fn encode_uri_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn osv_link(advisory: &str) -> String {
    format!(
        "https://osv.dev/vulnerability/{}",
        encode_uri_path(advisory).replace('/', "%2F")
    )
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

/// `1 vulnerability`, `2 vulnerabilities`.
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Markdown for `$GITHUB_STEP_SUMMARY`.
pub fn summary(r: &ScanReport) -> String {
    let verdict = match r.verdict {
        Verdict::Pass => "✅ pass",
        Verdict::Fail => "❌ fail",
        Verdict::Unverified => "⚠️ unverified",
    };
    let source = match (r.source, r.cached_at) {
        (ScanSource::Cache, Some(at)) => {
            format!(
                "OSV's answers cached on {} (OSV was down)",
                at.format("%Y-%m-%d %H:%M UTC")
            )
        }
        (ScanSource::Cache, None) => "OSV's cached answers (OSV was down)".to_string(),
        (ScanSource::Osv, _) => "OSV".to_string(),
        (ScanSource::Ghsa, _) => "the GitHub Advisory Database".to_string(),
    };
    let checked = if r.checked == 0 {
        "no package could be checked against an advisory database".to_string()
    } else {
        format!(
            "{} of {} checked against {source}",
            r.checked,
            count(r.components, "package", "packages")
        )
    };
    let mut out = format!(
        "### Heimdall scan: {}\n\n**{verdict}**: {checked}; {}, {}.\n\n",
        md(&r.target),
        count(
            r.findings.iter().filter(|f| !f.ignored).count(),
            "vulnerability",
            "vulnerabilities"
        ),
        count(r.licenses.len(), "license violation", "license violations"),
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
                format!("[{}]({})", md(&f.advisory), osv_link(&f.advisory))
            };
            out.push_str(&format!(
                "| {} | {advisory} | {} | {} | {} |\n",
                severity_name(f.severity),
                md(&package),
                md(&version),
                f.fixed.as_deref().map(md).unwrap_or_else(|| "-".into()),
            ));
        }
        out.push_str(&more(r.findings.len()));
        out.push('\n');
    }
    if !r.licenses.is_empty() {
        out.push_str(
            "#### Licenses\n\n| Package | Version | License | Problem |\n|---|---|---|---|\n",
        );
        for v in r.licenses.iter().take(SUMMARY_ROWS) {
            let (package, version) = split_purl(&v.purl);
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                md(&package),
                md(&version),
                md(&v.license_list()),
                v.reason.as_str()
            ));
        }
        out.push_str(&more(r.licenses.len()));
        out.push('\n');
    }
    if !r.unverified.is_empty() {
        out.push_str(&format!(
            "{} could not be checked (the advisory databases did not answer for them).\n\n",
            count(r.unverified.len(), "package", "packages")
        ));
    }
    out
}

/// The line under a table cut at `SUMMARY_ROWS`, or nothing.
fn more(rows: usize) -> String {
    if rows > SUMMARY_ROWS {
        format!(
            "\n…and {} more; see the JSON or SARIF output.\n",
            rows - SUMMARY_ROWS
        )
    } else {
        String::new()
    }
}

/// Text as Markdown shows it literally: every character Markdown (or the
/// HTML it allows) gives a meaning is backslash-escaped, and line breaks,
/// which would end a table row, become spaces.
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' | '\r' => out.push(' '),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '<' | '>' | '(' | ')' | '#' | '+'
            | '!' | '|' | '~' | '&' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::scan::ScanFinding;
    use crate::license::{LicenseReason, LicenseViolation};

    const ADV: &str = "GHSA-h1gh-h1gh-h1gh";
    const NPM: &str = "pkg:npm/widget@1.2.0";

    fn report() -> ScanReport {
        ScanReport {
            target: "nginx:1.27".into(),
            dir: None,
            verdict: Verdict::Fail,
            source: ScanSource::Osv,
            cached_at: None,
            components: 2,
            checked: 2,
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

    fn uri(s: &Value, i: usize) -> Value {
        s["runs"][0]["results"][i]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .clone()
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
        assert_eq!(uri(&s, 0), "app/package-lock.json");
        // No location from syft: the image reference, as a path.
        assert_eq!(uri(&s, 1), "nginx/1.27");
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "9.5"
        );
    }

    #[test]
    fn sarif_paths_are_relative_to_the_repository_and_encoded() {
        let mut r = report();
        r.dir = Some("web".into());
        r.licenses[0].locations = vec!["/package-lock.json".into()];
        let s = sarif(&r);
        assert_eq!(uri(&s, 0), "web/app/package-lock.json");
        assert_eq!(uri(&s, 1), "web/package-lock.json");

        r.dir = Some("my app".into());
        assert_eq!(uri(&sarif(&r), 1), "my%20app/package-lock.json");

        r.dir = Some(".".into());
        r.licenses[0].locations = vec![];
        assert_eq!(uri(&sarif(&r), 1), ".");
    }

    #[test]
    fn summary_lists_findings_and_licenses() {
        let s = summary(&report());
        assert!(
            s.contains("**❌ fail**: 2 of 2 packages checked against OSV"),
            "{s}"
        );
        assert!(s.contains("1 vulnerability, 1 license violation."), "{s}");
        assert!(s.contains(&format!("[{ADV}](https://osv.dev/vulnerability/{ADV})")));
        assert!(s.contains("~~GHSA-skip-skip-skip~~ (ignored)"), "{s}");
        assert!(
            s.contains("| pkg:npm/gadget | 2.0.0 | AGPL-3.0-only | denied |"),
            "{s}"
        );
    }

    #[test]
    fn summary_says_when_answers_came_from_the_cache() {
        let mut r = report();
        r.source = ScanSource::Cache;
        r.cached_at = Some("2026-11-30T08:15:00Z".parse().unwrap());
        let s = summary(&r);
        assert!(
            s.contains(
                "checked against OSV's answers cached on 2026-11-30 08:15 UTC (OSV was down)"
            ),
            "{s}"
        );
    }

    #[test]
    fn summary_says_when_nothing_was_checked() {
        let mut r = report();
        r.checked = 0;
        r.source = ScanSource::Ghsa;
        r.unverified = vec![NPM.into(), "pkg:npm/gadget@2.0.0".into()];
        let s = summary(&r);
        assert!(s.contains("no package could be checked"), "{s}");
        assert!(
            !s.contains("checked against the GitHub Advisory Database"),
            "{s}"
        );
        assert!(s.contains("2 packages could not be checked"), "{s}");
    }

    #[test]
    fn summary_text_cannot_become_markdown() {
        let mut r = report();
        r.target = "bom`x|y.json".into();
        r.licenses[0].licenses = vec!["[x](https://example.invalid) <b>*em*</b>".into()];
        let s = summary(&r);
        assert!(s.contains("### Heimdall scan: bom\\`x\\|y.json\n"), "{s}");
        assert!(
            s.contains("\\[x\\]\\(https://example.invalid\\) \\<b\\>\\*em\\*\\</b\\>"),
            "{s}"
        );
    }

    #[test]
    fn long_tables_say_how_many_rows_were_left_out() {
        let mut r = report();
        r.licenses = (0..SUMMARY_ROWS + 3)
            .map(|i| LicenseViolation {
                purl: format!("pkg:npm/p{i}@1.0.0"),
                licenses: vec!["AGPL-3.0-only".into()],
                reason: LicenseReason::Denied,
                locations: vec![],
            })
            .collect();
        assert!(summary(&r).contains("…and 3 more"));
    }

    #[test]
    fn count_is_singular_for_one() {
        assert_eq!(count(1, "package", "packages"), "1 package");
        assert_eq!(count(0, "package", "packages"), "0 packages");
    }
}
