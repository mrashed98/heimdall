//! OSV's Debian advisories (DSA-, DLA-) carry no severity, and one of them
//! often fixes several CVEs. The `DEBIAN-CVE-` record of each CVE its
//! `upstream` lists has that CVE's severity. So a scan reports a Debian
//! advisory as one finding per CVE, named by the CVE, rated by its record,
//! with the advisory's fix; ignoring one CVE then leaves the others. For
//! newer releases OSV also reports the `DEBIAN-CVE-` record itself; it joins
//! the finding for its CVE, so each CVE is reported once. An advisory that
//! lists no `DEBIAN-CVE-` record stays as it is.

use std::collections::HashMap;

use serde_json::Value;

use crate::gate::lookup::Hit;
use crate::model::Severity;
use crate::vuln::severity;

/// The `DEBIAN-CVE-` records a Debian advisory's record lists.
pub(super) fn cve_records(record: &Value) -> impl Iterator<Item = &str> {
    record["upstream"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|id| id.starts_with("DEBIAN-CVE-"))
}

/// The `DEBIAN-CVE-` records `split` needs to rate `hits`, each once.
pub(super) fn wanted(hits: &[Hit], records: &HashMap<String, Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for rec in hits.iter().filter_map(|h| records.get(&h.advisory)) {
        for id in cve_records(rec) {
            if !out.iter().any(|o| o == id) {
                out.push(id.to_string());
            }
        }
    }
    out
}

/// `hits` with each Debian advisory split into its CVEs, rated by the
/// `DEBIAN-CVE-` records in `records`. Also returns the purls with a CVE
/// whose record is missing: it is reported as unknown, and nothing vouches
/// for its rating.
pub(super) fn split(hits: Vec<Hit>, records: &HashMap<String, Value>) -> (Vec<Hit>, Vec<String>) {
    let mut out: Vec<Hit> = Vec::new();
    let mut unrated: Vec<String> = Vec::new();
    for h in hits {
        if h.advisory.starts_with("DEBIAN-CVE-") {
            let debian_id = h.advisory.clone();
            let names = h.oath_ids.clone();
            add_cve(&mut out, &h, debian_id, h.severity, &names);
            continue;
        }
        let ids: Vec<String> = records
            .get(&h.advisory)
            .into_iter()
            .flat_map(cve_records)
            .map(String::from)
            .collect();
        if ids.is_empty() {
            out.push(h);
            continue;
        }
        for debian_id in ids {
            let sev = match records.get(&debian_id) {
                Some(rec) => severity::normalize(rec),
                None => {
                    if !unrated.contains(&h.purl) {
                        unrated.push(h.purl.clone());
                    }
                    Severity::Unknown
                }
            };
            add_cve(
                &mut out,
                &h,
                debian_id,
                sev,
                std::slice::from_ref(&h.advisory),
            );
        }
    }
    (out, unrated)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rated_max_lets_any_rating_replace_unknown() {
        use Severity::*;
        assert_eq!(rated_max(Unknown, Low), Low);
        assert_eq!(rated_max(Low, Unknown), Low);
        assert_eq!(rated_max(Low, High), High);
        assert_eq!(rated_max(Unknown, Unknown), Unknown);
    }
}
