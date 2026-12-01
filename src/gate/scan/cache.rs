//! An on-disk cache of OSV answers, so repeated CI scans ask OSV for less
//! and can still decide when OSV is down. CI keeps the directory between
//! runs (the action uses `actions/cache`).
//!
//! - `packages/`: what querybatch answered for one package version (the
//!   advisory ids and their `modified`), with when it was asked.
//! - `records/`: one advisory record, with when it was fetched.
//!
//! Each file is `<SHA-256 of its key>.json`, written whole to a temporary
//! file and renamed. A file's modification time is when a scan last wrote
//! or used it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::purl::OsvPackage;
use crate::vuln::osv::OsvHit;

/// Files no scan wrote or used for this long are deleted by `prune`.
const KEEP: Duration = Duration::from_secs(30 * 24 * 3600);

#[derive(Debug, Clone)]
pub struct OsvCache {
    dir: PathBuf,
}

/// Which cached copy of a record may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Want {
    /// Exactly the version OSV reports now.
    Modified(DateTime<Utc>),
    /// Any version fetched less than this long ago (OSV did not say which
    /// version is current).
    FetchedWithin(Duration),
}

#[derive(Serialize, Deserialize)]
struct PackageEntry {
    asked_at: DateTime<Utc>,
    vulns: Vec<OsvHit>,
}

#[derive(Serialize, Deserialize)]
struct RecordEntry {
    fetched_at: DateTime<Utc>,
    record: Value,
}

impl OsvCache {
    /// The cache in `dir`, created if missing.
    pub fn open(dir: &Path) -> anyhow::Result<OsvCache> {
        for sub in ["packages", "records"] {
            std::fs::create_dir_all(dir.join(sub))
                .with_context(|| format!("creating {}", dir.join(sub).display()))?;
        }
        Ok(OsvCache {
            dir: dir.to_path_buf(),
        })
    }

    /// What OSV answered for each of `pkgs`, and when the oldest answer was
    /// given; None unless every answer is less than `max_age` old.
    pub(super) fn packages(
        &self,
        pkgs: &[OsvPackage],
        now: DateTime<Utc>,
        max_age: Duration,
    ) -> Option<(Vec<Vec<OsvHit>>, DateTime<Utc>)> {
        let mut all = Vec::with_capacity(pkgs.len());
        let mut oldest = now;
        for pkg in pkgs {
            let path = self.package_path(pkg);
            let e: PackageEntry =
                read(&path).filter(|e: &PackageEntry| fresh(e.asked_at, now, max_age))?;
            touch(&path);
            oldest = oldest.min(e.asked_at);
            all.push(e.vulns);
        }
        Some((all, oldest))
    }

    pub(super) fn put_packages<'a>(
        &self,
        answers: impl IntoIterator<Item = (&'a OsvPackage, &'a [OsvHit])>,
        now: DateTime<Utc>,
    ) {
        for (pkg, vulns) in answers {
            let e = PackageEntry {
                asked_at: now,
                vulns: vulns.to_vec(),
            };
            write(&self.package_path(pkg), &e);
        }
    }

    /// The cached records of `wanted` that are the version asked for.
    pub(super) fn records(
        &self,
        wanted: &[(String, Want)],
        now: DateTime<Utc>,
    ) -> HashMap<String, Value> {
        let mut out = HashMap::new();
        for (id, want) in wanted {
            let path = self.record_path(id);
            let Some(e) = read::<RecordEntry>(&path) else {
                continue;
            };
            let usable = e.record["id"].as_str() == Some(id)
                && match want {
                    Want::Modified(m) => modified(&e.record) == Some(*m),
                    Want::FetchedWithin(age) => fresh(e.fetched_at, now, *age),
                };
            if usable {
                touch(&path);
                out.insert(id.clone(), e.record);
            }
        }
        out
    }

    pub(super) fn put_records(&self, records: &HashMap<String, Value>, now: DateTime<Utc>) {
        for (id, record) in records {
            let e = RecordEntry {
                fetched_at: now,
                record: record.clone(),
            };
            write(&self.record_path(id), &e);
        }
    }

    /// Delete this cache's files that no scan wrote or used for `KEEP`, or
    /// that are dated in the future. Other files are left alone. Errors are
    /// ignored: a file left behind is only disk space.
    pub fn prune(&self) {
        for sub in ["packages", "records"] {
            let Ok(dir) = std::fs::read_dir(self.dir.join(sub)) else {
                continue;
            };
            for entry in dir.flatten() {
                if !ours(&entry.file_name().to_string_lossy()) {
                    continue;
                }
                let stale = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .is_some_and(|t| t.elapsed().map_or(true, |age| age > KEEP));
                if stale {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }

    fn package_path(&self, pkg: &OsvPackage) -> PathBuf {
        let key = format!("{}\0{}\0{}", pkg.ecosystem, pkg.name, pkg.version);
        self.dir.join("packages").join(hashed(&key))
    }

    fn record_path(&self, id: &str) -> PathBuf {
        self.dir.join("records").join(hashed(id))
    }
}

fn modified(record: &Value) -> Option<DateTime<Utc>> {
    record["modified"].as_str()?.parse().ok()
}

/// A missing, unreadable or malformed entry is a miss, never an error.
fn read<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// A failed write only costs a later OSV request, so it is reported and
/// the scan goes on.
fn write<T: Serialize>(path: &Path, value: &T) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{n}", std::process::id()));
    let result = serde_json::to_vec(value)
        .map_err(anyhow::Error::from)
        .and_then(|bytes| Ok(std::fs::write(&tmp, bytes)?))
        .and_then(|()| Ok(std::fs::rename(&tmp, path)?));
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        eprintln!(
            "heimdall scan: osv cache: writing {}: {e:#}",
            path.display()
        );
    }
}

/// Mark a file as used now, so `prune` keeps it.
fn touch(path: &Path) {
    let _ = std::fs::File::options()
        .write(true)
        .open(path)
        .and_then(|f| f.set_modified(SystemTime::now()));
}

fn fresh(at: DateTime<Utc>, now: DateTime<Utc>, max_age: Duration) -> bool {
    chrono::Duration::from_std(max_age).is_ok_and(|max| at <= now && now - at < max)
}

fn hashed(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        + ".json"
}

/// A name `write` gives a file: `<hash>.json`, or `<hash>.tmp.<pid>.<n>`
/// for one a crashed write left behind.
fn ours(name: &str) -> bool {
    let Some((hash, rest)) = name.split_at_checked(64) else {
        return false;
    };
    hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && (rest == ".json" || rest.starts_with(".tmp."))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn pkg(version: &str) -> OsvPackage {
        OsvPackage {
            ecosystem: "npm".into(),
            name: "widget".into(),
            version: version.into(),
        }
    }

    const DAY: Duration = Duration::from_secs(24 * 3600);

    #[test]
    fn package_answers_expire_and_every_package_must_have_one() {
        let dir = tempfile::tempdir().unwrap();
        let c = OsvCache::open(dir.path()).unwrap();
        let hits = vec![OsvHit {
            id: "GHSA-a".into(),
            modified: at("2026-05-01T00:00:00Z"),
        }];
        let p = pkg("1.2.0");
        c.put_packages([(&p, hits.as_slice())], at("2026-12-01T00:00:00Z"));
        let got = c.packages(
            std::slice::from_ref(&p),
            at("2026-12-03T00:00:00Z"),
            7 * DAY,
        );
        assert_eq!(got, Some((vec![hits.clone()], at("2026-12-01T00:00:00Z"))));
        assert_eq!(
            c.packages(
                std::slice::from_ref(&p),
                at("2026-12-09T00:00:00Z"),
                7 * DAY
            ),
            None
        );
        assert_eq!(
            c.packages(
                &[p.clone(), pkg("1.2.1")],
                at("2026-12-02T00:00:00Z"),
                7 * DAY
            ),
            None
        );
        // An answer dated after `now` is stale, however long it would last.
        c.put_packages([(&p, hits.as_slice())], at("2027-01-01T00:00:00Z"));
        assert_eq!(c.packages(&[p], at("2026-12-02T00:00:00Z"), 7 * DAY), None);
    }

    #[test]
    fn a_record_is_reused_only_as_the_version_osv_reports() {
        let dir = tempfile::tempdir().unwrap();
        let c = OsvCache::open(dir.path()).unwrap();
        let rec = json!({"id": "GHSA-a", "modified": "2026-05-01T00:00:00Z"});
        let now = at("2026-12-01T00:00:00Z");
        c.put_records(&HashMap::from([("GHSA-a".to_string(), rec.clone())]), now);
        let get = |want: Want, now: &str| {
            c.records(&[("GHSA-a".into(), want)], at(now))
                .remove("GHSA-a")
        };
        assert_eq!(
            get(
                Want::Modified(at("2026-05-01T00:00:00Z")),
                "2026-12-01T00:00:00Z"
            ),
            Some(rec.clone())
        );
        assert_eq!(
            get(
                Want::Modified(at("2026-06-01T00:00:00Z")),
                "2026-12-01T00:00:00Z"
            ),
            None
        );
        assert_eq!(
            get(
                Want::Modified(at("2026-04-01T00:00:00Z")),
                "2026-12-01T00:00:00Z"
            ),
            None,
            "a later version is not trusted either"
        );
        assert_eq!(
            get(Want::FetchedWithin(DAY), "2026-12-01T12:00:00Z"),
            Some(rec)
        );
        assert_eq!(get(Want::FetchedWithin(DAY), "2026-12-02T12:00:00Z"), None);
    }

    #[test]
    fn a_record_filed_under_another_id_is_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let c = OsvCache::open(dir.path()).unwrap();
        let m = "2026-05-01T00:00:00Z";
        let other = json!({"id": "GHSA-b", "modified": m});
        c.put_records(&HashMap::from([("GHSA-a".to_string(), other)]), at(m));
        assert!(c
            .records(&[("GHSA-a".into(), Want::Modified(at(m)))], at(m))
            .is_empty());
    }

    #[test]
    fn a_broken_entry_is_a_miss_and_ids_cannot_escape_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let c = OsvCache::open(dir.path()).unwrap();
        std::fs::write(c.record_path("GHSA-a"), b"{not json").unwrap();
        let m = at("2026-01-01T00:00:00Z");
        assert!(c
            .records(&[("GHSA-a".into(), Want::Modified(m))], m)
            .is_empty());
        let p = c.record_path("../../etc/passwd");
        assert_eq!(p.parent().unwrap(), dir.path().join("records"));
    }

    #[test]
    fn prune_deletes_only_its_own_stale_files_and_keeps_used_ones() {
        let dir = tempfile::tempdir().unwrap();
        let c = OsvCache::open(dir.path()).unwrap();
        let m = "2026-05-01T00:00:00Z";
        let rec = json!({"id": "GHSA-a", "modified": m});
        c.put_records(&HashMap::from([("GHSA-a".to_string(), rec)]), at(m));
        c.put_records(
            &HashMap::from([("GHSA-b".to_string(), json!({"id": "GHSA-b", "modified": m}))]),
            at(m),
        );
        let records = dir.path().join("records");
        let foreign = records.join("README.md");
        std::fs::write(&foreign, "not ours").unwrap();
        let set_age = |p: &Path, t: SystemTime| {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(t)
                .unwrap();
        };
        let old = SystemTime::now() - 40 * DAY;
        for p in [
            c.record_path("GHSA-a"),
            c.record_path("GHSA-b"),
            foreign.clone(),
        ] {
            set_age(&p, old);
        }
        let future = SystemTime::now() + 400 * DAY;
        let tmp = records.join(format!("{}.tmp.1.0", "0".repeat(64)));
        std::fs::write(&tmp, "").unwrap();
        set_age(&tmp, future);

        // A scan uses GHSA-a: it stays.
        assert_eq!(
            c.records(&[("GHSA-a".into(), Want::Modified(at(m)))], at(m))
                .len(),
            1
        );
        c.prune();
        assert!(c.record_path("GHSA-a").exists());
        assert!(!c.record_path("GHSA-b").exists());
        assert!(!tmp.exists(), "a future date is stale");
        assert!(foreign.exists());
    }

    #[test]
    fn ours_matches_only_written_names() {
        let h = "a".repeat(64);
        assert!(ours(&format!("{h}.json")));
        assert!(ours(&format!("{h}.tmp.12.3")));
        assert!(!ours("README.md"));
        assert!(!ours(&format!("{}.json", "A".repeat(64))));
        assert!(!ours(&format!("{h}.txt")));
    }
}
