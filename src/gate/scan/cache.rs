//! An on-disk cache of OSV answers, so repeated CI scans ask OSV for less
//! and can still decide when OSV is down. CI keeps the directory between
//! runs (the action uses `actions/cache`).
//!
//! - `packages/`: what querybatch answered for one package version (the
//!   advisory ids and their `modified`), with when it was asked.
//! - `records/`: one advisory record, with when it was fetched.
//!
//! File names are SHA-256 hashes of the key, so no id or package name can
//! reach outside the directory. Each write goes to a temporary file that is
//! then renamed, so a reader never sees half a file.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::purl::OsvPackage;
use crate::vuln::osv::OsvHit;

/// Entries not written for this long are deleted by `prune`.
pub const KEEP: Duration = Duration::from_secs(30 * 24 * 3600);

#[derive(Debug, Clone)]
pub struct OsvCache {
    dir: PathBuf,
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

    /// What OSV last answered for `pkg`, and when, if that is less than
    /// `max_age` before `now`.
    pub fn package(
        &self,
        pkg: &OsvPackage,
        now: DateTime<Utc>,
        max_age: Duration,
    ) -> Option<(Vec<OsvHit>, DateTime<Utc>)> {
        let e: PackageEntry = self.read(&self.package_path(pkg))?;
        fresh(e.asked_at, now, max_age).then_some((e.vulns, e.asked_at))
    }

    pub fn put_package(&self, pkg: &OsvPackage, vulns: &[OsvHit], now: DateTime<Utc>) {
        let e = PackageEntry {
            asked_at: now,
            vulns: vulns.to_vec(),
        };
        self.write(&self.package_path(pkg), &e);
    }

    /// The cached record of `id` when its `modified` is at least
    /// `modified` (it is the version OSV reports now).
    pub fn record_as_new_as(&self, id: &str, modified: DateTime<Utc>) -> Option<Value> {
        let e: RecordEntry = self.read(&self.record_path(id))?;
        let cached = e.record["modified"]
            .as_str()?
            .parse::<DateTime<Utc>>()
            .ok()?;
        (cached >= modified).then_some(e.record)
    }

    /// The cached record of `id` if it was fetched less than `max_age`
    /// before `now`, for records whose current `modified` is not known.
    pub fn record_fetched_since(
        &self,
        id: &str,
        now: DateTime<Utc>,
        max_age: Duration,
    ) -> Option<Value> {
        let e: RecordEntry = self.read(&self.record_path(id))?;
        fresh(e.fetched_at, now, max_age).then_some(e.record)
    }

    pub fn put_record(&self, id: &str, record: &Value, now: DateTime<Utc>) {
        let e = RecordEntry {
            fetched_at: now,
            record: record.clone(),
        };
        self.write(&self.record_path(id), &e);
    }

    /// Delete entries whose files were last written more than `KEEP` ago,
    /// so the directory does not grow without end. Errors are ignored: a
    /// file left behind is only disk space.
    pub fn prune(&self) {
        for sub in ["packages", "records"] {
            let Ok(dir) = std::fs::read_dir(self.dir.join(sub)) else {
                continue;
            };
            for entry in dir.flatten() {
                let old = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > KEEP);
                if old {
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

    /// A missing, unreadable or malformed entry is a miss, never an error:
    /// the answer is then asked of OSV again.
    fn read<T: for<'de> Deserialize<'de>>(&self, path: &Path) -> Option<T> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }

    /// A failed write only costs a later OSV request, so it is reported and
    /// the scan goes on.
    fn write<T: Serialize>(&self, path: &Path, value: &T) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp.{}.{n}", std::process::id()));
        let result = (|| -> anyhow::Result<()> {
            std::fs::write(&tmp, serde_json::to_vec(value)?)?;
            std::fs::rename(&tmp, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        if let Err(e) = result {
            eprintln!(
                "heimdall scan: osv cache: writing {}: {e:#}",
                path.display()
            );
        }
    }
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn pkg() -> OsvPackage {
        OsvPackage {
            ecosystem: "npm".into(),
            name: "widget".into(),
            version: "1.2.0".into(),
        }
    }

    const DAY: Duration = Duration::from_secs(24 * 3600);

    #[test]
    fn package_answers_expire() {
        let dir = tempfile::tempdir().unwrap();
        let c = OsvCache::open(dir.path()).unwrap();
        let hits = vec![OsvHit {
            id: "GHSA-a".into(),
            modified: at("2026-05-01T00:00:00Z"),
        }];
        c.put_package(&pkg(), &hits, at("2026-12-01T00:00:00Z"));
        let got = c.package(&pkg(), at("2026-12-03T00:00:00Z"), 7 * DAY);
        assert_eq!(got, Some((hits, at("2026-12-01T00:00:00Z"))));
        assert_eq!(c.package(&pkg(), at("2026-12-09T00:00:00Z"), 7 * DAY), None);
        let other = OsvPackage {
            version: "1.2.1".into(),
            ..pkg()
        };
        assert_eq!(c.package(&other, at("2026-12-01T00:00:00Z"), 7 * DAY), None);
    }

    #[test]
    fn a_record_is_reused_only_while_as_new_as_osv_says() {
        let dir = tempfile::tempdir().unwrap();
        let c = OsvCache::open(dir.path()).unwrap();
        let rec = json!({"id": "GHSA-a", "modified": "2026-05-01T00:00:00Z"});
        c.put_record("GHSA-a", &rec, at("2026-12-01T00:00:00Z"));
        assert_eq!(
            c.record_as_new_as("GHSA-a", at("2026-05-01T00:00:00Z")),
            Some(rec.clone())
        );
        assert_eq!(
            c.record_as_new_as("GHSA-a", at("2026-06-01T00:00:00Z")),
            None
        );
        assert_eq!(
            c.record_fetched_since("GHSA-a", at("2026-12-01T12:00:00Z"), DAY),
            Some(rec)
        );
        assert_eq!(
            c.record_fetched_since("GHSA-a", at("2026-12-02T12:00:00Z"), DAY),
            None
        );
    }

    #[test]
    fn a_broken_entry_is_a_miss_and_ids_cannot_escape_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let c = OsvCache::open(dir.path()).unwrap();
        std::fs::write(c.record_path("GHSA-a"), b"{not json").unwrap();
        assert_eq!(
            c.record_as_new_as("GHSA-a", at("2026-01-01T00:00:00Z")),
            None
        );
        let p = c.record_path("../../etc/passwd");
        assert_eq!(p.parent().unwrap(), dir.path().join("records"));
    }
}
