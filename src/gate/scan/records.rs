//! Where a scan reads advisory records: the cache, then OSV, or the cache
//! alone when OSV is down.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::cache::{OsvCache, Want};
use crate::gate::lookup::fetch_records;
use crate::vuln::osv::OsvClient;

/// When OSV is down, cached answers and records this recent are used.
pub(super) const OFFLINE_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
/// While OSV is up, a cached record whose current `modified` OSV did not
/// report (a Debian CVE record read through a DSA) is used for this long.
const UNDATED_AGE: Duration = Duration::from_secs(24 * 3600);

pub(super) enum Records<'a> {
    /// The cache's copy when it is the version OSV reports, else OSV's
    /// (then cached), fetched until `deadline`.
    Live {
        osv: &'a OsvClient,
        cache: Option<&'a OsvCache>,
        deadline: Instant,
    },
    /// The cache alone: no request is made.
    Offline(&'a OsvCache),
}

impl Records<'_> {
    /// The records of `wanted`: each id with the `modified` OSV reported for
    /// it, when it reported one. A record neither source has is left out.
    pub(super) async fn get(
        &self,
        wanted: Vec<(String, Option<DateTime<Utc>>)>,
        now: DateTime<Utc>,
    ) -> HashMap<String, Value> {
        let (cache, undated) = match self {
            Records::Live { cache, .. } => (*cache, UNDATED_AGE),
            Records::Offline(c) => (Some(*c), OFFLINE_AGE),
        };
        let wants: Vec<(String, Want)> = wanted
            .into_iter()
            .map(|(id, m)| (id, m.map_or(Want::FetchedWithin(undated), Want::Modified)))
            .collect();
        let mut got = match cache {
            Some(c) => {
                let (c, wants) = (c.clone(), wants.clone());
                blocking(move || c.records(&wants, now)).await
            }
            None => HashMap::new(),
        };
        if let Records::Live {
            osv,
            cache,
            deadline,
        } = self
        {
            let missing: Vec<String> = wants
                .into_iter()
                .map(|(id, _)| id)
                .filter(|id| !got.contains_key(id))
                .collect();
            let left = deadline.saturating_duration_since(Instant::now());
            let fetched = fetch_records(osv, missing, left).await;
            if let Some(c) = cache {
                let (c, fetched) = ((*c).clone(), fetched.clone());
                blocking(move || c.put_records(&fetched, now)).await;
            }
            got.extend(fetched);
        }
        got
    }
}

/// Run cache file I/O off the async runtime's threads.
pub(super) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
}
