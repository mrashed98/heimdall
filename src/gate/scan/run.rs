//! One `heimdall scan` run: get the SBOM, check it, write the outputs.

use std::io::Write;
use std::path::PathBuf;

use anyhow::Context;

use super::records::blocking;
use super::{
    output, scan, ScanOptions, ScanReport, ScanTarget, SCAN_OSV_BUDGET, SCAN_TOTAL_BUDGET,
};
use crate::gate::GateClients;
use crate::scan_images::run_syft;

pub struct ScanRun {
    pub target: ScanTarget,
    /// The syft binary.
    pub syft: PathBuf,
    pub opts: ScanOptions,
    pub json: Option<PathBuf>,
    pub sarif: Option<PathBuf>,
    /// Appended to, as `$GITHUB_STEP_SUMMARY` expects.
    pub summary: Option<PathBuf>,
}

pub async fn run(run: &ScanRun, http: reqwest::Client) -> anyhow::Result<ScanReport> {
    let bytes = match &run.target {
        ScanTarget::Sbom(path) => {
            std::fs::read(path).with_context(|| format!("reading {}", path.display()))?
        }
        target => run_syft(&run.syft, &target.syft_args()).await?,
    };
    let sbom = crate::ingest::sbom::parse(&bytes).context("reading the SBOM")?;
    let clients = GateClients::new(http, SCAN_OSV_BUDGET, SCAN_TOTAL_BUDGET);
    let now = crate::Clock::default().now();
    let report = scan(&clients, &run.target, &sbom, &run.opts, now).await?;
    if let Some(c) = run.opts.cache.clone() {
        blocking(move || c.prune()).await;
    }

    if let Some(p) = &run.sarif {
        std::fs::write(p, serde_json::to_vec_pretty(&output::sarif(&report))?)
            .with_context(|| format!("writing {}", p.display()))?;
    }
    if let Some(p) = &run.summary {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .and_then(|mut f| f.write_all(output::summary(&report).as_bytes()))
            .with_context(|| format!("writing {}", p.display()))?;
    }
    // Last: a JSON report on disk means every other output was written too.
    if let Some(p) = &run.json {
        std::fs::write(p, serde_json::to_vec_pretty(&report)?)
            .with_context(|| format!("writing {}", p.display()))?;
    }
    Ok(report)
}
