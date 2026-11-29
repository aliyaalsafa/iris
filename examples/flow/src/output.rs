//! Parquet output for the flow-feature pipeline.
//!
//! Two independent streams, each with its own pool of pinned writer threads:
//! - `snapshot`: per-flow snapshots + final label, sharded by snapshot depth
//! - `trace`: per-packet cumulative-bytes trace (optional)

mod aligned;
mod pool;
mod sink;
mod snapshot;
mod trace;

pub use snapshot::{FinalLabel, Snapshot, write_flow_batch};
pub use trace::{TraceRecord, write_trace_batch};

use std::path::PathBuf;
use std::sync::OnceLock;

use iris_core::CoreId;

static OUT_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Must be called before `init_writer`; later calls are ignored.
pub fn set_out_dir(dir: impl Into<PathBuf>) {
    let _ = OUT_DIR.set(dir.into());
}

fn out_path(name: &str) -> PathBuf {
    OUT_DIR
        .get_or_init(|| "/mnt/netdata".into())
        .join(name)
}

/// Writes `contents` to `name` in the output dir, next to the shards.
pub fn write_sidecar(name: &str, contents: &str) -> std::io::Result<PathBuf> {
    let path = out_path(name);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, contents)?;
    Ok(path)
}

pub fn init_writer(cores: Vec<CoreId>, trace: bool) {
    println!(
        "Writing parquet to {} (trace {})",
        out_path("").display(),
        if trace { "on" } else { "off" }
    );
    snapshot::start(&cores);
    if trace {
        trace::start(&cores);
    }
}

/// Drain all queues, stop the writer threads and finalize every file.
pub fn shutdown_writer() {
    pools().for_each(|p| p.shutdown());
}

pub fn print_stats() {
    let mut report = String::from("=== Writer Dispatcher Stats ===\n");
    pools().for_each(|p| p.report(&mut report));
    let failed = sink::failures();
    if failed.is_empty() {
        report.push_str("=== All parquet files written and fsynced ===\n");
    } else {
        report.push_str(&format!(
            "=== {} parquet write failures: these files may hold zeroed or \
             missing data ===\n",
            failed.len()
        ));
        failed.iter().for_each(|f| report.push_str(&format!("{f}\n")));
    }
    print!("{report}");
    let path = out_path("writer_stats.txt");
    match std::fs::write(&path, &report) {
        Ok(()) => println!("Wrote writer stats to {}", path.display()),
        Err(e) => eprintln!("warning: writing {}: {e}", path.display()),
    }
}

fn pools() -> impl Iterator<Item = &'static dyn pool::AnyPool> {
    [snapshot::pool(), trace::pool()].into_iter().flatten()
}
