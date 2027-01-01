//! Field-board benchmark harness for canon-rs issues #69 and #70.
//!
//! Measures the five performance lanes against the same generated
//! documents the canon field board uses (`scripts/competitor_bench.rb`
//! in moxml/canon):
//!
//! * **JCS** — parse + RFC 8785 canonical form at 100 KB / 1 MB / 10 MB.
//! * **deterministic CBOR** — parse + RFC 8949 §4.2.1 re-encode at
//!   50 KB / 200 KB.
//! * **JSON Lines** — canonical form at 100 KB / 1 MB, plus the
//!   streaming digest lane (`Jsonl.digest_io`).
//! * **RDFC-1.0** — canonical N-Quads at 50 KB / 200 KB.
//! * **XML C14N** — in-memory C14N 1.1 on the field-board fixture and
//!   the 100 KB / 1 MB / 10 MB documents; in-memory and streaming
//!   (`digest_io`) canonical digests on the fixture and at 10 MB (plus
//!   an optional 50 MB single-pass streaming row).
//!
//! Every lane is timed with process CPU time
//! (`CLOCK_PROCESS_CPUTIME_ID` on Unix, wall clock elsewhere) and the
//! best of several samples, so shared-host load does not distort the
//! numbers the way wall-clock means do. Each row also records a
//! checksum over the produced bytes so optimizations can be verified
//! byte-identical.
//!
//! Run:
//!
//! ```text
//! cargo run --release --features vendored --example field_board_bench
//! cargo run --release --features vendored --example field_board_bench -- --quick
//! cargo run --release --features vendored --example field_board_bench -- --competitors
//! ```
//!
//! `--competitors` also runs the same-run Python / Ruby field baselines
//! (`scripts/field_board_competitors.py`, `scripts/field_board_competitors.rb`)
//! over the same documents when their packages are installed (`jcs`,
//! `canonicaljson`, `cbor2`, `nokogiri`).
//!
//! `--lane <name>` restricts the run to `jcs`, `cbor`, `jsonl`, `rdfc`,
//! `xml`, or `stream` (comma-separated). `--stream-large` adds the 50 MB
//! single-pass streaming row. `--docs-dir <path>` sets where the
//! generated documents are cached (default `target/field-board-docs`,
//! gitignored).

use std::env;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
#[cfg(not(unix))]
use std::time::Instant;

use canon_rs::{
    canonical_digest, canonical_form, cbor_canonical_form, digest_io, jcs_canonicalize,
    jsonl_canonical_form, jsonl_digest_io, rdfc_canonicalize, Format,
};
use sha2::{Digest as _, Sha256};

const FIXTURE_NAME: &str = "isodoc-figures-spec-1-prex.xml";
const FIXTURE_PATH: &str = "tests/fixtures/xml/isodoc-figures-spec-1-prex.xml";

// --- process CPU clock ----------------------------------------------------

#[cfg(unix)]
fn cpu_now() -> Duration {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    #[cfg(target_os = "macos")]
    const CLOCK_PROCESS_CPUTIME_ID: i32 = 12;
    #[cfg(not(target_os = "macos"))]
    const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
    extern "C" {
        fn clock_gettime(clock_id: i32, tp: *mut Timespec) -> i32;
    }
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `clock_gettime` writes the elapsed process CPU time into
    // the valid `Timespec` pointer; a non-zero return leaves it zeroed.
    let rc = unsafe { clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return Duration::ZERO;
    }
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

#[cfg(not(unix))]
fn cpu_now() -> Duration {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

// --- document generators (identical to moxml/canon competitor_bench) -----

fn xml_document(target_bytes: usize) -> String {
    let count = (target_bytes / 82).max(1);
    let mut out = String::with_capacity(target_bytes + 128);
    out.push_str("<root>");
    for i in 0..count {
        let _ = write!(
            out,
            "<item id=\"{i}\" kind=\"alpha\"><name>value {i}</name><value>{}</value><flag>true</flag></item>",
            i * 7
        );
    }
    out.push_str("</root>");
    out
}

fn json_document(target_bytes: usize) -> String {
    let count = (target_bytes / 42).max(1);
    let mut out = String::with_capacity(target_bytes + 512);
    out.push_str("{\"items\":[");
    for i in 0..count {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"id\":{i},\"name\":\"alpha\",\"value\":{},\"flag\":true}}",
            i * 7
        );
    }
    out.push_str("]}");
    out
}

fn jsonl_document(target_bytes: usize) -> String {
    let count = (target_bytes / 40).max(1);
    let mut out = String::with_capacity(target_bytes + 128);
    for i in 0..count {
        let _ = writeln!(
            out,
            "{{\"value\":{},\"name\":\"alpha\",\"flag\":true,\"id\":{i}}}",
            i * 7
        );
    }
    out
}

fn cbor_head(out: &mut Vec<u8>, major: u8, count: u64) {
    let tag = major << 5;
    if count < 24 {
        out.push(tag | count as u8);
    } else if count < 256 {
        out.push(tag | 24);
        out.push(count as u8);
    } else if count < 65_536 {
        out.push(tag | 25);
        out.extend_from_slice(&(count as u16).to_be_bytes());
    } else {
        out.push(tag | 26);
        out.extend_from_slice(&(count as u32).to_be_bytes());
    }
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

fn cbor_document(target_bytes: usize) -> Vec<u8> {
    let count = (target_bytes / 62).max(1);
    let mut out = Vec::with_capacity(target_bytes + 64);
    cbor_head(&mut out, 4, count as u64);
    for i in 0..count {
        let i = i as u64;
        // Reversed key order: valid CBOR whose deterministic form must
        // reorder the map entries (RFC 8949 §4.2.1).
        cbor_head(&mut out, 5, 4);
        cbor_text(&mut out, "value");
        cbor_head(&mut out, 0, i * 7);
        cbor_text(&mut out, "name");
        cbor_text(&mut out, "alpha");
        cbor_text(&mut out, "flag");
        out.push(0xf5);
        cbor_text(&mut out, "id");
        cbor_head(&mut out, 0, i);
    }
    out
}

fn rdfc_document(target_bytes: usize) -> String {
    let count = (target_bytes / 65).max(1);
    let mut out = String::with_capacity(target_bytes + 256);
    for i in 0..count {
        let next = (i + 1) % count;
        let _ = write!(
            out,
            "_:b{i} <urn:p:name> \"value {i}\" .\n_:b{i} <urn:p:next> _:b{next} .\n"
        );
    }
    out
}

// --- timing ---------------------------------------------------------------

const SAMPLE_BYTES: usize = 8;

struct Sample {
    lane: String,
    doc: String,
    bytes: usize,
    best_ns: f64,
    check: String,
}

impl Sample {
    fn ms(&self) -> f64 {
        self.best_ns / 1e6
    }

    fn ops_per_sec(&self) -> f64 {
        1e9 / self.best_ns
    }

    fn mb_per_sec(&self) -> f64 {
        self.bytes as f64 * 1e3 / self.best_ns
    }
}

fn check_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(SAMPLE_BYTES * 2);
    for byte in &digest[..SAMPLE_BYTES] {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Runs `f` (one full lane operation) with a warm-up and consecutive
/// process-CPU-time samples, returning the best (minimum) sample. The
/// produced bytes of the first call feed the row checksum.
fn time_lane<F, R, E>(
    lane: &str,
    doc: &str,
    bytes: usize,
    quick: bool,
    mut f: F,
) -> Result<Sample, E>
where
    F: FnMut() -> Result<R, E>,
    R: AsRef<[u8]>,
    E: std::fmt::Display,
{
    let first = f()?;
    let check = check_hex(first.as_ref());
    drop(first);
    // Warm-up call (the field board runs a warm-up window before sampling).
    let warm = f()?;
    drop(warm);
    let min_samples = if quick { 2 } else { 3 };
    let max_samples = if quick { 3 } else { 9 };
    let budget = Duration::from_secs_f64(if quick { 0.4 } else { 1.2 });
    let mut best = f64::INFINITY;
    let mut total = Duration::ZERO;
    let mut samples = 0usize;
    while samples < max_samples && (samples < min_samples || total < budget) {
        let start = cpu_now();
        let output = f()?;
        let elapsed = cpu_now().saturating_sub(start);
        black_box(output.as_ref());
        drop(output);
        let ns = elapsed.as_nanos() as f64;
        if ns < best {
            best = ns;
        }
        total += elapsed;
        samples += 1;
    }
    Ok(Sample {
        lane: lane.to_string(),
        doc: doc.to_string(),
        bytes,
        best_ns: best,
        check,
    })
}

// --- same-run competitor baselines ---------------------------------------

struct CompetitorRow {
    lane: String,
    doc: String,
    bytes: usize,
    best_ns: f64,
    check: String,
}

struct Note {
    text: String,
}

impl Note {
    fn new(text: impl Into<String>) -> Self {
        Note { text: text.into() }
    }
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn run_competitor(
    script: &Path,
    lane: &str,
    doc: &str,
    doc_path: &Path,
    notes: &mut Vec<Note>,
) -> Option<CompetitorRow> {
    let interpreter = match script.extension().and_then(|ext| ext.to_str()) {
        Some("py") => "python3",
        Some("rb") => "ruby",
        _ => return None,
    };
    let output = match Command::new(interpreter)
        .arg(script)
        .arg(lane)
        .arg(doc_path)
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            notes.push(Note::new(format!(
                "{lane} ({doc}): {interpreter} not runnable: {error}"
            )));
            return None;
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr.trim().lines().last().unwrap_or("failed").to_string();
        notes.push(Note::new(format!("{lane} ({doc}): unavailable ({reason})")));
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut fields = stdout.trim().split('\t');
    let parsed_lane = fields.next().unwrap_or_default().to_string();
    let best_ms: f64 = fields
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(f64::NAN);
    let _output_bytes = fields.next();
    let check = fields.next().unwrap_or_default().to_string();
    if parsed_lane.is_empty() || !best_ms.is_finite() {
        notes.push(Note::new(format!(
            "{lane} ({doc}): unexpected baseline output {stdout:?}"
        )));
        return None;
    }
    // Report the input document size for throughput (the competitor
    // scripts print their output length, which is not comparable across
    // digest/canonical-form lanes).
    let bytes = fs::metadata(doc_path)
        .map(|meta| meta.len() as usize)
        .unwrap_or(0);
    Some(CompetitorRow {
        lane: lane.to_string(),
        doc: doc.to_string(),
        bytes,
        best_ns: best_ms * 1e6,
        check,
    })
}

// --- report ---------------------------------------------------------------

struct Report {
    samples: Vec<Sample>,
    competitors: Vec<CompetitorRow>,
    notes: Vec<Note>,
    ratios: Vec<RatioRow>,
}

struct RatioRow {
    lane: String,
    doc: String,
    ratio: f64,
    best_competitor: String,
}

impl Report {
    fn new() -> Self {
        Report {
            samples: Vec::new(),
            competitors: Vec::new(),
            notes: Vec::new(),
            ratios: Vec::new(),
        }
    }

    fn print(&self) {
        let header = format!(
            "{:<44} {:<32} {:>10} {:>11} {:>12} {:>10} {:>18}",
            "lane", "doc", "bytes", "best_ms", "ops/s", "MB/s", "check"
        );
        println!("{header}");
        println!("{}", "-".repeat(header.len()));
        print_sample_table(&self.samples);
        if !self.competitors.is_empty() {
            println!();
            println!("== same-run competitor baselines ==");
            let header = format!(
                "{:<44} {:<32} {:>10} {:>11} {:>12} {:>10} {:>18}",
                "lane", "doc", "bytes", "best_ms", "ops/s", "MB/s", "check"
            );
            println!("{header}");
            println!("{}", "-".repeat(header.len()));
            for row in &self.competitors {
                println!(
                    "{:<44} {:<32} {:>10} {:>11.4} {:>12.1} {:>10.2} {:>18}",
                    row.lane,
                    row.doc,
                    row.bytes,
                    row.best_ns / 1e6,
                    1e9 / row.best_ns,
                    row.bytes as f64 * 1e3 / row.best_ns,
                    row.check
                );
            }
        }
        if !self.ratios.is_empty() {
            println!();
            println!("== canon-rs vs best same-run competitor (field-board ratio) ==");
            for row in &self.ratios {
                println!(
                    "{:<12} {:<46} {:>8.2}x  (best competitor: {})",
                    row.lane, row.doc, row.ratio, row.best_competitor
                );
            }
        }
        if !self.notes.is_empty() {
            println!();
            for note in &self.notes {
                println!("note: {}", note.text);
            }
        }
    }
}

fn print_sample_table(samples: &[Sample]) {
    for sample in samples {
        println!(
            "{:<44} {:<32} {:>10} {:>11.4} {:>12.1} {:>10.2} {:>18}",
            sample.lane,
            sample.doc,
            sample.bytes,
            sample.ms(),
            sample.ops_per_sec(),
            sample.mb_per_sec(),
            sample.check
        );
    }
}

/// Runs the same-run competitor baselines for one row (when enabled).
fn competitors_for(
    enabled: bool,
    competitions: &[(&str, &Path, &str)],
    doc: &str,
    doc_path: &Path,
    notes: &mut Vec<Note>,
) -> Vec<CompetitorRow> {
    if !enabled {
        return Vec::new();
    }
    let mut rows = Vec::new();
    for &(lane, script, script_lane) in competitions {
        if let Some(row) = run_competitor(script, script_lane, doc, doc_path, notes) {
            let mut row = row;
            row.lane = lane.to_string();
            rows.push(row);
        }
    }
    rows
}

fn add_ratio(
    report: &mut Report,
    lane: &str,
    doc: &str,
    headline: &Sample,
    competitors: &[CompetitorRow],
) {
    let Some(best) = competitors.iter().min_by(|a, b| {
        a.best_ns
            .partial_cmp(&b.best_ns)
            .unwrap_or(std::cmp::Ordering::Equal)
    }) else {
        return;
    };
    report.ratios.push(RatioRow {
        lane: lane.to_string(),
        doc: doc.to_string(),
        ratio: best.best_ns / headline.best_ns,
        best_competitor: best.lane.clone(),
    });
}

// --- main -----------------------------------------------------------------

fn write_doc(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    Ok(())
}

fn doc_path(docs_dir: &Path, stem: &str, ext: &str) -> PathBuf {
    docs_dir.join(format!("{stem}.{ext}"))
}

#[allow(clippy::too_many_lines)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut quick = false;
    let mut with_competitors = false;
    let mut stream_large = false;
    let mut lane_filter: Option<String> = None;
    let mut docs_dir = manifest_dir().join("target/field-board-docs");
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--quick" => quick = true,
            "--competitors" => with_competitors = true,
            "--stream-large" => stream_large = true,
            "--lane" => {
                index += 1;
                lane_filter = Some(
                    args.get(index)
                        .ok_or("--lane requires a lane name")?
                        .clone(),
                );
            }
            "--docs-dir" => {
                index += 1;
                docs_dir = PathBuf::from(args.get(index).ok_or("--docs-dir requires a path")?);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
        index += 1;
    }
    let include = |name: &str| match lane_filter.as_deref() {
        None => true,
        Some(filter) => filter == "all" || filter.split(',').any(|part| part.trim() == name),
    };
    let xml_lane = include("xml") || include("stream");
    let stream_only = include("stream") && !include("xml");
    fs::create_dir_all(&docs_dir)?;

    let scripts = manifest_dir().join("scripts");
    let py_script = scripts.join("field_board_competitors.py");
    let rb_script = scripts.join("field_board_competitors.rb");
    let fixture = manifest_dir().join(FIXTURE_PATH);
    let mut report = Report::new();
    let mut notes = Vec::new();

    let fixture_bytes = if xml_lane {
        fs::read(&fixture)?
    } else {
        Vec::new()
    };
    let fixture_doc = format!("fixture: {FIXTURE_NAME}");

    // --- JCS -------------------------------------------------------------
    if include("jcs") {
        let competitions = [
            ("jcs (Python)", py_script.as_path(), "jcs"),
            (
                "canonicaljson (Python)",
                py_script.as_path(),
                "canonicaljson",
            ),
        ];
        for (label, target) in [
            ("100 KB", 100_000usize),
            ("1 MB", 1_000_000),
            ("10 MB", 10_000_000),
        ] {
            let path = doc_path(&docs_dir, &format!("doc-{target}"), "json");
            let text = json_document(target);
            write_doc(&path, text.as_bytes())?;
            let sample = time_lane("canon-rs (JCS)", label, text.len(), quick, || {
                Ok::<Vec<u8>, Box<dyn std::error::Error>>(jcs_canonicalize(&text)?.into_bytes())
            })?;
            let comps = competitors_for(with_competitors, &competitions, label, &path, &mut notes);
            add_ratio(&mut report, "JCS", label, &sample, &comps);
            report.samples.push(sample);
            report.competitors.extend(comps);
        }
    }

    // --- deterministic CBOR ---------------------------------------------
    if include("cbor") {
        let competitions = [(
            "cbor2 canonical=True (Python)",
            py_script.as_path(),
            "cbor2",
        )];
        for (label, target) in [("50 KB", 50_000usize), ("200 KB", 200_000)] {
            let path = doc_path(&docs_dir, &format!("doc-{target}"), "cbor");
            let data = cbor_document(target);
            write_doc(&path, &data)?;
            let sample = time_lane(
                "canon-rs (deterministic CBOR)",
                label,
                data.len(),
                quick,
                || Ok::<Vec<u8>, Box<dyn std::error::Error>>(cbor_canonical_form(&data)?),
            )?;
            let comps = competitors_for(with_competitors, &competitions, label, &path, &mut notes);
            add_ratio(&mut report, "CBOR", label, &sample, &comps);
            report.samples.push(sample);
            report.competitors.extend(comps);
        }
    }

    // --- JSON Lines ------------------------------------------------------
    if include("jsonl") {
        let competitions = [(
            "python json.loads + json.dumps(sort_keys)",
            py_script.as_path(),
            "jsonl",
        )];
        for (label, target) in [("100 KB", 100_000usize), ("1 MB", 1_000_000)] {
            let path = doc_path(&docs_dir, &format!("doc-{target}"), "jsonl");
            let text = jsonl_document(target);
            write_doc(&path, text.as_bytes())?;
            let sample = time_lane("canon-rs (JSON Lines)", label, text.len(), quick, || {
                Ok::<Vec<u8>, Box<dyn std::error::Error>>(jsonl_canonical_form(&text)?.into_bytes())
            })?;
            let comps = competitors_for(with_competitors, &competitions, label, &path, &mut notes);
            add_ratio(&mut report, "JSONL", label, &sample, &comps);
            report.samples.push(sample);
            report.competitors.extend(comps);
            let digest = time_lane(
                "canon-rs (Jsonl.digest_io, streaming digest)",
                label,
                text.len(),
                quick,
                || {
                    let file = File::open(&path)?;
                    Ok::<Vec<u8>, Box<dyn std::error::Error>>(jsonl_digest_io(file)?.into_bytes())
                },
            )?;
            report.samples.push(digest);
        }
    }

    // --- RDFC-1.0 --------------------------------------------------------
    if include("rdfc") {
        for (label, target) in [("50 KB", 50_000usize), ("200 KB", 200_000)] {
            let path = doc_path(&docs_dir, &format!("doc-{target}"), "nq");
            let text = rdfc_document(target);
            write_doc(&path, text.as_bytes())?;
            let sample = time_lane("canon-rs (RDFC-1.0)", label, text.len(), quick, || {
                Ok::<Vec<u8>, Box<dyn std::error::Error>>(rdfc_canonicalize(&text)?.into_bytes())
            })?;
            report.samples.push(sample);
        }
    }

    // --- XML C14N --------------------------------------------------------
    if xml_lane && !stream_only {
        let competitions = [(
            "nokogiri (libxml2 C14N 1.1)",
            rb_script.as_path(),
            "nokogiri-c14n",
        )];
        let mut xml_docs: Vec<(String, PathBuf)> = Vec::new();
        if include("xml") {
            for (label, target) in [
                ("100 KB", 100_000usize),
                ("1 MB", 1_000_000),
                ("10 MB", 10_000_000),
            ] {
                let path = doc_path(&docs_dir, &format!("doc-{target}"), "xml");
                let text = xml_document(target);
                write_doc(&path, text.as_bytes())?;
                xml_docs.push((label.to_string(), path));
            }
        }
        let fixture_text = String::from_utf8_lossy(&fixture_bytes).into_owned();
        let fixture_sample = time_lane(
            "canon-rs (in-memory C14N 1.1)",
            &fixture_doc,
            fixture_bytes.len(),
            quick,
            || {
                Ok::<Vec<u8>, Box<dyn std::error::Error>>(
                    canonical_form(Format::Xml, &fixture_text)?.into_bytes(),
                )
            },
        )?;
        let comps = competitors_for(
            with_competitors,
            &competitions,
            &fixture_doc,
            &fixture,
            &mut notes,
        );
        add_ratio(
            &mut report,
            "XML C14N",
            &fixture_doc,
            &fixture_sample,
            &comps,
        );
        report.samples.push(fixture_sample);
        report.competitors.extend(comps);
        for (label, path) in &xml_docs {
            let text = fs::read_to_string(path)?;
            let sample = time_lane(
                "canon-rs (in-memory C14N 1.1)",
                label,
                text.len(),
                quick,
                || {
                    Ok::<Vec<u8>, Box<dyn std::error::Error>>(
                        canonical_form(Format::Xml, &text)?.into_bytes(),
                    )
                },
            )?;
            let comps = competitors_for(with_competitors, &competitions, label, path, &mut notes);
            add_ratio(&mut report, "XML C14N", label, &sample, &comps);
            report.samples.push(sample);
            report.competitors.extend(comps);
        }
    }

    // --- XML canonical digest (in-memory vs streaming) --------------------
    if xml_lane {
        let digest_competitions = [(
            "libxml2 canonical bytes + OpenSSL",
            rb_script.as_path(),
            "nokogiri-digest",
        )];
        let mut stream_docs: Vec<(String, PathBuf, Vec<u8>)> = Vec::new();
        {
            let path = doc_path(&docs_dir, "doc-10000000", "xml");
            if !path.exists() {
                let text = xml_document(10_000_000);
                write_doc(&path, text.as_bytes())?;
            }
            let bytes = fs::read(&path)?;
            stream_docs.push(("10 MB".to_string(), path, bytes));
        }
        if stream_large {
            let path = doc_path(&docs_dir, "doc-50000000", "xml");
            if !path.exists() {
                let text = xml_document(50_000_000);
                write_doc(&path, text.as_bytes())?;
            }
            let bytes = fs::read(&path)?;
            stream_docs.push(("50 MB".to_string(), path, bytes));
        }
        // The fixture row (both streaming and in-memory digest).
        if include("xml") || include("stream") {
            let streaming = time_lane(
                "canon-rs (digest_io, streaming)",
                &fixture_doc,
                fixture_bytes.len(),
                quick,
                || {
                    let file = File::open(&fixture)?;
                    Ok::<Vec<u8>, Box<dyn std::error::Error>>(
                        digest_io(file, Format::Xml)?.into_bytes(),
                    )
                },
            )?;
            let comps = competitors_for(
                with_competitors,
                &digest_competitions,
                &fixture_doc,
                &fixture,
                &mut notes,
            );
            add_ratio(
                &mut report,
                "XML digest stream",
                &fixture_doc,
                &streaming,
                &comps,
            );
            report.samples.push(streaming);
            if include("xml") {
                let fixture_text = String::from_utf8_lossy(&fixture_bytes).into_owned();
                let in_memory = time_lane(
                    "canon-rs (Digest, in-memory)",
                    &fixture_doc,
                    fixture_bytes.len(),
                    quick,
                    || {
                        Ok::<Vec<u8>, Box<dyn std::error::Error>>(
                            canonical_digest(Format::Xml, &fixture_text)?.into_bytes(),
                        )
                    },
                )?;
                report.samples.push(in_memory);
            }
            report.competitors.extend(comps);
        }
        for (label, path, bytes) in &stream_docs {
            let streaming = time_lane(
                "canon-rs (digest_io, streaming)",
                label,
                bytes.len(),
                quick,
                || {
                    let file = File::open(path)?;
                    Ok::<Vec<u8>, Box<dyn std::error::Error>>(
                        digest_io(file, Format::Xml)?.into_bytes(),
                    )
                },
            )?;
            let comps = if label == "50 MB" {
                // The 50 MB row is a streaming-only single-pass row on
                // the field board: the in-memory lanes hold the whole
                // tree and are not run there.
                Vec::new()
            } else {
                competitors_for(
                    with_competitors,
                    &digest_competitions,
                    label,
                    path,
                    &mut notes,
                )
            };
            add_ratio(&mut report, "XML digest stream", label, &streaming, &comps);
            report.samples.push(streaming);
            report.competitors.extend(comps);
            if include("xml") && label != "50 MB" {
                let text = String::from_utf8_lossy(bytes).into_owned();
                let in_memory = time_lane(
                    "canon-rs (Digest, in-memory)",
                    label,
                    bytes.len(),
                    quick,
                    || {
                        Ok::<Vec<u8>, Box<dyn std::error::Error>>(
                            canonical_digest(Format::Xml, &text)?.into_bytes(),
                        )
                    },
                )?;
                report.samples.push(in_memory);
            }
        }
    }

    report.notes = notes;
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(0);
    println!(
        "canon-rs {} field-board benchmark ({} {}, {} CPUs, best-of-N process CPU time)",
        env!("CARGO_PKG_VERSION"),
        env::consts::OS,
        env::consts::ARCH,
        cpus
    );
    report.print();
    Ok(())
}
