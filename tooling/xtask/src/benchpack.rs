use crate::symbols::SymbolSet;
use fs2::available_space;
use kernel_abi::bench_archive::{
    BENCH_ARCHIVE_EXTENSION, BENCH_ARCHIVE_FORMAT, BenchArchiveRecordKind, BenchArchiveRecordMeta,
    MAX_TRACE_INDEX, MAX_TRACE_PAYLOAD, MAX_TRACE_RECORD, MAX_TRACE_REGIONS, fnv1a_update,
};
use serde::Deserialize;
use serde_json::{Value, from_slice, json, to_vec};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::Path;
use tempfile::NamedTempFile;

pub struct Capture<'a> {
    pub output_id: &'a str,
    pub suite: &'a str,
    pub cpus: usize,
    pub repetition: usize,
    pub symbols: &'a SymbolSet,
}

#[derive(Deserialize)]
struct TraceReady {
    version: u32,
    index_bytes: u64,
    index_hash: u64,
    payload_bytes: u64,
    region_count: usize,
}

#[derive(Deserialize)]
struct Trace {
    schema: String,
    output_id: String,
    suite: String,
    run_id: u32,
    cpus: usize,
    repetition: usize,
    debug: Option<Descriptor>,
    regions: Vec<Region>,
}

#[derive(Deserialize)]
struct Region {
    ordinal: u32,
    case: String,
    label: String,
    trial: u32,
    start_ns: u64,
    to_ns: u64,
    quality: Quality,
    records: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct Quality {
    samples_dropped: u64,
    samples_overwritten: u64,
    sampling_truncated: bool,
    spans_dropped: u64,
    metrics_dropped: u64,
    unmatched_spans: u64,
}

#[derive(Deserialize)]
struct Descriptor {
    kind: String,
    chunk: u32,
    offset: u64,
    length: u64,
    hash: u64,
    timestamp_ns: u64,
}

impl Descriptor {
    fn read(&self, source: &mut impl Read, offset: &mut u64, limit: u64) -> Result<Vec<u8>, Box<dyn Error>> {
        let end = self
            .offset
            .checked_add(self.length)
            .ok_or("Trace offset overflow")?;
        if self.offset != *offset || !(1..=MAX_TRACE_RECORD).contains(&self.length) || end > limit {
            return Err(format!("Invalid {} extent at offset {}", self.kind, self.offset).into());
        }
        let mut bytes = vec![0; self.length as usize];
        source.read_exact(&mut bytes)?;
        if BENCH_ARCHIVE_FORMAT.hash_bytes(&bytes) != self.hash {
            return Err(format!("Checksum failed for {} at offset {}", self.kind, self.offset).into());
        }
        *offset = end;
        Ok(bytes)
    }
}

struct Archive {
    output: BufWriter<File>,
    digest: Sha256,
    sequence: u64,
    json_bytes: u64,
}

impl Archive {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.output.write_all(bytes)?;
        self.digest.update(bytes);
        Ok(())
    }

    fn header(
        &mut self,
        path: &str,
        kind: BenchArchiveRecordKind,
        timestamp_ns: u64,
        data_len: u64,
        data_hash: u64,
    ) -> Result<(), Box<dyn Error>> {
        if self.sequence >= 250_000 {
            return Err("Archive exceeds the 250,000 record limit".into());
        }
        self.sequence += 1;
        if kind != BenchArchiveRecordKind::Data {
            self.json_bytes = self
                .json_bytes
                .checked_add(data_len)
                .ok_or("Metadata size overflow")?;
            if data_len > MAX_TRACE_RECORD || self.json_bytes > 256 * 1024 * 1024 {
                return Err("Archive metadata exceeds the Studio limit".into());
            }
        }
        let meta = BenchArchiveRecordMeta {
            kind,
            flags: 0,
            path_len: path.len().try_into()?,
            data_len,
            sequence: self.sequence,
            timestamp_ns,
            path_hash: BENCH_ARCHIVE_FORMAT.hash_bytes(path.as_bytes()),
            data_hash,
        };
        self.write(&BENCH_ARCHIVE_FORMAT.record_header(meta))?;
        self.write(path.as_bytes())?;
        Ok(())
    }

    fn record(
        &mut self,
        path: &str,
        kind: BenchArchiveRecordKind,
        timestamp_ns: u64,
        bytes: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        self.header(
            path,
            kind,
            timestamp_ns,
            bytes.len() as u64,
            BENCH_ARCHIVE_FORMAT.hash_bytes(bytes),
        )?;
        self.write(bytes)?;
        Ok(())
    }
}

impl Capture<'_> {
    pub fn check_start(&self, start: &Value) -> Result<(), String> {
        if start["benchpack_version"] != 1
            || start["capture_status"] != "armed"
            || start["instrumented"] != true
            || start["benchpack_suite"] != self.suite
            || start["output_id"] != self.output_id
            || start["output_transport"] != "disk"
            || start["cpu_count"] != self.cpus
            || start["repetition"] != self.repetition
            || start["pgo"] != false
            || start["suite_count"] != 1
            || start["suites"].as_array().is_none_or(|suites| suites.len() != 1)
            || start["suites"][0]["name"] != self.suite
            || start["requested_suites"] != json!([self.suite])
            || start["requested_tags"] != json!([])
        {
            return Err(format!(
                "Boot {} did not acknowledge benchpack v1 for {}. Check the suite and rebuild the image.",
                self.output_id, self.suite
            ));
        }
        Ok(())
    }

    pub fn publish(
        &self,
        directory: &Path,
        index: impl Read,
        payload: impl Read,
        ready: &Value,
        status: &str,
        cases: &BTreeSet<&str>,
    ) -> Result<String, Box<dyn Error>> {
        let ready = TraceReady::deserialize(ready)?;
        if ready.version != 1
            || !(1..=MAX_TRACE_INDEX).contains(&ready.index_bytes)
            || ready.payload_bytes > MAX_TRACE_PAYLOAD
            || !(1..=MAX_TRACE_REGIONS).contains(&ready.region_count)
        {
            return Err("Invalid trace_ready version, size or region count".into());
        }
        let mut bytes = Vec::with_capacity(ready.index_bytes as usize);
        index.take(ready.index_bytes + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != ready.index_bytes
            || BENCH_ARCHIVE_FORMAT.hash_bytes(&bytes) != ready.index_hash
        {
            return Err("trace.json length or checksum mismatch".into());
        }
        let trace: Trace = from_slice(&bytes)?;
        drop(bytes);
        if trace.schema != "rustos.bench-trace.v1"
            || trace.output_id != self.output_id
            || trace.suite != self.suite
            || trace.run_id == 0
            || trace.cpus != self.cpus
            || trace.repetition != self.repetition
            || trace.regions.len() != ready.region_count
        {
            return Err("Trace identity or region count differs from this boot".into());
        }
        let mut offset = 0;
        let mut payload = BufReader::new(payload);
        let mut debug = if let Some(desc) = &trace.debug {
            if desc.kind != "debug" || desc.chunk != 0 {
                return Err("Invalid shared module snapshot".into());
            }
            let bytes = desc.read(&mut payload, &mut offset, ready.payload_bytes)?;
            let metadata: Value = from_slice(&bytes)?;
            if !metadata["modules"].is_array() || metadata["run_id"] != trace.run_id {
                return Err("Invalid debug metadata".into());
            }
            Some(metadata)
        } else {
            None
        };
        let symbol_bytes = self
            .symbols
            .blobs
            .iter()
            .try_fold(0u64, |total, blob| total.checked_add(blob.size))
            .ok_or("Symbol length overflow")?;
        if symbol_bytes > 2 * 1024 * 1024 * 1024 || self.symbols.blobs.len() > 2048 {
            return Err("Symbol set exceeds the archive limits".into());
        }
        let required =
            ready.payload_bytes + ready.index_bytes + symbol_bytes + offset * (ready.region_count as u64 - 1);
        if available_space(directory)? < required {
            return Err(format!("Insufficient disk space for a {required}-byte archive").into());
        }
        let link = format!("packs/{}{BENCH_ARCHIVE_EXTENSION}", self.output_id);
        let target = directory.join(&link);
        let (output, temp) = NamedTempFile::new_in(directory.join("packs"))?.into_parts();
        let mut archive = Archive {
            output: BufWriter::with_capacity(128 * 1024, output),
            digest: Sha256::new(),
            sequence: 0,
            json_bytes: 0,
        };
        archive.write(&BENCH_ARCHIVE_FORMAT.file_header())?;
        let mut last_end = 0;
        let run = trace.run_id;
        for (position, region) in trace.regions.iter().enumerate() {
            let id = region.ordinal;
            if id as usize != position + 1
                || !cases.contains(region.case.as_str())
                || region.case.len() > 128
                || region.label.is_empty()
                || region.label.len() > 128
                || region.start_ns < last_end
                || region.to_ns < region.start_ns
                || region.quality.samples_overwritten != 0
            {
                return Err(format!("Invalid trace region at position {}", position + 1).into());
            }
            last_end = region.to_ns;
            let window = format!("region_{id:06}");
            let prefix = format!("windows/{window}/runs/run_{run:06}/persists/persist_{id:06}");
            let previous = archive.sequence;
            if let Some(metadata) = &mut debug {
                metadata["start_ns"] = json!(region.start_ns);
                metadata["to_ns"] = json!(region.to_ns);
                let encoded = to_vec(metadata)?;
                archive.record(
                    &format!("{prefix}/debug_metadata.json"),
                    BenchArchiveRecordKind::Manifest,
                    region.start_ns,
                    &encoded,
                )?;
            }
            let mut keys = BTreeSet::new();
            for desc in &region.records {
                let name = match desc.kind.as_str() {
                    "samples" => "samples.pb",
                    "spans" => "spans.csv",
                    "memory" => "memory.csv",
                    _ => return Err(format!("Invalid trace stream {}", desc.kind).into()),
                };
                if !keys.insert((desc.chunk, name)) {
                    return Err(format!("Duplicate {name} in region {id}, chunk {}", desc.chunk).into());
                }
                let data = desc.read(&mut payload, &mut offset, ready.payload_bytes)?;
                let path = format!("{prefix}/chunks/chunk_{:06}/avg/{name}", desc.chunk);
                archive.record(&path, BenchArchiveRecordKind::Data, desc.timestamp_ns, &data)?;
            }
            let quality = &region.quality;
            let commit = json!({
                "schema": "rustos.benchpack.persist.v2",
                "window": window, "run_id": run, "persist_id": id,
                "start_ns": region.start_ns, "to_ns": region.to_ns, "ncores": self.cpus,
                "disable_per_core": true, "log_samples": true, "log_spans": true,
                "log_mem_on_persist": true, "sample_format": "protobuf:BenchSampleChunkProto",
                "overflow_policy": "drop_and_count", "overflow_policy_raw": 1,
                "samples_dropped": quality.samples_dropped, "samples_overwritten": quality.samples_overwritten,
                "sampling_truncated": quality.sampling_truncated, "spans_dropped": quality.spans_dropped,
                "metrics_dropped": quality.metrics_dropped, "unmatched_spans": quality.unmatched_spans,
                "pause_intervals": [], "pause_count": 0, "pause_flush_ns": 0,
                "logical_time_compacted": false, "perturbed_by_worker": false,
                "data_record_count": archive.sequence - previous,
                "capture": {
                    "output_id": self.output_id, "suite": self.suite, "case": region.case,
                    "label": region.label, "trial": region.trial, "ordinal": id, "cpus": self.cpus,
                    "repetition": self.repetition, "status": status, "instrumented": true,
                    "boot_sha256": self.symbols.boot_sha256, "set_id": self.symbols.set_id,
                    "symbols": self.symbols.mode,
                }
            });
            archive.record(
                &format!("{prefix}/persist_commit.json"),
                BenchArchiveRecordKind::PersistCommit,
                region.to_ns,
                &to_vec(&commit)?,
            )?;
        }
        if offset != ready.payload_bytes || payload.read(&mut [0])? != 0 {
            return Err("Unexpected trace.bin length".into());
        }
        if self.symbols.mode != "none" {
            let first = &trace.regions[0];
            let id = ready.region_count + 1;
            let prefix = format!("windows/region_000001/runs/run_{run:06}/persists/persist_{id:06}");
            let previous = archive.sequence;
            let index = self.symbols.index(self.output_id)?;
            if index.len() > 1024 * 1024 {
                return Err("Symbol index exceeds 1 MiB".into());
            }
            archive.record(
                &format!("{prefix}/symbols/index.json"),
                BenchArchiveRecordKind::Manifest,
                first.to_ns,
                &index,
            )?;
            let mut buffer = vec![0u8; 128 * 1024];
            let mut included = BTreeSet::new();
            for blob in &self.symbols.blobs {
                if blob.sha256.len() != 64
                    || !blob.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                    || !included.insert(&blob.sha256)
                    || !(1..=512 * 1024 * 1024).contains(&blob.size)
                {
                    return Err("Invalid or duplicate embedded symbol".into());
                }
                let mut file = File::open(&blob.path)?;
                if file.metadata()?.len() != blob.size {
                    return Err(format!("Symbol file size changed: {}", blob.path.display()).into());
                }
                let path = format!("{prefix}/symbols/blobs/{}.bin", blob.sha256);
                let mut hash = BENCH_ARCHIVE_FORMAT.hash_bytes(&[]);
                let mut remaining = blob.size;
                while remaining > 0 {
                    let count = remaining.min(buffer.len() as u64) as usize;
                    file.read_exact(&mut buffer[..count])?;
                    hash = fnv1a_update(hash, &buffer[..count]);
                    remaining -= count as u64;
                }
                archive.header(&path, BenchArchiveRecordKind::Data, first.to_ns, blob.size, hash)?;
                file.rewind()?;
                let mut digest = Sha256::new();
                let mut written_hash = BENCH_ARCHIVE_FORMAT.hash_bytes(&[]);
                let mut remaining = blob.size;
                while remaining > 0 {
                    let count = remaining.min(buffer.len() as u64) as usize;
                    file.read_exact(&mut buffer[..count])?;
                    digest.update(&buffer[..count]);
                    written_hash = fnv1a_update(written_hash, &buffer[..count]);
                    archive.write(&buffer[..count])?;
                    remaining -= count as u64;
                }
                if written_hash != hash
                    || format!("{:x}", digest.finalize()) != blob.sha256
                    || file.read(&mut [0])? != 0
                {
                    return Err(format!("Symbol digest changed: {}", blob.path.display()).into());
                }
            }
            let commit = json!({
                "schema": "rustos.benchpack.persist.v2", "purpose": "symbols",
                "window": "region_000001", "run_id": run, "persist_id": id,
                "start_ns": first.start_ns, "to_ns": first.to_ns, "ncores": self.cpus,
                "data_record_count": archive.sequence - previous,
            });
            archive.record(
                &format!("{prefix}/persist_commit.json"),
                BenchArchiveRecordKind::PersistCommit,
                first.to_ns,
                &to_vec(&commit)?,
            )?;
        }
        archive.output.flush()?;
        archive.output.get_ref().sync_all()?;
        drop(archive.output);
        let mut actual = Sha256::new();
        io::copy(&mut File::open(&temp)?, &mut actual)?;
        if actual.finalize() != archive.digest.finalize() {
            return Err("Archive verification failed after writing".into());
        }
        temp.persist_noclobber(&target)?;
        Ok(link)
    }
}
