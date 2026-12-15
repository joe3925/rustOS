# 05 • Studio import, analysis and export

[Work order](README.md) · [Format evidence](01-kernel-and-formats-audit.md) · [Refactor](06-studio-refactor-plan.md) · [Checks](08-verification-plan.md)

Implement the reader independently of the new producer. Keep historical files readable. Use the same analysis result for each table, chart, highlight, summary and export.

## I1 · Classify inputs before opening a project

- [ ] Route `.benchpack` to `BenchpackArchiveReader`. Route known project shapes to `ProjectManifestLoader`. Route `rustos.bench-run.v1` protocol 1 and `rustos.bench-disk.v1` to a read-only report reader. Recognize schema 2 `artifacts.json` as a symbol source. Reject unrelated JSON and explain unsupported versions. Keep correctness results, PGO profiles and serial logs out of trace analysis.
- [ ] Validate each boot's sole start and end, output ID where present, CPU count, repetition, completion, panic and status. Keep failed or incomplete boots available for inspection with a visible state. Reject inconsistent identity. Prefer the host data when guest and host describe the same boot. Match output ID, CPU count and repetition. Report conflicts. For older reports without IDs, use source identity and boot ordinal. Do not combine reports on filename alone.
- [ ] Preserve each event's suite, case, metric, sample index, numeric value, unit, direction and optional tolerance. Group within each boot by CPU count, suite, case and metric. Keep sample indices local to their metric. Reject non-finite values and incompatible metadata. Map units 0–6 to ns, cycles, bytes, bytes/s, operations/s, count and ratio. Map direction 0–2 to informational, lower and higher. Show unknown values as unsupported.
- [ ] Follow `tooling/xtask/src/bench.rs:1437–1528` for the median per boot and the median of boot medians. Preserve raw precision and individual values. Keep the existing `xtask bench compare` implementation authoritative for regression decisions. Do not combine captured, failed, PGO and ordinary boots into one performance series.
- [ ] Resolve a host pack link relative to the report directory. Validate the output ID, suite, topology and repetition inside the pack. Open standalone reports without a trace and standalone traces without a report. Treat a report measurement index as an ordinal within its metric. Use explicit region metadata for links.

## I2 · Admit only validated persists

- [ ] In `Infrastructure/Benchpacks/BenchpackArchiveReader.cs` preserve existing v1 header and FNV checks. Use strict UTF-8. Require valid reserved bytes, flags, kinds and lengths. Check remaining bytes before allocating. Require increasing sequence numbers. Do not require consecutive persist IDs.
- [ ] Parse the path by component with checked unsigned numeric IDs. Accept widths above six digits. Match the actual `core/<id>` layout. Validate kind against the exact file role. Reject duplicate targets, absolute paths, dot components, empty segments and cache-name collisions. Keep virtual paths separate from generated cache filenames.
- [ ] Track pending records by exact window, run and persist prefix. Parse bounded commit JSON for v1 and v2. Validate `archive_component(window)`, run, persist, clock bounds, CPU count when present, record count, stream flags and optional capture identity. Count manifests. Exclude the commit itself. Treat ambiguous sanitized names as a conflict.
- [ ] Publish only the matching group after validation. A valid empty trace group still creates a region. A symbol group supplies metadata only. Distinguish an empty committed capture from no valid commit. Keep prior valid groups on a torn tail. Report the first bad offset, path, group and reason. Do not scan past an invalid physical record.
- [ ] Keep offsets and descriptors while scanning. Hash the source during that pass. Stage cache files only for committed data, or read directly from validated bounded slices. Remove abandoned temporary files on error. Detect a source change during import. Avoid retaining every payload in `committedRecords`. Apply independent limits to record bytes, decoded rows, total cache bytes, JSON depth and symbol bytes.

Proposed commit transition after header, path, hash and schema validation. The key comes from the record path. An empty group is valid only with a zero count and valid identity.

```csharp
if (!committedKeys.Add(key))
    throw new InvalidDataException("Duplicate persist commit.");

pending.Remove(key, out var records);
records ??= [];
if ((ulong)records.Count != commit.DataRecordCount ||
    commit.RunId != key.RunId || commit.PersistId != key.PersistId ||
    commit.ToNs < commit.StartNs)
    throw new InvalidDataException("Commit does not match the staged records.");

committed.Add(new CommittedPersist(key, commit, records));
```

Keep this error inside the recovery boundary so an invalid tail cannot hide earlier committed data.

## I3 · Decode once and retain typed values

- [ ] In `Protos/bench_samples.proto` add these fields inside the corresponding existing messages. Keep all existing field numbers. Regenerate through the normal project build.

```proto
message BenchSampleProto {
  optional uint64 adjusted_timestamp_ns = 11;
}
message BenchDroppedSampleCounterProto {
  uint64 samples_dropped = 6;
  uint64 samples_overwritten = 7;
  uint64 sampling_stopped = 8;
  uint64 flush_count = 9;
  uint64 pause_flush_ns = 10;
}
```

- [ ] Route `Read` and `CountSamples` through the same version and structural checks. Support schema 1 and 2. Report future versions. Validate run, chunk, target, aggregate sentinel, frame depth, core bounds, timestamps and vector lengths according to the schema. For new captures also validate the output ID and suite, associate a single symbol group with the correct pack, and keep region ordinals and per-region loss scopes distinct. Keep unknown kinds and unwind bits. Treat missing legacy fields as unknown where absence is distinguishable.
- [ ] Preserve unsigned sequence, raw and adjusted time, core, task, sampled RIP, frames with kinds, status and stack bounds. Convert time to a relative floating-point offset only at the plot boundary. Keep zero distinct from absent.

```csharp
if (chunk.SchemaVersion is not (1 or 2))
    throw new InvalidDataException($"Unsupported sample schema {chunk.SchemaVersion}.");

var logicalNs = sample.HasAdjustedTimestampNs
    ? sample.AdjustedTimestampNs
    : sample.TimestampNs;
```

- [ ] Consolidate all CSV readers. Parse quoted fields, escaped quotes, BOM, LF, CRLF, final lines, invariant numbers and checked ranges. Identify legacy `samples.csv` by header. Sort `frameN` numerically and honor depth. Preserve `span_id` as decimal `uint` and `object_id` as legacy `ulong`. Keep the different meanings of both fields. Do not guess a malformed tag split. Report row and field on failure.
- [ ] Read all nine memory columns. Keep physical and heap values independent. Compute deltas only between consecutive valid rows for the same run and core. Represent resets, zero denominators and missing predecessors explicitly.
- [ ] Use the latest valid cumulative quality snapshot per capture, run and core. Use the commit for run-level loss and pauses. Never sum repeated chunk snapshots or repeated core copies of pause time. Keep the source scope visible for range filters. Preserve partial, truncated, stopped, overwritten, worker and compact-clock states.

## I4 · Select logical events once

Carry source revision, window ID, run, persist, chunk, stream kind, target and record sequence from the archive into the resource model. Keep an independent physical file list. Select one representation per group after validation.

```csharp
foreach (var group in streams.GroupBy(s => (
    s.SourceId, s.WindowId, s.RunId, s.PersistId, s.ChunkId, s.Kind)))
{
    var aggregate = group.SingleOrDefault(s => s.Aggregate);
    if (aggregate is not null)
        selected.Add(aggregate);
    else
        selected.AddRange(group.OrderBy(s => s.CoreId));
}
```

- [ ] Reject duplicate aggregate or core entries during validation. Use a valid aggregate when present. Use validated shards when it is absent. If the producer promised an aggregate, mark its absence as incomplete. Never discard matching timestamps, repeated frames or identical payload values solely because they match.
- [ ] Apply run, row core and range to these rows before aggregation. Derive CPU options from metadata and row IDs. Carry unknown CPU explicitly. Never substitute CPU 0 for missing data.
- [ ] Use the actual commit as the primary clock. For legacy loose data fall back to valid chunk or metadata bounds, then observed event bounds. For compact time subtract the union of shifted pause intervals from raw boundaries. Use the adjusted sample field when present. CSV times are already logical. Retain raw time for inspection.
- [ ] Treat producer `to_ns` as inclusive. Use half-open user selections `[start, end)`. Include the final producer tick in a full-window selection without overflowing `ulong.MaxValue`. Intersect spans with the range for duration totals. Preserve full duration in details. A point event at a shared edge belongs to one selection.

## I5 · Make the sample mathematics explicit

```csharp
var stack = sample.Frames.Where(f => f.Address != 0).Select(f => f.Address).ToList();
if (sample.SampledRip != 0 && (stack.Count == 0 || stack[0] != sample.SampledRip))
    stack.Insert(0, sample.SampledRip);

if (stack.Count > 0)
    self[stack[0]] = self.GetValueOrDefault(stack[0]) + 1;
foreach (var address in stack.Distinct())
    inclusive[address] = inclusive.GetValueOrDefault(address) + 1;
```

This example counts addresses within one module mapping. Retain the original frame metadata. For function or source grouping map addresses to the selected identity before computing distinct inclusive hits. Reverse the complete stack once for Speedscope. Keep repeated caller addresses.

- [ ] Count one sample per selected row. Count one self hit per leaf or an unknown bucket. Divide by all selected samples, including unresolved samples. Inclusive share counts each group once per sample and can sum above 100%. Frame occurrences are a separate statistic.
- [ ] A stack with RIP A and frames `[A,B,B,C]` has one self hit for A and one inclusive hit each for A, B and C. Export `[C,B,B,A]`. A second sample with RIP D and frames `[D]` gives A and D 50% each. Use the same denominator before and after symbolization.
- [ ] Bin events by logical time. Preserve counts at equal timestamps. Use original timestamps for span and memory plots. Compute totals before paging and top-N selection. Keep Other and unresolved shares visible. Show missing data separately from zero.

## I6 · Symbolize and export the selected snapshot

- [ ] Resolve [the verified symbol index](04b-symbols-plan.md) for the current source and runtime mapping. Use the per-persist module map. In legacy mode check explicit project files, verified artifact metadata and shallow directories. Keep conflicting candidates visible. A missing size needs a verified image or a manual range. Remove the 512 MiB guess.
- [ ] Use one range check. For valid unsigned addresses require `address >= start && address - start < size`. Compute the PE input as `checked(preferredBase + (address - loadedBase))`. Display the RVA separately. Preserve verified legacy ELF VA behavior. Report overflow, gaps and overlapping modules.
- [ ] Batch distinct addresses per image, debug companion, machine and tool configuration. Cache successful results by that identity and relative address. Distinguish no mapping, missing image, missing PDB, mismatch, no line, no symbol, unsupported format and process failure. Check LLVM result count and order. Retry failed lookups after repair.
- [ ] Export exactly the selected samples in stable time, core and sequence order. Use weight 1 and unit `none`. Verify frame indices, count, weight sum and end value. Preserve file and line when known. Use raw address or explicit unknown frames as needed. Never merge unrelated modules by function text alone.
- [ ] Derive a unique export path from source and selection. Use an exclusive temporary file and atomic publication. Keep old exports intact on collision, cancel or failure. Browser open and reveal target the completed file for this selection only.

**Exit criteria.** Run I01–I14, M01–M09, Y01–Y08 and E01–E05. Compare counts at import, selection, symbolization, chart display, export and reopen.
