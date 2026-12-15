# 06 • Studio refactor and project safety

[Work order](README.md) · [Code audit](02-studio-audit.md) · [Analysis contract](05-import-analysis-plan.md) · [UI plan](07-ui-plan.md)

Start R1 before any application launch on a real profile. Work in small buildable changes. Keep .NET 10, Avalonia, CommunityToolkit.Mvvm, ScottPlot, protobuf generation and the current project format. Use existing types where they already own the operation.

## R1 · Protect files before changing the UI

- [ ] Remove the synchronous SQLite migration from `App.OnFrameworkInitializationCompleted`. Remove the `IAppDatabase` argument and badge from the active shell. Preserve existing DB, WAL, SHM, project, cache, export and recent files. Confirm no live dependency before removing unused storage classes and packages.
- [ ] Use one project discovery rule for `CreateNewProjectAsync`, open, recents and directory drop. Create `kernel-bench-studio.json` exclusively. If it exists, offer Open. Validate the shape even for preferred names. Keep recognized legacy `kernelbenchstudio.json`, `project.json`, `kbs-project.json` and `*.kbs.json` files. On ambiguity show valid choices. Never fall back to the first JSON file.
- [ ] Keep the root or nested `project` object, unknown properties, original path spellings, array order and recognized aliases. Preserve resource-only sessions, disabled sources, symbols, directories and `deletedWindows`. Use the same alias rules to read, edit and remove entries. Do not migrate or rewrite on open.
- [ ] Separate session identity from tab identity and display name. Give new sessions and derived windows stable IDs. For old projects resolve by canonical source path and declaration position with a collision check. Persist IDs on the next explicit edit. Do not silently bind two equally plausible parents.
- [ ] Store a derived window as parent source ID, parent window ID, run, effective time bounds and clock mode. Preserve existing declarations. Rebuild derived selections on reload. If the source is missing, keep the declaration and offer Locate. Keep viewport, tab order and recent selections in user settings.
- [ ] Change the session `x` binding now. Make removal a confirmed project operation that never deletes input files. Do not mutate the visible project until its write succeeds.

## R2 · Use one project editor

Move the five write paths at `MainWindowViewModel.cs:907–1200` into `Infrastructure/Projects`. Reuse the existing JSON tree for a small edit. Use one queue per canonical manifest. Acquire it before reading. Check the expected revision and identity again immediately before publication. Show a conflict with Reload and Save As for an external change. Avoid overwriting another process's revision. Acquire a cooperative file lock for concurrent Studio instances.

The replacement step for an existing file runs inside that edit operation. Use a unique, same-directory temporary name. Validate the complete candidate before writing it. Refuse a second edit on a stale revision.

```csharp
await using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
{
    await JsonSerializer.SerializeAsync(stream, root, options, cancellationToken);
    await stream.FlushAsync(cancellationToken);
    stream.Flush(flushToDisk: true);
}

var current = await File.ReadAllBytesAsync(manifestPath, cancellationToken);
if (!SHA256.HashData(current).AsSpan().SequenceEqual(expectedDigest))
    throw new IOException("The project changed on disk.");

cancellationToken.ThrowIfCancellationRequested();
File.Replace(tempPath, manifestPath, backupPath);
```

- [ ] Use an exclusive move for first creation. Handle unsupported replacement filesystems without truncating the destination. Preserve a recoverable original during migration. Clean up only this operation's temporary files in `finally`. Treat the replace as the commit point. A cancellation after it must reconcile UI state with disk.
- [ ] Guard edits by project revision and exact target ID. Closing a tab, canceling a picker, or adjusting a viewport writes no manifest. Reuse the safe file publication path for recents. Failure to save recents must leave a valid project open.
- [ ] Treat import as one operation. Validate and stage inputs, construct the candidate model, save once, publish the model and focus the imported item. If part of a batch fails, list valid and invalid sources. Require explicit selection of the valid subset before saving. Never report success after reload failure.

## R3 · Split by responsibility, then remove duplicate implementations

| Existing code in `Presentation/ViewModels/MainWindowViewModel.cs` | Destination and work |
|---|---|
| Lines 18–906 | Retain shell commands, active project, progress and error state. Keep native pickers, focus and drag events in the view. Move LLVM discovery to the existing `Platform/ToolLocatorService`. |
| 907–1447 | Use the editor and loader above. Keep one manifest discovery and path normalization implementation. |
| 1449–1670 | Separate project inventory and open tabs. Make both refer to session IDs. Keep the existing focus and close commands. |
| 1671–1965 | Give `SessionWorkspaceViewModel` the current immutable selection, operation lifetime and projected results. Remove name-based caches and repeated resource scans. |
| 1966–2424 | Move timeline layout and tick generation to `Presentation/Sessions`. Use measured track geometry. Keep one set of ticks, a viewport, a selection and independent highlight data. |
| 2426–2518,3842–4137 | Place summary and typed rows with the views that consume them. Keep numeric values and enum states until final formatting. |
| 2520–3841 | Put decoders in `Infrastructure/Import` and `Benchpacks`, aggregation in `Analysis`, mapping and lookup in `Symbolication`, stack export in `Export`. Keep panel view models responsible for view state. |

- [ ] Follow the actual call chain before deleting anything. Search C#, XAML, resource keys, generated bindings and project references. Replace duplicate parsing with [I1–I5](05-import-analysis-plan.md). Reconcile `CsvImporters` and `Analyzers`. Keep `DebugMetadataImporter` and one `ModuleAddressMap`.
- [ ] Remove unused `ProjectRepository`, `AnalysisRepository`, `DuckDbAnalyticalStore`, `IAppDatabase`, SQLite codec and database after R1. Remove unused DuckDB and SQLite references. Compare restore diagnostics, transitive package graph and publish output before removing any other dependency. Keep the generated protobuf toolchain and active plotting library.
- [ ] Consolidate `PdbResolver` into `SymbolFileResolver`, remove the address-only cache, duplicate tool discovery and forwarding overloads. Keep only one fingerprint and one range predicate. Remove dormant `OutputFolderScanner`, `ImportValidator`, `ImportModels` and dialog models after live operations have replacements.
- [ ] Remove placeholder `ImportOutput`, `AddWindow`, `OpenSettings`, pending window logic, unused fixed tick labels and dead fit logic after rewiring XAML. Do not add forwarding classes, a service per command or a second persistence engine.
- [ ] Move new and changed views to typed data contexts and compiled bindings in stages. Handle nested templates, commands on the root and grid columns explicitly. Verify at runtime before changing the global default. Keep file moves separate from behavior changes for review.

## R4 · Give operations a lifetime

- [ ] Capture project revision, source fingerprint, session, window, run, CPU selection, range, clock and symbol revision before an await. Increment generation when any of these changes, including A → B → A. Cancel superseded work and stop it on tab close, project change and shutdown.
- [ ] Parse and aggregate only the active workspace on a worker. Return immutable results. Publish on the UI dispatcher. Gate success, failure, busy state, progress, cache installation and export links by generation. Remove UI writes from `SymbolizeManifestRowsAsync` before using this pattern.

```csharp
var generation = ++_generation;
var selection = CurrentSelection;
_previous?.Cancel();
using var operation = new CancellationTokenSource();
_previous = operation;
try
{
    var result = await Task.Run(
        () => analysis.Load(selection, operation.Token), operation.Token);
    if (generation == _generation && !operation.IsCancellationRequested)
        CurrentResult = result;
}
catch (OperationCanceledException) when (operation.IsCancellationRequested)
{
}
finally
{
    if (ReferenceEquals(_previous, operation))
        _previous = null;
}
```

- [ ] Catch actionable failures at the operation boundary. Keep the previous valid view until its replacement is ready. Capture command state once. Avoid unobserved async void tasks outside native event handlers. Cancel and await pending work during shutdown.
- [ ] Bound decoded data by bytes. Use a content digest plus reader version for the cache. Read metadata before loading rows. Reuse selected chunks for related views. Evict inactive data first. Invalidate only symbol projections when mappings change. Reuse `resolvedByAddress.TryGetValue` for counts instead of repeated `FirstOrDefault` scans. Measure cold and warm runs separately.
- [ ] In `LlvmSymbolizerProcess` use a linked timeout, cancellable input, concurrent bounded stdout and stderr drains, child termination and awaited exit on cancellation. Reject misaligned output. Run with an argument list. Include tool and stderr details in diagnostics.
- [ ] In `SpeedscopeOpenService` start a server only on explicit browser open. Bind to loopback, require an unpredictable exact path and the intended viewer origin, limit request sizes and accept only the required methods. Expire after successful transfer or timeout. Cancel and await the listener and clients on failure, replacement and exit. Preserve local file reveal without network access.

**Exit criteria.** Run P01–P09, E01–E05 and Q01–Q06. Verify that the product has one project write path, one event selection path and one symbol lookup path. Compare traces before and after moves. Explain intended differences with the numerical checks in the verification plan.
