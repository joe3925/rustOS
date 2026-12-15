# 07 • Simplify the Studio workspace

[Work order](README.md) · [UI audit](03-ui-audit.md) · [Analysis rules](05-import-analysis-plan.md) · [Verification](08-verification-plan.md)

**Proposed default.** Keep the dark desktop theme. Use one workspace per open session, one selection and one time axis. Lead with the suite, case and region the user selected. Put file paths and symbol diagnostics one action away.

## U5 · Target layout

Illustrative data and dimensions. Start with the existing 1440 × 900 DIP default. Check 1024 × 680 DIP as the compact target. Measure usable client area after scaling.

```text
rustOS ▾       Import      Symbols ▾     Export ▾                Issues 2
─────────────────────────────────────────────────────────────────────────
Sessions       │  executor.runtime ×     io.multi-file ×
Search         │  queue-stress  /  batch 3       CPU All ▾   Range ▾  Fit
               │  0 ms         10           20           30           40
▾ 4 CPUs · #1  │  All   ▁▂▅█▅▃▁▁▃▆▇▂▁▁▅▅▇▆▁▁▂▄▆▅▃▁▁▃▅▆▂▁▁▇▇▅▂▁▁▂▄▆▇▂▁
  queue-stress │  CPU 0 ░░╶━━━━━╴░░░░░╶━━╴░░░░░░╶━━━━━╴░░░░╶━━━━━━╴░░
    batch 1    │  CPU 1 ░╶━━╴░░░░╶━━━━━╴░░░╶━━━━━╴░░░░░░╶━━━━╴░░░░░░
    batch 2    ├─────────────────────────────────────────────────────────
  ▸ batch 3    │  Overview     Hotspots     Spans     Memory     Samples
               │  Group Function ▾     Self ▾       Find…       Filter ▾
Reports        │  Function                 Self %    Samples      Module
  results      │  …                             …          …           …
─────────────────────────────────────────────────────────────────────────
Selected range    20 ms     342 samples     0 dropped    Symbols verified
```

- [ ] Use one compact command bar. Collapse lower-priority text into a labeled overflow menu as width falls. Use a resizable inventory, scrollable session tabs, a measured selection row, a resizable timeline and a flexible results area. Reserve a single status row. Let users collapse the inventory and timeline independently.
- [ ] At compact width, collapse the inventory into a drawer. Move extra filters into a flyout. Hide optional grid columns before primary values. Keep horizontal scrolling inside the grid. Keep at least a header and five readable data rows when a table has data. A diagnostics drawer must not cover the focused action.
- [ ] Separate **Reports** from **Sessions**. A report displays boots, suite and case hierarchy, metric values, units, direction, tolerance and status. Open a related trace from its validated link. A report without a trace explains how to request one. A trace without a report still opens.
- [ ] Show new captures as suite → case → named region and trial. Use CPU count and repetition to distinguish tabs. A legacy pack keeps its session → window → run hierarchy. Virtualize or page long region lists. Search by suite, case, label and ordinal. Never open a tab for every trial.

## U6 · Control map

| Current control | Destination and behavior |
|---|---|
| Start screen and recents | Open, New and Import. Accept project, pack or report drops. Open standalone data in a temporary workspace. Save as Project is explicit. Show a durable path error with Locate, Retry and Remove from Recent. |
| `+`, pending empty tab and drop target | One Import command and full-workspace drop target. Preview valid sources, duplicates, missing files and size. Show progress and Cancel. Cancel leaves no empty tab. |
| Tab `x` and Delete commands | Close the tab. Reopen from the inventory. A separate **Remove from project** action names the source and dependent ranges before confirmation. Keep source files. Provide Undo for the last removal if the project revision still matches. |
| Repeated summaries and DB badge | Show scope once. Put duration, event count, loss and symbol state in the status row. Put full paths, manifest version and capture flags in Details. Remove the DB badge. |
| Active timeline and placeholder Timeline tab | Keep one timeline and remove the duplicate tab. Use wheel zoom at cursor, axis pan, Fit, zoom buttons, keyboard bounds and a draggable range. Display actual CPU lanes and visible selection handles. |
| Overview | Show sample density, memory and heap bytes, leaf shares and span duration by tag. Use actual units and named series. Collapse empty charts into a brief reason. Display capture loss and truncation prominently. |
| Hotspots | Group by function, source line, module, address or stack root. Select Self or Inclusive. Search within results. Use one module-type selector plus an unresolved filter. Show the denominator and matching count. |
| Spans, Memory, Samples | Show typed rows with units, full totals and paging. Expand a sample into its stack. Highlight a span or sample on the timeline. Copy selected rows, addresses or source locations. |
| Modules, Unresolved, Files, Open Files | Open the matching section in Details. Show image paths, runtime ranges, identities, exact error, tool output and physical resource counts. Locate missing inputs and retry affected modules. |
| Add Symbols, Add Symbol Dir, Resymbolize | One Symbols menu with file, directory, build manifest, linked snapshot, refresh and tool location. Show verified, unverified, missing and mismatched states. |
| Flamegraph, toolbar export and static export nodes | One **Export → Speedscope** command. Show the selected scope and output path. On success offer Open in Browser, Reveal and Copy Path. Keep a history of actual outputs with missing-file state. |

Reuse the existing close command in `MainWindow.axaml`. Bind the parameter to the session tab. Keep project removal out of timeline rows and data grids.

```xml
<Button Content="×"
        Command="{Binding #Root.DataContext.SessionTabs.CloseSessionCommand}"
        CommandParameter="{Binding}"
        ToolTip.Tip="Close session (Ctrl+W)"
        AutomationProperties.Name="Close session" />
```

## U7 · Make selection predictable

- [ ] In `TimelineCanvasControl.axaml.cs` take the interval from the actual bound row or shape. Convert pointer X with the measured track bounds. Remove hard-coded Y offsets, label widths and fallback to active window. Keep coordinate conversion in one place for drag, pan, zoom and hit testing.
- [ ] A click selects the hit interval. A drag previews a transient range. Clamp to the parent bounds. Normalize reversed endpoints. Show start, end, elapsed time and the effect on counts. Escape or capture loss cancels the preview. **Save range** creates a named derived view through the project editor. Fit changes zoom only. **Clear range** restores full data.
- [ ] Separate timeline viewport, data scope and local search. Run, CPU and range affect every analysis surface and export. A search filters only the active table. Show visible and total rows. Keep highlights by source, region and row identity. Switching tabs must restore zoom, selection and filters without stale results.
- [ ] In `MiniPlotControl` keep stable series names, accessible colors, unit labels and readable ticks. Redraw on data, size and theme changes. Coalesce drag updates. Bucket dense data to pixel width without dropping totals or extrema. Show exact values in a tooltip and an accessible table.
- [ ] For actions use the same conditions for command availability and tooltip text. For long work display stage, progress if known, Cancel and a clear final result. A closed tab cannot change another tab's status.

## U8 · Polish and keyboard access

- [ ] Define shared Avalonia resources in `App.axaml` for window, surface, text, muted text, accent, warning, error, focus and selection. Use a 4 DIP spacing scale, 12–16 DIP panel padding, a clear heading hierarchy and tabular or monospaced digits for addresses. Right-align numeric columns. Truncate long labels with copy and full-path tooltips.
- [ ] Apply the same colors to ScottPlot. Check dark, light and high-contrast states. Use labels or icons in addition to color. Keep focus visible on every interactive element. Use accessible names for icon-only actions and expose table alternatives for plots.
- [ ] Keep Ctrl+O/N/I/R/E. Add Ctrl+W for Close, Ctrl+F for scoped search, Ctrl+C for copy, Escape for dismiss or cancel, and keyboard actions for previous and next region, range entry and Fit. Avoid overriding text editing shortcuts. Use platform shortcuts where supported.
- [ ] Persist pane sizes, visible columns, sort and last valid selection in per-user settings keyed by project and source identity. Clamp restored geometry to current screens. Provide Reset layout. Do not write preferences into the benchmark manifest.

**Exit criteria.** Run U01–U12, E01–E05 and Q01–Q06. Capture before and after views with the same fixture, size, scale and selected region. Review keyboard-only use, empty states, long paths and missing inputs. No visible button may lack a working action.
