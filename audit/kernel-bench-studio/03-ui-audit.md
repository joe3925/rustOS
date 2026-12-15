# 03 • Interface and workflow audit

[Work order](README.md) · [Interaction design](07-ui-plan.md) · [Acceptance checks](08-verification-plan.md)

This audit follows Avalonia templates, event handlers, commands and data sources. Layout measurements come from the markup. They are estimates until a rendered run in an isolated profile. Paths below start in `Presentation`. `VM` means `ViewModels/MainWindowViewModel.cs`.

## U1 · Actions can affect the wrong item · P0

| Reproduction from source | Mechanism | Required result |
|---|---|---|
| Click the small `x` beside a session. | `MainWindow.axaml:184–193` invokes `DeleteSessionCommand`. `VM:523–557` writes the project. `SessionTabsViewModel.CloseSession` already exists at `1643`. | Close a view. Keep its inventory entry. Confirm any separate project removal. |
| Right-click a hotspot or a span. | `MainWindow.axaml.cs:137–195` builds a menu with Delete Window. `MainWindow.axaml:366–370` also declares a menu. `VM:387` can fall back to the active workspace. | Show actions for the clicked row. Only the named project item can request removal. |
| Zoom until A is hidden and B is first. Click B. | `Sessions/TimelineCanvasControl.axaml:51–54` hides off-screen rows. `.axaml.cs:228–243` maps Y to an index in the full collection. It uses fixed geometry. | Use the bound interval identity. Blank space and CPU lanes must never target a window. |
| Drag by at least 8 DIP, then try to export the new window. | `TimelineCanvasControl.axaml.cs:133–153` raises a range event. `VM:345–369,1814–1824` saves immediately but omits the source from `_manifestWindows`. | Drag selects a temporary range. Explicit Save stores its parent, run, clock and bounds. Reopen must reproduce the same result. |
| Import a second source or switch sessions during analysis. | `VM:261–270,612–643,1732–1746` reloads the project and uses mutable selection after an await. | Focus the imported source on success. Preserve other tabs. Reject stale completions and stale error messages. |

## U2 · Several labels describe data the controls do not receive · P0

| Current display | Actual input | Required input |
|---|---|---|
| Sample density over time | `VM:2801–2804,3509–3529` sums resource row counts for each window. | Event counts per time bin in the current scope. Show bin width. |
| Memory and heap over time | The same method receives memory row counts. `VM:3491–3502` puts a count in a timestamp cell. | Two byte series from the actual rows. Use timestamps and explicit units. |
| Top functions by sample share | Counts by core before symbolization. Address counts after symbolization. The plot can normalize the top subset. | Self hits per function over all selected samples. Include unresolved and remaining shares. |
| Span duration by tag | Counts by core. | Sum the intersection duration of spans with the selected range by tag. Show durations and occurrence counts. |
| Samples | `VM:3114,3399–3448` uses aggregate rows with blank time and depth. | One row per sample with raw and effective time, CPU, task, RIP, depth, flags and stack detail. |
| Highlights and heat map | `VM:2091–2097,2271–2325` collapses equal timestamps and targets the first interval. CPU lanes have no event series at `1789,2018–2025`. | Preserve simultaneous events. Update the selected interval and CPU lanes. |

## U3 · Clutter and incomplete interactions · P1

- `MainWindow.axaml:10–13,79–163` sets 1440 × 900 DIP and a minimum of 1180 × 760. Toolbar, project summary and status use 100 DIP. Session tabs, timeline, divider and window summary use 375 more. At minimum height this leaves 285 DIP before panel margins and tab headings.
- `MainWindow.axaml:257–293,295–315` repeats paths, scope, counts and symbol status across the header, summary and Overview. The DB badge does not measure the active analysis path. `VM:1523–1565` adds static export nodes. `SelectSidebarNode:488–510` only acts on sessions and windows.
- `MainWindow.axaml:269–279,352–358` has inactive file and unresolved controls, a hard-coded core list, group choices, scope options, search and filters. The hotspot row reserves 590 DIP for selectors and search alone. It still needs spacing and three checkboxes.
- `MainWindow.axaml:418–471` labels export details as Flamegraph and duplicates the main timeline with inactive controls. `VM:128–131,670–676` can show an unavailable tooltip while export is enabled.
- `VM:3963–4007` uses formatted strings for numeric values and highlight keys without full source identity. Numeric sorting and repeated window names need checks.
- `MainWindow.axaml` and `Charts/MiniPlotControl.cs` use separate hard-coded colors. Fixed sizes, long paths, keyboard focus, high contrast and display scaling require a live review. No screenshot or accessibility pass is claimed.

## U4 · Preserve these useful operations

Keep new and recent projects, file and folder pickers, drag and drop, manual symbol files and shallow directory search. Keep timeline zoom, pan, selection, highlight and reset. Keep all data tables, unresolved reasons, raw-address export, browser open and file reveal. Preserve Ctrl+O, Ctrl+N, Ctrl+I, Ctrl+R and Ctrl+E. See the [old-to-new control map](07-ui-plan.md) for each destination.
