# Studio workspace verification

[UI plan](07-ui-plan.md) · [Verification matrix](08-verification-plan.md) · [Report checks](results-reports.md)

## Scope

On 15 December 2026, I built Studio for Windows with .NET 10. The Debug build returned zero warnings and zero errors. I used a temporary `KBS_PROFILE_DIR` for each final check. I loaded the Avalonia controls in memory and used `RenderTargetBitmap` to inspect the layout. These checks used a real x86-64 capture and its report in `target/bench/kbs-first-1215`. I sent key events to the Avalonia window. I did not send keystrokes to the user's desktop.

## Local images

The images are in the ignored `target/bench/kbs-ui-1215` folder on this machine. A clean checkout does not contain these images. The scale column gives the bitmap output scale. It does not measure Windows display scaling.

| View | Client size in DIP | Scale | Result |
|---|---|---|---|
| [Welcome](../../target/bench/kbs-ui-1215/welcome.png) | 1024 × 680 | 100% | Two recent sources. Long paths use an ellipsis. |
| [Overview](../../target/bench/kbs-ui-1215/overview.png) | 1440 × 900 | 100% | Both plots use the active theme. The inventory selects the first of 15 regions. |
| [Hotspots](../../target/bench/kbs-ui-1215/compact.png) | 1024 × 680 | 100% | Six complete data rows and paging controls. The group column has 505 DIP. |
| [Samples](../../target/bench/kbs-ui-1215/samples.png) | 1180 × 760 | 125% | Light theme. Six timestamps, CPU IDs, instruction addresses, stack depths and unwind states. |
| [Unresolved](../../target/bench/kbs-ui-1215/unresolved.png) | 1024 × 680 | 150% | High contrast. All 13 address rows include a reason. |
| [Report](../../target/bench/kbs-ui-1215/report.png) | 1024 × 680 | 100% | One boot, three metrics and 31 measurements. The selected boot has a linked trace. |

I also inspected the light theme at 1440 × 900 DIP with 200% output scale. I found no overlap in the overview, command bar or status row.

## Defects found and corrected

- The empty workspace message stayed visible over a trace. Avalonia could not convert a workspace object to a Boolean. The view now binds to `HasWorkspace`.
- The initial view had binding errors when no session was open. Child controls now inherit the selected workspace as their data context. The active UI loads without those errors.
- The chart brush lookup omitted the theme variant. All chart colors used the same gray fallback. `MiniPlotControl.ThemeColor` now calls `FindResource(ActualThemeVariant, key)`.
- The Unresolved and Files tables inherited the shell data context when the user changed tabs. Each table now has an explicit workspace container. I opened all six Details sections. The capture showed 11 modules, 3 resources and 13 unresolved addresses.
- The Hotspots group column could shrink to 19 DIP. It now has a 230 DIP minimum. The table hides optional columns until the user enables them. The layout limits the timeline height using the actual client area.

## Interaction results

| ID | Operation | Observed result |
|---|---|---|
| U02 | Close the current tab with Ctrl+W. Reopen from the inventory. | Zero tabs after close. Reopen returned the same session ID. |
| U04 | Select a range, zoom and press Ctrl+0. Then press Escape. | The viewport start changed from 268,812,055 to 268,810,855 ns. The range start stayed at 268,811,455 ns until Escape cleared it. |
| U05 | Select each grouping in Self and Inclusive mode. | Function, source line and address each gave 6 self groups and 13 inclusive groups. Module and stack root each gave 1 group in both modes. |
| U05 | Search for `42c9a`, clear the search, and sort the Samples table by descending time. | One Hotspots match, then six rows. The first sample after sorting was 271,522,509 ns. The same text matched one sample. |
| U05 | Repeat the six sample records 100 times in a temporary table. Sort, move to the last page and filter. | 600 total rows. Page 1 held 250 rows. Page 3 held 100 rows. Filtering returned 100 matches on page 1. |
| U06 | Inspect trial 0 of `executor.runtime`, case `queue-stress`. | Six sample events, eight memory readings, no spans and zero dropped samples. The overview showed the empty span state. |
| U10 | Press Ctrl+B twice, Ctrl+T, Ctrl+G and Ctrl+F. | The inventory opened and closed. The timeline closed and reopened. Find opened the inventory on Overview. |
| U10 | Press Alt+Right and Alt+Left. | The active ID changed to `region_000002` and returned to `region_000001`. |

One pair of parallel checks used the same temporary recent-project file. A concurrent write produced a lock warning. Both traces still opened. Separate profiles avoided the warning.

## Limits

These records cover the listed actions. They do not establish a full pass for U01–U12. The offscreen checks did not exercise native picker dialogs, real pointer capture, OS clipboard transfer, assistive technology, physical monitor changes or a browser session. They did not measure a long-running desktop workload. The figures use one CPU. Use separate checks for high CPU counts and long captures.
