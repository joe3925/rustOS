# Userspace and boot

```text
UEFI -> kernel console -> root -> bootfb -> DisplayOutput -> monitormgr
                                                           |
                                            \Links\Devices\MonitorManager
                                                           |
boot policy -> session.exe -> desktop service <------------+
                    |             |   |
                    |             |   +-- public desktop/windows -> apps
                    |             +------ private desktop/lock   -> session
                    +--------> other services in dependency order
```

## Boot sequence

1. After PnP mounts the system volume, boot policy must verify the session image and call `PELoader::load` with `Security::trusted_session()`. This policy is still open.
2. Session reads the service list. It starts dependencies first and waits for each service to publish its queues and signal readiness. An early exit cancels the wait. System message 1 carries the child PID.
3. The desktop selects the primary output, maps its buffer and draws the locked screen. Session signals boot completion when all required services are ready. Only session can connect to the private lock queue. Unlock requires authentication.
4. Apps open `desktop/windows` in the session directory. Only the registered desktop service can publish that endpoint. The kernel grants submit access.

Example under `SYSTEM/CurrentControlSet/Services`

```text
Desktop
  Type          Str  UserService
  ImagePath     Str  C:\BIN\desktop.exe
  Start         U32  0
  Resources/0   Str  Configure \Links\Devices\MonitorManager
  Resources/1   Str  AcquireMemory \Links\Devices\MonitorManager
```

Use 0 for boot, 1 for demand and 2 for disabled. Put service names under `Dependencies`. Only session can launch a registered service. Elevation permits `Configure`. A service needs explicit grants for `Consume` and `AcquireMemory`. Apps inherit no grants. User file operations cannot change `BIN` or `system`.

## Library sketch

The desktop starts locked.

```rust
let windows = Queue::<WindowRequest>::create(256, 128 * 1024)?;
let lock = Queue::<LockRequest>::create(8, 4096)?;
service.publish("windows", &windows, Visibility::Public)?;
service.publish("lock", &lock, Visibility::Supervisor)?;
let outputs = monitors.list().await?;
let primary = desktop.choose_primary(&outputs)?;
let scanout = monitors.acquire(primary.id).await?;
scanout.map(&desktop_view, Access::Write)?;
desktop.draw_locked(&desktop_view)?;
service.signal_ready().await?;
```

An app delegates a reserved address range and a reply queue.

```rust
let desktop = Service::connect::<WindowRequest>("desktop/windows")?;
let replies = Queue::<WindowEvent>::create(64, 16384)?;
let view = View::reserve(size.bytes())?;
desktop.send(OpenWindow { size }, &[replies.submit(), view.map_target()])?;
while let Some(event) = replies.next().await? {
    match event.decode()? {
        CanvasAttributeUpdate(attrs) => canvas.install(attrs)?,
        Redraw(frame) => desktop.send(Drawn(frame, canvas.paint()?), &[])?,
        StopDrawing(epoch) => {
            canvas.stop_and_join_writers().await?;
            desktop.send(Stopped(epoch), &[])?;
        }
    }
}
```

For a window, the desktop maps the same RAM section in both processes. It requests redraws concurrently and uses the last complete frame at the deadline.

For fullscreen, F11 and app requests use the same path. Stop composition, clear sensitive pixels, unmap the desktop view and map the scanout in the app. Send a new canvas generation with free drawing enabled.

To lock, stop app input and request a drawing stop. Wait for the matching acknowledgement or a timeout. Revoke the app mapping, remap the desktop and clear it before accepting credentials. A late write after forced revocation can fault the app.

## Kernel ABI

The entry argument points to ten little-endian `u64` fields. They hold version 1, role (0 app, 1 session, 2 service), system queue handle, consumed address, published address, descriptor address, payload address, slot count, payload capacity and service name length. UTF-8 name bytes follow. The kernel uses its process record for access checks.

| Entry | Contract |
| --- | --- |
| Syscalls 10–14 | Send, claim handles, notify or grow, get system queue, create queue. Only the kernel sends to a system queue. |
| Syscall 19 | Complete an awaited send with the receipt handle, status and result. |
| Syscalls 26–28 | Create a zeroed section, reserve a view with an output address, map a section into a view. Modes 0, 1 and 2 unmap, map read-only and map writable. |
| Syscalls 29–31 | List services, publish an endpoint, connect to `service/endpoint`. The list returns the byte length and writes one line per service with start, name and dependencies. Publish with handle zero to withdraw. |
| I/O 7, 9, 11 | Wait for published count to change from `offset`, send and await a receipt, send. The send operations take a `MessageSend` pointer in `buffer`. |
| I/O 12–14 | Launch, signal ready, wait ready. Launch takes a UTF-8 path (flag 0) or service name (flag 1) in `buffer,length`. Completion gives a process handle and PID. Wait on a service handle or use zero for boot completion. |
| I/O 68 | IOCTL code in `flags`, input address and length in `offset,extra1`, registered output handle, length and offset in `buffer,length,extra0`. An exported section handle arrives in `extra`. |

Read the [ring](kernel/src/structs/io_request/message.rs) head with acquire ordering. Index descriptors by `sequence % slots`. The double mapping makes wrapped payloads contiguous. Validate the payload and claim attachments before advancing. Queue grants use `Submit`. View grants use `Map`. An awaited send adds the receipt last.

Store the new consumed count, then read the notification word at `published + 8`. Use `SeqCst` for both. If set, call syscall 12 with null to drain or a layout pointer to request growth. Stop readers before replacing the layout. The pending FIFO grows until allocation fails. Each payload must fit the ring and be at most 1 MiB.

[Monitor controls](libs/kernel_types/src/protocol/display.rs) return the output list in one call. The little-endian list starts with a `u32` count. Each record has a `u64` live ID, four `u32` fields (flags, current mode index, mode count, path length), the UTF-8 instance path and mode records. Flag bits 0 and 1 indicate connected and active. Save the path for preferences. Configure takes ID, mode index and active flag. Acquire takes ID alone.

A native display driver must call `retire_boot_framebuffer` with its adapter node before a reset. The kernel accepts a unique PCI memory BAR match, revokes the export and requests PnP removal. Stop on an ambiguous match. Publish each output as a `DisplayOutput` child with a lower `DisplayClassProtocol`. Register isolated page ranges with the kernel and revoke them before changing or removing the backing memory.
