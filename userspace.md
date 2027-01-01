# Userspace, sessions and boot

Leeward can start one initial process. It supplies process handles, security contexts, object access checks, message queues and memory mappings. Windward tracks session membership in userspace. Leeward needs no session ID or process group for this design.

The [Windward service design](#windward-services) is a proposal. The [kernel interfaces](#process-creation-and-supervision) and [userspace ABI](#userspace-abi) describe the current implementation. See [user_std.md](user_std.md) for the runtime, process heap and DLL exports.

## Initial process

Set `INIT_PROCESS` before you run `cargo xtask build`. Use an absolute path to an `.exe` file in a directory below the root of the guest `C:` volume.

```powershell
$env:INIT_PROCESS = 'C:\System\init.exe'
cargo xtask build --platform x86_64-uefi
```

`xtask` writes `initial_process` under `[userspace]` in `/EFI/Leeward/boot.toml`. Rebuild to change the path. The distribution must install the executable on the system partition before boot. The build does not copy it.

The same setting applies to new images and to `LEEWARD_DISK`. On an existing disk, `xtask` replaces all files on the EFI partition and leaves the system partition unchanged.

If the variable is unset or empty, `xtask` writes the following default.

```toml
[userspace]
initial_process = ""
```

With an empty path or an omitted `[userspace]` table, the loader skips the executable read. The kernel mounts the system volume and continues without starting an initial process. To restore this behavior in PowerShell, set `$env:INIT_PROCESS = $null` and rebuild.

For a nonempty path, the [bootloader](boot/bootloader/src/main.rs) reads the executable from the selected system partition. A missing executable is a boot error. A distribution can also specify up to 64 absolute search directories in `library_paths` under `[userspace.loader]`. The loader passes the image, path and search directories to the kernel through [boot ABI version 4](libs/kernel_abi/src/lib.rs). Deploy the kernel and loader together. The boot configuration and system volume must be trusted. The loader does not verify a publisher signature.

After the first successful system volume attachment, the [kernel](kernel/src/file_system/file.rs) starts the captured image once. The PE loader checks the executable format, machine, entry point and memory layout.

## Windward services

`init.exe` reads entries with `Type = "Service"` from `SYSTEM\CurrentControlSet\Services`. It starts one instance of each service in dependency order. It waits for `READY` before it starts the next service. The registry specifies the image, start mode, restart policy, privileges, device grants and object directories. Each service receives its own security context and its encoded `Parameters` key in the startup environment.

Windward uses the same TOML parser in `init.exe` and `xtask`. Run `cargo xtask install-service <offline-root> <manifest.toml> <service.exe>` in Windward to install one service. Use `cargo xtask register-services <offline-root> [exe-directory]` for the built-in services. On a running system, a service with `administrator = true` can call `user_std::service::install(manifest_path, executable_path)` or the C export `service_install`. Supply absolute paths to trusted files. The installer creates the executable in `C:\System\Services` and writes a new registry key. The registry controls later boots.

| Process | Lifetime | Responsibility |
| --- | --- | --- |
| `init.exe` | System | Start and supervise services. Configure the userspace object root and service access rights. Coordinate shutdown. |
| `auth.exe` | System | Verify credentials and report the authenticated user to `sessionmgr.exe`. The current stub only reports readiness and waits for shutdown. |
| `sessionmgr.exe` | System | Create sessions, launch their processes, record membership and authorize display changes. |
| `display.exe` | System | Acquire physical outputs, control framebuffer mappings and route input to the active desktop. |
| `desktopmgr.exe` | System | Maintain the private login desktop and a separate desktop for each graphical user session. |
| `login.exe` | System | Draw the login interface and request authentication. |

The default service order is `display`, `sessionmgr`, `desktopmgr`, `auth`, then `login`. At startup the session list is empty. The login process sends a bitmap to its private desktop queue. It has no user session. Only the registered authentication service can confirm an identity for a pending login request. The manager checks the request token, login PID and expiry time before it creates a session or resumes a locked session.

Each session record contains the authenticated identity, lifecycle state, [object directory](#windward-object-directories), launch queue and a map of PIDs to child and security context handles. A separate PID index lets the manager find a sender's session. For a graphical session, `sessionmgr.exe` requests a desktop and waits for `DESKTOP_READY` before it authorizes the display. A terminal session has no desktop.

### Windward object directories

The kernel gives every userspace process a [private object directory](#private-process-objects). When a system service needs a stable public name, `init.exe` creates its directory under `\Objects\Services` and grants the service identity access before launch. The managers publish session queues directly under `\Objects\Sessions\<id>` and its children.

Windward defines its paths once for the services and its implementation of [`user_std.dll`](user_std.md#distribution-contract). The DLL locates queues with the caller's rights. The supervisor sets directory permissions. The kernel enforces them even when a program calls `user_api` directly.

Paths in the table are relative to `\Objects`. The owner controls each directory's access list. Grant a publisher `CREATE_CHILD` and `REMOVE_CHILD` only in its assigned directories. It can create subdirectories, publish links to its own queues and remove entries there. For example, `sessionmgr.exe` needs a separate grant on `Sessions` to create and remove session directories.

| Directory | Owner | Who can create or remove children | Who can traverse |
| --- | --- | --- | --- |
| `\Objects` | `init.exe` (kernel creates the root) | `init.exe` | Everyone |
| `Services` | `init.exe` | `init.exe` | Everyone |
| `Services\Init` | `init.exe` | `init.exe` | Everyone |
| `Services\Authentication` | `init.exe` | `init.exe`, `auth.exe` | Everyone |
| `Services\SessionManager` | `init.exe` | `init.exe`, `sessionmgr.exe` | Everyone |
| `Services\DesktopManager` | `init.exe` | `init.exe`, `desktopmgr.exe` | Everyone |
| `Services\Display` | `init.exe` | `init.exe`, `display.exe` | Everyone |
| `Services\Login` | `init.exe` | `init.exe`, `login.exe` | Everyone |
| `Services\<service>\Private` | `init.exe` | `init.exe`, the assigned service | All system services |
| `Sessions` | `init.exe` | `init.exe`, `sessionmgr.exe` | Everyone |
| `Sessions\<id>` | `sessionmgr.exe` | `sessionmgr.exe` | Session manager, session members and the desktop manager for graphical sessions |
| `Sessions\<id>\Desktop` | `sessionmgr.exe` | `sessionmgr.exe`, current `desktopmgr.exe` | Both managers and session members |

The owner retains all directory rights. Grant other callers only the rights in the table. `TRAVERSE` permits lookup by name. Listing names requires `ENUMERATE`. Changing a directory's access list requires `CONFIGURE`. An application can name its own queues privately and pass reply handles. It needs a separate grant to publish under `\Objects`.

Assign each user session a nonzero ID. Create `Desktop` only for graphical sessions. Grant each member identity `TRAVERSE` on its own `<id>` directory. The `Desktop` directory can grant `Everyone` traversal because lookup must first pass the session directory check. This requires no kernel session group.

### Named queues

The publisher creates and consumes each queue. Each name gives one recipient principal `SUBMIT` only. The caller must also have `TRAVERSE` on every parent. A service checks the kernel-supplied sender PID before it performs a restricted operation. A caller cannot select a session by supplying its ID.

| Queue below `\Objects` | Publisher | Who can open with `SUBMIT` | Requests the service accepts |
| --- | --- | --- | --- |
| `Services\Init\Information` | `init.exe` | Everyone | Query public service status. |
| `Services\Init\Control` | `init.exe` | All services | Only administrators can install, start, stop or restart a service or request system shutdown. |
| `Services\Authentication\Private\Authenticate` | `auth.exe` | All services | The stub publishes its inbox. It does not verify credentials. |
| `Services\Login\Private\Inbox` | `login.exe` | All services | Accept login prompts from the session manager. |
| `Services\SessionManager\Information` | `sessionmgr.exe` | Everyone | Return the sender's session ID and desktop manager PID. Only the desktop manager can check a PID against a specified session. |
| `Services\SessionManager\Control` | `sessionmgr.exe` | Everyone | Accept authentication results from `auth.exe`, switch requests from login, lock or logout from the active user desktop or terminal and fullscreen requests from the active user desktop. |
| `Services\Display\Information` | `display.exe` | Everyone | Query outputs and modes. |
| `Services\Display\Presentation` | `display.exe` | Everyone | Accept views, stop acknowledgements and frames only from the authorized writer for the current generation. |
| `Services\Display\Private\Control` | `display.exe` | All services | Only the session manager can select a desktop or fullscreen writer, restore the desktop or deactivate an output. |
| `Services\DesktopManager\Private\Control` | `desktopmgr.exe` | All services | Only the session manager can create, activate or close a desktop. |
| `Services\DesktopManager\Private\Login` | `desktopmgr.exe` | All services | Only the login process can submit the login bitmap. |
| `Sessions\<id>\Launch` | `sessionmgr.exe` | Callers with session traversal rights | Launch an application or wait for a child. Check that the sender belongs to this session. |
| `Sessions\<id>\Desktop\WindowManager` | `desktopmgr.exe` | Callers with session traversal rights | Accept requests from verified session members. |

The service group can submit messages through every `Private` directory. The publisher still checks the sender for restricted requests. It can compare the sender PID with the `QueueOwner` of a known endpoint. The kernel permits only the owner to publish its queue. The supervisor tracks readiness and exit. It sends no service PID notifications.

To open a window, `user_std.dll` queries `Services\SessionManager\Information` for the caller's session ID and desktop manager PID. For session 1 it opens `\Objects\Sessions\1\Desktop\WindowManager` with `SUBMIT`. The desktop manager verifies membership with `session_member(session_id, pid, out)`. A terminal session has no such endpoint.

On service exit, the kernel removes the process directory and its queue links. The service directory remains. The replacement publishes new queues at the same service paths. Clients must reopen them. Use a process wait to detect when a client exits. Keep the service queue open for its replacement. On logout, remove empty session directories from the bottom up.

### Application launches

Give `sessionmgr.exe` the `LAUNCH` privilege. It needs no `DELEGATE` privilege or monitor grant for ordinary session launches. Start applications and terminals with explicit contexts that omit `LAUNCH`. The [path-only launch](kernel/src/syscalls/syscall_impl.rs) gives the child `LAUNCH` and would let it bypass the manager.

When a terminal starts a compiler, the proposed `user_std.dll` launch API sends a request to `sessionmgr.exe`. The [kernel](kernel/src/syscalls/syscall_impl.rs) puts the actual sender PID in the [message descriptor](libs/user/user_types/src/message.rs). The manager uses this PID to select the session. Ignore any caller-supplied claim about identity or session membership.

The manager checks the session's launch policy, resolves the executable and copies request data into private memory. The example uses the existing [security](libs/user/user_api/src/security.rs) and [process](libs/user/user_api/src/process.rs) APIs. A single event loop handles launches, exits and logout in order.

```rust
use user_api::object::{ObjectRights, Principal};
use user_api::process::Launch;
use user_api::security::{Privileges, create_context};

let sender = message.descriptor().sender;
let session_id = *membership.get(&sender).ok_or(LaunchError::UnknownCaller)?;
let session = sessions.get_mut(&session_id).ok_or(LaunchError::UnknownSession)?;
if !session.accepts_launches() {
    return Err(LaunchError::SessionClosing);
}

let context = create_context(&image, Privileges::empty(), &[], &[])?;
let launch = Launch::with_context(&context)
    .arguments(&arguments)
    .environment(&environment)
    .working_directory(&working_directory)?;

let member = Principal::Identity(&context);
session.directory.set_access(member, ObjectRights::TRAVERSE)?;
let child = match launch.spawn(&mut io) {
    Ok(child) => child,
    Err(error) => {
        session.directory.set_access(member, ObjectRights::empty())?;
        return Err(error.into());
    }
};

let pid = child.id();
membership.insert(pid, session_id);
session.processes.insert(pid, (child, context));
```

Record the child before replying to the caller. The compiler belongs to the terminal's session. If it starts another program, that request follows the same path. A direct kernel launch from either process fails the privilege check.

The kernel records the manager as the parent. The terminal is the logical parent. Return a launch identifier to the terminal and provide wait and exit status through IPC. Check the requesting PID before releasing the result.

Resolve the intended working directory explicitly. An empty descriptor selects the manager's directory. File and process handles cannot travel as message attachments. Redirected streams need a queue protocol or handles that the manager already owns.

### Exit, logout and recovery

- **Exit.** Retain each `Child` handle and submit `ProcessWait` to collect the exit code and reason. A wait also completes if the child has already exited. The [kernel exit notification](kernel/src/executable/program.rs) is best effort and contains only the PID. Clear the identity's directory grants before dropping its context. Remove the PID from both records and retain any result the logical parent still needs.
- **Lock or switch user.** Activate the restricted login desktop. Keep the previous session and its applications running. Require authentication before restoring that session.
- **Logout.** Stop accepting launches for the session. Withdraw its display access, request orderly shutdown and use `ObjectDestroy` on remaining child handles after a timeout. Wait for exit before removing the session.
- **Manager failure.** Children can survive the manager. Its replacement cannot recover the original `DESTROY` handles from PIDs alone. The display service must withdraw access when its controller exits. Reject unknown senders and keep the display locked until a trusted controller is available. Recovery of surviving sessions remains an open design issue.

## Display and session switching

The display service acquires one framebuffer section per output through `IOCTL_MONITOR_ACQUIRE`. It retains the section handle until the output changes or is removed. Only the mapping changes when users switch. Neither the login application nor the session manager receives the framebuffer handle.

### Authorization

Use the three [named queues](#named-queues) in `\Objects\Services\Display`. Applications use `user_std.dll` for discovery.

Restrict `Control` through the [object manager](#object-directories). For each output, `display.exe` records the authorized desktop PID, optional fullscreen PID and an activation generation. Advance the generation each time the service authorizes a writer. Reject requests from previous activations, even if the same PID can draw again.

```rust
use user_api::memory::Protection;

let owner = output.active.as_ref().ok_or(DisplayError::Inactive)?;
let writer = owner.fullscreen_pid.unwrap_or(owner.desktop_pid);
if message.descriptor().sender != writer || request.generation != owner.generation {
    return Err(DisplayError::AccessDenied);
}
output.scanout.map(&submitted_view, Protection::ReadWrite)?;
```

The writer reserves an address range with [`View::reserve`](libs/user/user_api/src/memory.rs) and sends [`Grant::view`](libs/user/user_api/src/message.rs) directly to `display.exe`. The service retains the attached view handle for revocation. A received view grants `MAP` only. The desktop cannot forward an application's view to the display service.

### Windows and exclusive fullscreen

For an ordinary window, the application sends a view and a reply queue to its desktop. The desktop checks the sender's membership with `sessionmgr.exe` before accepting the window. It maps a RAM section into both processes, requests redraws concurrently and composes the last complete frames into the active framebuffer. [`MemorySection::map`](kernel/src/memory/section.rs) permits multiple views of a RAM section and only one live view of a hardware section.

For exclusive fullscreen, the desktop checks focus and window ownership. It sends the application PID to `sessionmgr.exe`. The manager verifies that the sender is the active session's desktop and that the application belongs to that session. It then authorizes the application on `Control`. The application supplies its own framebuffer view on `Presentation`. Leaving fullscreen restores the desktop through the same switch procedure.

### Switch procedure

1. `sessionmgr.exe` authorizes the next writer for each affected output. A change of session requires a new generation even when the desktop manager PID stays the same. For a lock or user switch, select the login desktop first.
2. `display.exe` stops input delivery and rejects new mapping requests. It asks the current writer to stop drawing. The writer stops its drawing threads and acknowledges the current generation.
3. After the acknowledgement or a timeout, `display.exe` calls `Section::unmap` on the old view. A late write can fault the old process. If revocation fails, keep input disabled and stop the switch.
4. Map the section into a view in `display.exe`, clear the previous pixels and unmap that view. If any step fails, keep the output unavailable.
5. Send the new generation and display mode to the authorized writer. Check its sender PID and generation before mapping the section into its view. Resume input after the writer confirms its first frame.

For a lock or user switch, clear all affected outputs before accepting credentials. After `auth.exe` confirms the user, the manager repeats this procedure for the selected user desktop. `display.exe` never needs a list of session members.

## User DLLs

The loader reserves [`user_std.dll`](user_std.md#distribution-contract) for `C:\System\Lib\user_std.dll`. This rule applies to direct imports, dependencies and explicit loads. A missing system library fails the load. A DLL in this directory resolves its own dependencies there. A previously loaded application module cannot supply a system DLL's imports.

For other names, the loader searches the executable directory and then the configured library directories. A dynamic load can supply extra search directories before these directories. Kernel driver search paths stay separate.

User images use PE section permissions. Keep writable and executable sections on separate pages. The loader applies relocations, resolves imports and assigns TLS indices before mapping the pages. The kernel shares immutable DLL pages across processes when the path, shared page bytes and permissions match. It keeps writable data, relocation targets, import slots and TLS data private. Pinned ranges delay reclamation.

Use required PE imports for functions that must be present at startup. For an optional module, use `ModuleLoad` and then `SYS_MODULE_RESOLVE`. Keep the module loaded until all calls through its addresses finish. Coordinate unload with other threads in the process.

## Process creation and supervision

The [initial process](kernel/src/executable/boot_packages.rs) receives the `STARTUP_INITIAL` flag, all device interface grants and the `LAUNCH` and `DELEGATE` privileges. It owns the root directory for userspace objects. Driver registration stays in the kernel registry.

[ProcessLaunch](libs/user/user_types/src/startup.rs) supports two forms.

- Supply an image path and set `security_context` to zero. The child gets a fresh identity, `LAUNCH` and at most the parent's `OBSERVE` grants. It inherits no groups.
- Supply an authorized security context handle and leave the image descriptor zeroed. The kernel uses the image and identity bound to the context. Reuse the context to retain the identity across a restart.

Both forms require `LAUNCH`. The kernel copies arguments and environment bytes before it queues the operation. Their combined size must not exceed 1 MiB. The optional `bootstrap_queue` must be a live ordinary queue with `CONSUME`, `SUBMIT` and `TRANSFER`. The child receives a local `SUBMIT` handle before its first thread runs. The system queue accepts messages only from the kernel.

`working_directory` is a UTF-8 path descriptor. An empty descriptor selects the caller's current working directory. The kernel resolves a relative path at submission. The initial process starts in the executable directory.

Supply the three `stdio` handles in the order `STDIN`, `STDOUT`, `STDERR`. Zero means unassigned. Each nonzero handle requires `OBSERVE`, `SUBMIT` and `TRANSFER`. A file also requires `READ_DATA` for input or `WRITE_DATA` for output. The child receives local handles with these rights only. Each userspace file wrapper starts at position zero. Use atomic append for shared output. A live ordinary queue can serve as a stream service endpoint. The SDK defines that protocol. This launch operation does not change the message attachment rules.

A supervisor can wait for a readiness message on the bootstrap queue and a process exit on its system queue. Check the sender PID against the launch completion. A `SYSTEM_PROCESS_EXIT` message contains the child PID as a little-endian `u64`. A process handle with `WAIT` also supports `ProcessWait`.

## Security contexts

[SecurityContextCreate](libs/user/user_types/src/security.rs) binds an executable to a new kernel identity, a privilege mask, up to 32 device grants and up to 64 group memberships. Set reserved fields to zero. Pass group memberships as handles to other security contexts with `OBSERVE`. Each referenced identity becomes a group for access checks. A caller cannot supply a numeric identity. These groups control object access. Session membership alone grants no kernel rights.

The [kernel](kernel/src/security.rs) rejects privileges and device rights outside the caller's grants. Delegation of a group, `DELEGATE` or a device right beyond `OBSERVE` requires `DELEGATE`. The executable for such a context must be in the initial process directory or a subdirectory. User file operations protect the system directory and the top-level directories containing the initial image and configured libraries against writes and deletion. The initial process can use `CreateNew` under its trusted directory to install files. This operation fails if the file exists.

For example, `init.exe` can give `display.exe` monitor access and give `sessionmgr.exe` permission to launch processes. Both services run from the protected system directory in this layout.

```rust
use user_api::security::{DeviceInterfaceId, ObjectRights, Privileges, create_context};
use user_api::user_types::device::display::MONITOR_INTERFACE;

let monitor = ObjectRights::OBSERVE | ObjectRights::CONFIGURE | ObjectRights::ACQUIRE_MEMORY;
let display = create_context(
    r"C:\System\Services\display.exe",
    Privileges::empty(),
    &[(DeviceInterfaceId::new(MONITOR_INTERFACE).ok_or("invalid monitor interface")?, monitor)],
    &[],
)?;
let manager = create_context(
    r"C:\System\Services\sessionmgr.exe",
    Privileges::LAUNCH,
    &[],
    &[],
)?;
```

## Object directories

### Private process objects

The [kernel](kernel/src/executable/program.rs) creates `\Process\<pid>\Objects` before the first userspace thread runs. Only the owning PID can open this directory or its descendants. This restriction also applies to processes that share a security identity. The owner gets all directory rights. The kernel manages `Program` and `Resources` separately.

For example, a display service with PID 3 can have two names for the same queue.

```text
\Process\3
├── Program
├── Resources
│   ├── Threads
│   └── Modules
└── Objects
    └── Control                    → Queue A (PID 3 only)

\Objects\Services\Display\Private
└── Control                        → Queue A (service group)
```

Use [`process::objects()`](libs/user/user_api/src/process.rs) to open the private directory. Use [`MessageQueue::create_named`](libs/user/user_api/src/message.rs) to create an ordinary queue and give the current process a `SUBMIT` link in the supplied directory. Keep the returned queue to receive messages. Opening a name never grants `CONSUME` or `TRANSFER`. Both calls work with `no_alloc`.

`MessageQueue::create` still creates an unnamed queue. A private name is optional. Executor domains and completion queues use handles only. The system message queue cannot be published.

### Shared directories and queue links

The [kernel namespace](kernel/src/object_manager/namespace.rs) defines the shared root `\Objects` and default device links. Windward chooses service paths below that root. The shared `user_types` crate defines numeric IDs, rights and wire formats.

The initial process can configure the shared root's access list. Other identities initially have `TRAVERSE` only. A lookup requires `TRAVERSE` on each parent from the shared or private root. A directory created with `Handle::create_directory` grants all directory rights to its creator's identity.

Use a [`PrincipalDescriptor`](libs/user/user_types/src/object.rs) pointer for a grant or queue recipient. Set `reserved` to zero. All nonzero handles require `OBSERVE`.

| Kind | Handle | Grant applies to |
| --- | --- | --- |
| `PRINCIPAL_EVERYONE` | Zero | All processes |
| `PRINCIPAL_PROCESS` | Process handle or zero for the caller | One PID |
| `PRINCIPAL_IDENTITY` | Security context handle or zero for the caller | The exact identity |
| `PRINCIPAL_GROUP` | Security context handle | Processes with that identity in their group list |

Access changes affect subsequent opens. Existing handles keep their rights. To [publish a link](kernel/src/syscalls/syscall_impl.rs), the caller must own the queue and hold `CONSUME`, `SUBMIT` and `TRANSFER` on it. The destination directory requires `CREATE_CHILD`. Each link points directly to the queue and has its own recipient. An existing name cannot be overwritten.

For example, `init.exe` creates the [display directory](#windward-object-directories) under `Services` before it starts `display.exe`. It uses the `display` security context from the [example above](#security-contexts).

```rust
use user_api::object::{ObjectRights, Principal};

let directory = services.create_directory("Display")?;
directory.set_access(Principal::Everyone, ObjectRights::TRAVERSE)?;
directory.set_access(
    Principal::Identity(&display),
    ObjectRights::CREATE_CHILD | ObjectRights::REMOVE_CHILD,
)?;
```

The [kernel](kernel/src/security.rs) combines grants that match the caller. `init.exe` also creates `Private` under `Display`. It grants the service group `TRAVERSE` and the display identity permission to publish. On the first control request, the display service checks the sender against the owner of `SessionControl`. It waits on that process to detect its exit.

```rust
use user_api::message::MessageQueue;
use user_api::object::{Handle, ObjectRights, ObjectTag, Principal};
use user_api::process;

let objects = process::objects()?;
let control = MessageQueue::create_named(&objects, "Control", 128, 65536)?;
let presentation = MessageQueue::create_named(&objects, "Presentation", 128, 65536)?;
let information = MessageQueue::create_named(&objects, "Information", 128, 65536)?;

let directory = Handle::open(
    r"\Objects\Services\Display",
    ObjectTag::Directory,
    ObjectRights::CREATE_CHILD | ObjectRights::REMOVE_CHILD,
)?;
let private = Handle::open(r"\Objects\Services\Display\Private", ObjectTag::Directory, ObjectRights::CREATE_CHILD)?;
private.publish("Control", control.handle(), Principal::Everyone)?;
directory.publish("Presentation", presentation.handle(), Principal::Everyone)?;
directory.publish("Information", information.handle(), Principal::Everyone)?;
```

An open `Presentation` queue lets a process submit a request. The [writer check](#authorization) determines whether it can draw.

`Handle::remove` removes one name. Other names and open handles remain valid. Closing the last `CONSUME` handle shuts down the queue and [removes all its links](kernel/src/object_manager/manager.rs). On process exit the kernel drains the handle table and removes the entire PID subtree.

Names are case-insensitive. Use a single component with up to 128 ASCII letters, digits, periods, underscores or hyphens. The names `.` and `..` are invalid. The maximum depth is 32 components including the root directory.

## Device access

Drivers register a [DeviceInterfaceId](libs/user/user_types/src/object.rs) and the rights for each IOCTL. PnP publishes the default link for a control device and adds an escaped instance name for a stack device. Device removal retires the links. The interface ID determines which device grant applies. Use a dotted name of up to 63 ASCII bytes. Each component can contain lowercase letters, digits and internal hyphens. For example, the monitor interface is `leeward.display.monitor`.

Use `SYS_OBJECT_ACQUIRE` with the supplied path, `ObjectTag::Device` and the required rights. Use `SYS_OBJECT_QUERY` with `ObjectInformationClass::Device` and `OBSERVE` to check `DeviceInfo.interface_id` before issuing an IOCTL.

The [object manager](kernel/src/object_manager/manager.rs) checks the target type, the security descriptor, the link limit and the supported rights. The handle receives exactly the requested rights. A zero mask, an unknown bit or a missing right fails the open. A second link to the same device cannot add rights.

A combined mask requires every bit. The kernel rejects unlisted codes from userspace. A memory export requires `ACQUIRE_MEMORY` in the IOCTL declaration and in the handle.

```rust
use user_types::device::display::{
    IOCTL_MONITOR_ACQUIRE, IOCTL_MONITOR_CONFIGURE, IOCTL_MONITOR_LIST, MONITOR_INTERFACE,
};
use user_types::object::ObjectRights;

init.publish_interface(
    MONITOR_INTERFACE,
    &[
        (IOCTL_MONITOR_LIST, ObjectRights::OBSERVE),
        (IOCTL_MONITOR_CONFIGURE, ObjectRights::CONFIGURE),
        (IOCTL_MONITOR_ACQUIRE, ObjectRights::ACQUIRE_MEMORY),
    ],
).map_err(error)?;
```

The handle refers to one driver layer and device generation. Removal invalidates its handles and removes its links. A new device at the same path requires a new open. Removing a link alone leaves existing handles valid. A duplicate can keep or reduce rights. A message can transfer only queue `SUBMIT` or view `MAP` access. Device handles cannot transfer.

Only the owner can open a named process resource. Other processes can request `OBSERVE` and `WAIT` on a user program. The kernel program is private. The parent receives a separate handle with `DESTROY` when it launches a child.

## Userspace ABI

Use [user_api](libs/user/user_api/src/lib.rs) for Rust wrappers or [user_sys](libs/user/user_sys/src/lib.rs) for raw calls. The [Cargo setup](user_std.md#source-and-sdk-layout) describes how to use these crates with and without an allocator.

Use [user_types](libs/user/user_types/src/lib.rs) for the [syscall numbers and signatures](libs/user/user_types/src/syscall.rs), [I/O records](libs/user/user_types/src/io.rs), [status codes](libs/user/user_types/src/status.rs), [file flags](libs/user/user_types/src/fs.rs), [executor records](libs/user/user_types/src/executor.rs) and [section modes](libs/user/user_types/src/memory.rs). The kernel builds its dispatch table from the same syscall list.

The initial thread receives [ProcessStartup](libs/user/user_types/src/startup.rs) by address. Check `version` before you read the other fields. Version 4 occupies 160 bytes. It contains the flags, system queue handle and layout, optional bootstrap handle, argument and environment ranges, page size, heap layout and three standard stream handles. Empty ranges have a zero address and length.

A thread created with `SYS_CREATE_TASK` receives the supplied `context` value. The target ABI passes that argument in `RCX` on x86-64 and `X0` on AArch64. Neither entry has a return address. When `main` returns, the runtime cleans up the calling thread and passes its return code to `SYS_THREAD_EXIT_CODE`. Other threads continue to run. The last thread to exit normally supplies the process exit code. Use `SYS_PROCESS_EXIT` to end the entire process immediately.

The loader reserves `heap_reserve` bytes at `heap_base`. It maps only the first `heap_commit` bytes. A zero base means that the image requested no heap. Use `page_size` for address alignment. The kernel rounds byte counts up to a page boundary. Commit pages before you access them. Private pages are writable and cannot execute code. You can use committed pages for syscall arguments and registered I/O buffers.

| Entry | Contract |
| --- | --- |
| Syscall 0 | Write a UTF-8 diagnostic message with `(pointer, length)`. |
| Syscalls 1–2 | Terminate a thread by handle. Create a thread with `(entry, context, stack_reserve, stack_commit)`. Pass the executable address directly. Zero sizes select defaults. The entry receives the context. |
| Syscalls 3–5 | Create a completion queue in an I/O domain. Submit one operation or a batch. Batch submission returns the accepted prefix length and writes the corresponding request IDs. |
| Syscalls 6–8 | Poll, wait or request cancellation. Wait uses a relative nanosecond timeout. Zero polls. `u64::MAX` waits indefinitely. Drain the final completion before reusing a range. |
| Syscall 9 | Get a handle to the calling thread. |
| Syscalls 10–14 | Send, claim handles, notify or grow, get system queue, create queue. Only the kernel sends to a system queue. |
| Syscall 15 | Open an object with a UTF-8 path pointer, path length, object tag and rights mask. Use the [shared object ABI](libs/user/user_types/src/object.rs). |
| Syscall 16 | Close a handle. |
| Syscall 17 | Publish a link to the caller's ordinary queue with `(parent, name_descriptor, queue, recipient)`. The parent requires `CREATE_CHILD`. The queue requires `CONSUME`, `SUBMIT` and `TRANSFER`. The recipient can open it with `SUBMIT` only. |
| Syscall 18 | Remove a link or empty directory with `(parent, name_descriptor)`. The parent requires `REMOVE_CHILD`. |
| Syscall 19 | Complete an awaited send with the receipt handle, status and result. |
| Syscall 20 | Duplicate a handle with a nonempty subset of its rights. |
| Syscall 21 | Register `(address, length, access)` for I/O. Use `ReadWrite` for a device or kernel output buffer. |
| Syscalls 22–23 | Create or configure an I/O domain. Keep a handle open while submitting operations to its queues. |
| Syscall 24 | Query an object with `OBSERVE`. The `QueueOwner` class uses `SUBMIT` to return the PID of a live queue owner. Basic information includes the granted and supported rights. Device information includes the interface ID and generation. |
| Syscall 25 | Get the NUL-terminated working directory in thread-local storage. Pass zero for the caller or an observed process handle. |
| Syscalls 26–28 | Create a zeroed section, reserve a view with an output address, map a section into a view. Modes 0, 1 and 2 unmap, map read-only and map writable. |
| Syscall 29 | Create a directory with `(parent, name_descriptor)`. The parent requires `CREATE_CHILD`. Returns a directory handle. |
| Syscall 30 | Set one access entry with `(directory, principal, rights)`. The handle requires `CONFIGURE` and every assigned right. Zero clears the entry. |
| Syscall 31 | List names with `(directory, output, capacity)` and `ENUMERATE`. Returns the required byte count. If the buffer fits, the kernel writes sorted NUL-terminated names. |
| Syscall 32 | Reserve `(bytes, initial_commit)`. Returns the base address. Use a positive size and an initial commit from zero to the requested size. |
| Syscall 33 | Commit `(address, bytes)`. New pages contain zeros. Pages that already have a mapping keep their data. |
| Syscall 34 | Decommit `(address, bytes)`. Free the pages and keep the address range reserved. |
| Syscall 35 | Release `(base)`. Free the entire private reservation and its pages. |
| Syscall 36 | Create a security context from a `SecurityContextCreate` pointer. The returned handle has `OBSERVE` and `LAUNCH`. Query it with `ObjectInformationClass::SecurityContext`. |
| Syscall 37 | Resolve a named export with `(module_handle, name, length)`. Use a live module in the caller's process with `OBSERVE`. Supply 1 to 4096 case-sensitive name bytes without a trailing NUL. The result is the virtual address or `ProgErr::NotFound` for an absent direct export. |
| Syscalls 38–39 | `SYS_PROCESS_EXIT` ends the process with a `u32` code. `SYS_THREAD_EXIT` ends only the calling thread with code zero. |
| Syscall 40 | Read monotonic nanoseconds. |
| Syscall 41 | Wait on `(address, expected, timeout_ns)`. Supply an aligned process-local `u32` and a relative timeout in nanoseconds. Zero polls. `u64::MAX` waits indefinitely. Returns `WAIT_WOKEN`, `WAIT_CHANGED` or `WAIT_TIMEOUT`. Recheck the condition after a wake. |
| Syscall 42 | Wake up to `count` waiters on an address in the same process. Returns the number woken. Use `u32::MAX` for all. |
| Syscall 43 | Write `SystemInfo` to the supplied address. It contains the page size and online processor count. |
| Syscalls 44–46 | Get the caller PID, copy the executable path with `(output, capacity)`, or yield the CPU. The path call returns the UTF-8 byte count without a terminator. A short buffer stays unchanged. |
| Syscall 47 | Write `WallTime` in Unix seconds and nanoseconds. The kernel advances the [firmware time at boot](https://uefi.org/specs/UEFI/2.10/08_Services_Runtime_Services.html) with the monotonic clock. An unspecified firmware time zone is treated as UTC. |
| Syscall 48 | Fill `(output, length)` with random bytes. Returns the number written. Calls 47 and 48 return `CommonErr::Unavailable` if their boot source is missing. |
| Syscall 55 | Read a registry key as an encoded `registry_format::Key`. Only the initial identity can use this call. |
| Syscall 56 | `SYS_THREAD_EXIT_CODE(code)` ends the calling thread with a `u32` code. The same rule applies to all threads. |
| Syscall 57 | Create a new registry subtree from an encoded `registry_format::Key`. Only the initial identity can use this call. The kernel applies the edits in one batch. |
| I/O 1 | Open a UTF-8 path in `buffer,length` with [open flags](libs/user/user_types/src/fs.rs). The completion returns a private file handle in `result` and the size at open in `extra`. |
| I/O 2–3 | Read or write the file in `target_handle`. Use `buffer` for the registration, `extra0` for its byte offset and `length` for the transfer size. Set `flags` to zero and specify the file position in `offset`. For sequential I/O, advance the userspace cursor by the transferred count, including partial transfers. |
| I/O 4 | Delete by writable file handle or by path in `buffer,length` with a zero handle. |
| I/O 5 | List a path in `buffer,length`. Use `target_handle` for a writable registration and `extra0,extra1` for offset and capacity. The result is the byte count and `extra` is the entry count. Each UTF-8 name ends with a NUL. A short buffer returns `IO_STATUS_BUFFER_TOO_SMALL` and the required byte count. Use a zero handle and capacity for a size query. |
| I/O 6 | Change the process working directory to the path in `buffer,length`. |
| I/O 7 | Wait for the published count to change from `offset`. |
| I/O 8 | Request explicit destruction of an object with `DESTROY`. Existing process and thread handles retain `WAIT` access after termination. Close ordinary private handles with syscall 16. |
| I/O 9, 11 | Send and wait for a receipt, or send without a receipt. Supply a `MessageSend` pointer in `buffer`. |
| I/O 10 | Load a DLL using its path in `buffer,length` and an optional array of search directory descriptors in `extra0,extra1` (address and count). Zero `flags` and `target_handle`. Completion returns a module handle. |
| I/O 12 | Launch with `buffer` pointing to `ProcessLaunch` and `length` equal to its size. Zero the flags, target handle, offset and extra fields. Completion gives a process handle and PID. |
| I/O 13 | Wait for thread retirement with a thread handle that grants `WAIT`. A late wait also completes. |
| I/O 14–15 | Create or remove a single directory at the path in `buffer,length`. |
| I/O 16 | Rename the file in `target_handle` to the path in `buffer,length`. |
| I/O 17–18 | Flush a file or set its size to `length`. |
| I/O 19 | Append a registered range atomically. Use the same buffer fields as a write. The completion returns the transferred count in `result` and the new file size in `extra`. |
| I/O 20 | Reserved. Seek in userspace. For a position relative to the end, use I/O 21 to get the current size. |
| I/O 21 | Get file metadata. The result is the size. The low 32 bits of `extra` contain filesystem attributes. Check `FILE_DIRECTORY` for a directory. |
| I/O 22 | Zero the range at `offset` for `length` bytes. |
| I/O 66 | Wait for `offset` nanoseconds. |
| I/O 67 | Wait for process exit with a process handle in `target_handle`. The result contains the exit code. `extra` contains [`ExitReason`](libs/user/user_types/src/startup.rs). |
| I/O 68 | IOCTL code in `flags`, input address and length in `offset,extra1`, registered output handle, length and offset in `buffer,length,extra0`. An exported section handle arrives in `extra`. |

Files, I/O registrations and completion queues use private handles. Pending operations retain their files and registered buffers. Closing the last queue handle wakes waiters and requests cancellation of outstanding operations. Drain all required completions before you close that handle.

A duplicate cannot acquire new rights. File reads require `SUBMIT` and `READ_DATA`. Writes require `SUBMIT` and `WRITE_DATA`. File changes such as rename and resize also require `CONFIGURE`.

Syscalls 33–35 return zero on success. Commit and decommit require a nonempty range in one private reservation. A pin that overlaps the affected range prevents decommit and release. Memory error 3 indicates an invalid range. Memory error 4 indicates a pin.

Read the [ring](libs/user/user_types/src/message.rs) head with acquire ordering. Index descriptors by `sequence % slots`. The double mapping makes wrapped payloads contiguous. Validate the payload and claim attachments before advancing. Queue grants use `Submit`. View grants use `Map`. An awaited send adds the receipt last.

Store the new consumed count, then read the notification word at `published + 8`. Use `SeqCst` for both. If set, call syscall 12 with null to drain or a layout pointer to request growth. Stop readers before replacing the layout. The pending FIFO grows until allocation fails. Each payload must fit the ring and be at most 1 MiB.

[Monitor controls](libs/user/user_types/src/device/display.rs) return the output list in one call. The little-endian list starts with a `u32` count. Each record has a `u64` live ID, four `u32` fields (flags, current mode index, mode count, path length), the UTF-8 instance path and mode records. Flag bits 0 and 1 indicate connected and active. Save the path for preferences. Configure takes ID, mode index and active flag. Acquire takes ID alone.

A native display driver must call `retire_boot_framebuffer` with its adapter node before a reset. The kernel accepts a unique PCI memory BAR match, revokes the export and requests PnP removal. Stop on an ambiguous match. Publish each output as a `DisplayOutput` child with a lower `DisplayClassProtocol`. Register isolated page ranges with the kernel and revoke them before changing or removing the backing memory.
