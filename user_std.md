# Userspace standard and application linking

The kernel repository supplies three userspace crates for the [boot and syscall interface](userspace.md#userspace-abi). They work in a freestanding program. Windward supplies the distribution DLL and the freestanding runtime. The Rust `std` port and Tokio integration are planned.

Rust `std` is the Rust standard library. The `user_std` crate supplies bindings to the distribution ABI. The distribution implements that ABI in `user_std.dll`.

## Distribution contract

A compatible distribution supplies one PE library at `C:\System\Lib\user_std.dll`. It must supply the [named exports](#direct-dll-exports) for the target architecture. The distribution can use any language, build system or internal service layout. It needs no provider crate, specific supervisor or prescribed private object tree.

The DLL runs in the calling process with the caller's rights. It locates services, selects object paths and translates calls to the distribution's protocols. Services keep shared state and enforce their access rules. The kernel still checks object rights and device grants.

The [portable application format](applications.md) is independent of the distribution ABI. Any manager that supports the format version can read the same package. Other managers can use a converter. Each distribution chooses how to install, update and remove applications. The ABI requires no package manager or installation database.

## Source and SDK layout

The [userspace Cargo workspace](libs/user/Cargo.toml) has three `#![no_std]` packages. Each package can be a direct Cargo dependency outside the kernel repository.

| Package | Responsibility |
| --- | --- |
| [user_types](libs/user/user_types/src/lib.rs) | Define the ABI records, constants, error encoding and syscall signatures shared with the kernel. |
| [user_sys](libs/user/user_sys/src/lib.rs) | Generate unsafe raw calls from the [syscall list](libs/user/user_types/src/syscall.rs). Return the kernel result as a `u64`. |
| [user_api](libs/user/user_api/src/lib.rs) | Decode results, own handles and expose processes, threads, memory, security contexts, messages, files, system data and I/O. Re-export `user_sys` and `user_types`. |

A project next to the kernel checkout can use the default API with one dependency.

```toml
[dependencies]
user_api = { path = "../leeward/libs/user/user_api" }
```

The default `alloc` feature enables owned paths, directory lists, registered buffers, buffer pools and the async completion driver. The program needs a global allocator. [`user_rt` registers one by default](#rust-allocator-selection). For a program without a heap, use this dependency instead.

```toml
[dependencies]
user_api = { path = "../leeward/libs/user/user_api", default-features = false, features = ["no_alloc"] }
```

Disabling the default features alone also removes `alloc` and its optional `spin` dependency. The explicit `no_alloc` feature takes precedence if Cargo enables both features for the same package. This affects every consumer of that package in the build. Use `default-features = false` alone in reusable libraries that can work in either mode.

For native x86-64 and AArch64 calls, build with `target_os = "leeward"` or pass `--cfg leeward` to rustc when building the target crates. On a host build, the raw calls return `CommonErr::NotImplemented` with the syscall number. This prevents a host process from issuing Leeward syscall numbers to the host kernel.

The crates supply no entry point, allocator, panic handler or task scheduler. Adopt the kernel startup record once with `process::Startup::from_raw` and keep its argument and environment storage valid for the lifetime of the returned slices. Wrap a raw handle with `Handle::from_raw` only when ownership transfers to the caller. Use `Handle::duplicate` for a second owner.

Windward keeps the `user_std` bindings and `user_rt` startup code in its userspace source tree. It generates `user_std.h` from the Rust declarations. The linker generates an import library for each target. The distribution can implement the DLL with `user_api` and `user_sys` directly. To prevent a dependency cycle, keep the DLL independent of its client bindings, `user_rt` and any build of Rust `std` that needs this DLL to start.

## What an application links

| Consumer | Build input | Runtime dependency |
| --- | --- | --- |
| Ordinary Rust application | Leeward target startup and Rust `std` from the toolchain | Kernel ABI and `user_std.dll` through the target backend |
| Rust application that uses distribution services | Add `user_std` for the required services | `user_std.dll` |
| Freestanding Rust application | Link `user_rt` statically with the required SDK crates | Kernel ABI and `user_std.dll` by default |
| Rust client DLL that uses the process heap | Use `user_std::heap::ProcessHeap` or `std::alloc::System` without `user_rt` | `user_std.dll` in the calling process |
| Portable C or C++ application | `user_std.h` and the target import library for `user_std.dll` | `user_std.dll` |
| Distribution DLL written in Rust | The distribution implementation and its choice of `user_api`, `user_sys` and `user_types` | Kernel syscall ABI and distribution services |
| Self-contained bootstrap program | Use `user_rt` without default features or provide startup code. Supply an allocator if needed. | Kernel syscall ABI |

Link the Rust SDK code statically. The linker records each required DLL and symbol in the PE image. A bootstrap program can omit `user_std.dll` if it uses only the kernel ABI.

## Application directories

`KnownDirectory` calls [`user_known_directory`](#direct-dll-exports) to resolve directories by purpose. The distribution supplies the paths for the calling application and user. Changing the working directory does not change these paths.

```rust
use user_std::filesystem::KnownDirectory;

let icon = KnownDirectory::ApplicationResources.resolve()?.join("icon.png");
let settings = KnownDirectory::ApplicationConfig.resolve()?.join("settings.toml");
```

| Directory ID | Purpose |
| --- | --- |
| `ApplicationResources` | Read files supplied with the application. |
| `ApplicationConfig` | Store user settings across updates. |
| `ApplicationData` | Store persistent application state across updates. |
| `ApplicationCache` | Store files that the application can recreate. |
| `ApplicationTemp` | Store temporary files for the application. |

The DLL can use information from the launcher or a distribution service. If the distribution cannot identify a directory for this process, return the unsupported status for that request. A plain executable can start without an application identity. A path lookup grants no additional file rights.

## Startup and the process heap

Use one startup path per executable. Both paths validate [`ProcessStartup`](libs/user/user_types/src/startup.rs) before they read the arguments, environment, queues or heap layout.

- For a freestanding application, `user_rt::entry!(main)` supplies the PE entry point. By default, `user_rt` registers the process heap as the global allocator. The application supplies the panic handler.
- For a Rust `std` application, the target startup code adapts the PE entry argument for the compiler-generated entry point. Preserve [Rust runtime initialization and cleanup](https://github.com/rust-lang/rust/blob/main/library/std/src/rt.rs). Pass the resulting exit code to the OS. Keep the freestanding entry point, panic handler and allocator registration out of this build.

### Heap ownership and initialization

Windward implements the process heap with mimalloc in `user_std.dll`. The executable and its client DLLs share this heap. Each process has its own heap state. At startup, `user_rt` calls `user_heap_initialize` with the base address, reserved size and committed size from `ProcessStartup`.

[PE TLS callbacks](kernel/src/executable/tls_entry.rs) can allocate before the executable entry point runs. The DLL obtains private memory through [`user_api::memory::Reservation`](libs/user/user_api/src/memory.rs) for early allocations. It also uses this mechanism if the PE reservation is absent or too small for a mimalloc segment. Adding a usable reservation at startup preserves early allocations.

When `main` returns, `user_rt` calls `exit_thread_code` with its result. With the process heap enabled, the runtime calls `thread_detach` to release the calling thread's allocator state and blocking queue. Other threads keep the process alive. The last thread to exit normally supplies the process exit code.

`user_rt::service_entry!(run)` passes `Startup` and `Service` to `run`. Register the supervisor inbox and process exit callback on one dispatcher with `dispatcher.on_service(service, handler)?`. Start each dispatcher with `dispatcher.spawn(state)?`. Each thread can process events as soon as it starts. When `run` returns `Ok(())`, the entry point sends the readiness message to the supervisor. If setup or the readiness message fails, the entry point exits the process with code 1.

Each dispatcher owns its queues and state. `dispatcher.stop()` stops only that dispatcher. A service with multiple dispatch threads must signal its other threads during shutdown.

### Rust allocator selection

On Leeward builds, the default `process-heap` feature of `user_rt` registers `user_std::heap::ProcessHeap` automatically. This stateless `GlobalAlloc` adapter calls the [heap exports](#direct-dll-exports) directly. Rust permits [one global allocator registration](https://doc.rust-lang.org/std/alloc/index.html#the-global_allocator-attribute) in a crate and its dependencies. Do not add a second `#[global_allocator]` to the executable.

This freestanding application uses the default allocator to build and print its settings path.

```rust
use user_api::system::print;
use user_rt::Startup;
use user_std::filesystem::KnownDirectory;

user_rt::entry!(main);

fn main(_: Startup<'_>) -> u32 {
    let Ok(config) = KnownDirectory::ApplicationConfig.resolve() else {
        return 1;
    };
    u32::from(print(&config.join("settings.toml")).is_err())
}
```

For a bootstrap program or a custom allocator, set `default-features = false` on the `user_rt` dependency. This disables automatic allocator registration and process heap initialization. A program that needs allocation must then supply its own allocator. Linking `user_std` alone registers no global allocator.

## Rust standard library port

Implement the Leeward backends in the toolchain's [`std::sys` modules](https://github.com/rust-lang/rust/tree/main/library/std/src/sys). Build the required low-level SDK code with the target standard library. Applications need no direct SDK dependency for ordinary Rust operations.

| Rust facility | Leeward backend |
| --- | --- |
| `std::alloc::System` | Call the same heap exports as `ProcessHeap`. The target backend requires no allocator registration from `user_rt`. |
| `std::fs`, `std::io` | Use blocking file operations, stream handles and OS error conversion. |
| `std::thread`, `std::sync` | Start and join threads, run TLS destructors and support timed waits and wakeups. |
| `std::time` | Read a monotonic clock for `Instant` and a wall clock for `SystemTime`. |
| `std::process`, `std::env` | Decode startup data, launch children, connect streams and collect exit status. |
| `std::path`, `std::ffi` | Define path and string conversions once for the target. Use `user_std` for distribution-specific locations. |
| `std::net` | Use the platform socket and name resolution interfaces when available. |

## I/O without a required executor

[user_api::io](libs/user/user_api/src/io/mod.rs) binds each completion queue to a kernel I/O domain. The queue retains a domain handle because [closing the last handle](kernel/src/structs/executor_domain.rs) starts a drain. A weight of zero selects the kernel default.

### Blocking I/O

Use a private `BlockingQueue` with a caller-supplied slice. [File::read_at](libs/user/user_api/src/fs.rs) registers the range, submits the read and waits for its final completion before releasing the borrow. This path works without an allocator.

```rust
use user_api::fs::{File, OpenFlags};
use user_api::io::{BlockingQueue, IoDomain};

let domain = IoDomain::new(0)?;
let mut queue = BlockingQueue::new(&domain)?;
let file = File::open(&mut queue, path, OpenFlags::ReadOnly | OpenFlags::Open)?;
let mut bytes = [0u8; 4096];
let count = file.read_at(&mut queue, &mut bytes, 0)?;
consume(&bytes[..count]);
```

### Async I/O

With `alloc`, give one thread or runtime the [Driver](libs/user/user_api/src/io/driver.rs) and pass a clone of its `Submitter` to each client. The [pool](libs/user/user_api/src/io/buffer.rs) allocates on demand and caches up to eight registered buffers in this example.

```rust
use user_api::io::{BufferPool, Driver};

let mut driver = Driver::new(&domain, 128)?;
let submit = driver.submitter();
let pool = BufferPool::new(4096, 8)?;
let request = submit.read(file.handle(), pool.acquire()?, 0..4096, 0)?;
```

The owner calls `driver.drive(None)?` to wait for completions, or `driver.drive(Some(Duration::ZERO))?` to poll. Each call dispatches up to 16 records. The client can await the request while the owner runs the driver.

```rust
let (buffer, completion) = request.await?;
consume(&buffer[..completion.result as usize]);
drop(buffer);
```

The driver checks both the slot generation in `user_token` and the kernel request ID. It restores the caller's token and wakes the client after releasing the slot lock. Dropping a pending request asks the kernel to cancel it. The driver keeps its buffer until the final completion. `Driver::shutdown` stops submissions, cancels pending requests and drains the queue. If the drain fails, the driver wakes clients with an error and retains any buffer whose completion it cannot confirm until process exit.

### Manual completion queues

Use `CompletionQueue` and [Operation](libs/user/user_api/src/io/operation.rs) to manage the queue directly in either feature configuration. `submit_many` returns the number of accepted operations. Only that prefix has valid request IDs. Drain every accepted request before dropping the queue, including cancelled requests. Convert each raw completion once with `Completion::from_raw` to take ownership of any returned file, process, module or section handle.

`Registration::new` requires a valid private range. Keep the range allocated and prevent conflicting accesses until all operations that use it complete. A cancellation request alone does not end the kernel's access. The kernel rejects mapped views as input to a syscall. Copy `Received::payload()` into private storage before forwarding the payload or registering it for I/O.

## External runtimes

The SDK starts no scheduler or background thread by default. An application can run the completion driver on a dedicated thread or give an external runtime control of polling and waiting. A future alone cannot wake a sleeping executor when the kernel posts a completion.

1. Support ordinary blocking programs first. Add a single-threaded `block_on` only if a freestanding service needs it.
2. Port the [Tokio scheduler](https://docs.rs/tokio/latest/tokio/runtime/index.html) separately once Rust threads, synchronization and time work. Use the optional completion thread to run native I/O futures on Tokio or another executor.
3. For direct integration, let the runtime wait on the queue with its next timer deadline. Provide a wakeup path for runnable work and shutdown. Adapt socket completions to [Mio readiness](https://docs.rs/mio/latest/mio/struct.Poll.html) for `tokio::net`. Native file futures can use the queue independently of `tokio::fs`.

Leave task scheduling, work stealing, async synchronization and timer scheduling to the chosen runtime.

### Wake a blocked driver

Use the existing [message queue](kernel/src/structs/io_request/message.rs) for the first implementation. Create a private queue for wake messages. Keep one `MqWait` on the driver's completion queue. Set `offset` to the consumed count, initially zero. The kernel compares it with the published count. The first message has sequence zero and raises the published count to one.

To wake the driver, send an empty message with `SYS_MQ_REQUEST`. After the wait completes, advance the consumed count through the messages read. Use `SYS_MQ_NOTIFY` if the ring signals overflow. Arm the next wait with the updated count and recheck runnable work. If a message arrived before the wait, the counts differ and the wait completes immediately.

[`SYS_COMPLETION_WAIT`](kernel/src/structs/completion_queue.rs) takes a relative timeout in nanoseconds. Use zero to poll and `u64::MAX` to wait indefinitely. This design needs no dedicated wake syscall.

## Kernel support for the port

Applications depend on the [userspace syscall ABI](userspace.md#userspace-abi) and the [process startup record](libs/user/user_types/src/startup.rs). The [boot ABI](libs/kernel_abi/src/lib.rs) applies only to the bootloader and kernel. The package format has its own version.

| Facility | Kernel mechanism | SDK responsibility |
| --- | --- | --- |
| Threads | Supply an entry address, context and stack sizes to `SYS_CREATE_TASK`. Wait with `ThreadWait`. Retired workers release their execution resources. Pins delay stack reclamation. | Pass closure state as the context. Save the result and run TLS destructors before `SYS_THREAD_EXIT`. A [join](https://doc.rust-lang.org/std/thread/struct.JoinHandle.html#method.join) must observe their completion. |
| Processes | `ProcessLaunch` carries a working directory and three standard stream slots. `SYS_PROCESS_EXIT` records the code. `ProcessWait` returns the code and reason. | Encode arguments and environment data. Retain the process handle for the exit status. Use files or stream service queues for redirection. |
| Files | File operations support positional I/O, a cursor per userspace `File`, atomic append, metadata, resize, rename and flush. Directory scans write into a registered range. | Select a buffer, handle partial transfers and convert OS errors to Rust errors. |
| Synchronization | `SYS_WAIT_ON_ADDRESS` checks a process-local word while registering the waiter. `SYS_WAKE_BY_ADDRESS` selects up to the requested count. | Use atomic operations for the fast path. Wait only on contention. Recheck the condition after each wake. |
| Time and system data | Read monotonic time, boot-based wall time, CPU count, page size, PID and image path. `SYS_RANDOM` uses a generator seeded at boot. | Handle unavailable firmware sources. The distribution can provide time corrections and additional entropy. |

The [PE loader](kernel/src/executable/tls.rs) supports initial TLS callbacks. It rejects dynamically loaded modules with TLS callbacks while the process has threads. Use an initial import for `user_std.dll`. Keep Rust thread cleanup in the runtime.

The distribution supplies stream and pipe protocols, sockets and name resolution. The kernel passes queue handles and shared views. A network driver can register a named [device interface](libs/user/user_types/src/object.rs) for device grants and PnP links. The network driver, TCP/IP stack, Rust target backend and Tokio integration remain separate work.

## Direct DLL exports

The linker records the names of the required exports in the PE import table. At load time, the loader resolves those names in `user_std.dll` and writes their addresses to the import address table. A missing DLL or required export prevents the image from loading.

| Export | Operation |
| --- | --- |
| `user_heap_initialize(base, reserve, commit)` | Transfer the initial heap reservation to the DLL once per process. |
| `user_heap_alloc(size, alignment)` | Allocate a block of the specified size and alignment. |
| `user_heap_realloc(ptr, new_size, alignment)` | Resize a block with its original alignment. A failure leaves the original block valid. |
| `user_heap_free(ptr)` | Release a block from the process heap. |
| `user_thread_detach()` | Release the current thread's allocator state. |
| `user_known_directory(id, out, capacity, required)` | Resolve a directory and report its path length in UTF-8 bytes. |

Heap sizes and alignments are unsigned 64-bit byte counts. Use a nonzero size and a power-of-two alignment. Allocation and reallocation return a null pointer on failure. Release a successful allocation with `user_heap_free`.

Include `user_std.h` and call `user_known_directory` inside a C function to request the application's configuration directory.

```c
uint8_t buffer[512];
uint64_t required = 0;
uint64_t status = user_known_directory(
    LEEWARD_APPLICATION_CONFIG, buffer, sizeof buffer, &required);
```

The caller owns the output buffer. On success, read `required` bytes. The path has no terminating NUL. If the buffer is too small, the function sets `required`, returns `LEEWARD_BUFFER_TOO_SMALL` and leaves the buffer unchanged.

Use the target C calling convention, explicit integer widths and C layout for records. Preserve each published export's name, signature and behavior. Use a new name for an incompatible operation. The loader checks for a symbol but cannot check its signature or behavior.

## Kernel loader

The loader resolves the reserved system DLL from its protected location for startup imports, transitive imports and dynamic loads. An application directory or a caller-supplied search path cannot replace it. Put dependencies of the system DLL in the same system directory. The distribution must make startup DLLs available before the loader starts the process. The loader resolves their imports before any code in `user_std.dll` runs. Drivers use the kernel's separate search rules. The kernel does not interpret package manifests, Rust traits or the DLL's service protocols.

Applications can use [`ModuleLoad` and `SYS_MODULE_RESOLVE`](userspace.md#user-dlls) to look up optional exports after startup. Provide a fallback if an optional export is absent.

Processes can share physical pages of the same immutable DLL image. Writable data, import slots, relocation targets and TLS state stay private. Mappings retain their backing until the last use ends. A different file image must not inherit pages from an earlier version merely because the path matches.
