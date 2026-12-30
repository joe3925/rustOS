todo list because I have been forgetting stuff I need to complete

If there is a * it must be completed before user space is started 

# Kernel
## Bootloader (BLO)
1. [ ] move away from bootloader with our own x86_64 bootloader
2. [x] * Finish aarch64 bootloader. 

## AArch64 (AA64)
1. [x] * Finish aarch64-vmsa crate.
2. [x] * Make debug.json platform independent, find a way for xtask to be able to pass info to it.
3. [x] * Expand xtask for aarch64 boot. 
4. [x] * Impl the platform traits for kernel_types, kernel_api, kernel_stub, and the kernel
5. [x] * Test everything.
6. [x] * Add spin-table startup for secondary CPUs.
7. [x] * Add ACPI parking protocol startup for secondary CPUs.

## Drivers (DRI) - Complete last
1. [ ] Add a nvme driver.
2. [ ] Add a usb driver.
3. [ ] * Decode PS/2 mouse packets and deliver movement and button events. The i8042 driver already enumerates the mouse.
4. [x] Change how the filesystem hint works so that preferably the pnp manager has no filesystem specific code.
5. [x] Expand the pci(e) protocol. 

## User I/O (UIO)
1. [x] * Currently the request_io code expects the user to provide a raw unpinned buffer. Change this to expect some type of registered buffer and so that read no longer allocates.
2. [x] * Expose a way for users to register there buffers. 
3. [x] * Verify that all syscalls reject invalid user pointers and ranges. Fix any gaps in the checks that use `UserMemoryPins`.
4. [ ] Compare interrupt wake-up latency for a waiting kernel thread and a waiting user thread. See [UIO-4](notes.md#uio-4).

## Proc Management (PRM)
1. [x] * Audit how the proc manager handles user space mappings I wrote that a while ago and haven't changed it much while the kernel has evolved a lot.
2. [x] * Make sure that the way queues work is still in line with the direction I am taking the OS.

## FrameBuffer/Window Management (FBM)
1. [ ] * Figure out how I will share the frame buffer with User Space.  

## Paging (PAG)
1. [x] * Pinned pages for iobuffers and stuff
2. [x] subsytem for providing zeroed frames; i like how windows does this. 
3. [x] Get rid of the global page table lock, fragment the lock on the page tables or create a lockless design (if possible). 
4. [x] stop using the x86_64 crate for paging 
5. [x] when we move away from the x86_64 crate program.rs should be refactored to not care if the table is offline or online just passes a table to map leaf 
6. [x] low prio but the vtable cost in the devicemmu -> arch-specific backend can probably be removed considering mmus arent swapped at runtime 
7. [x] allow for stacks to also grow for user mode task from the page fault
## Kernel General (KEG)
1. [x] Clearer stack unwind api, I like what the std lib does with Backtrace 
2. [x] * Change the registry from inline proto to a .proto file
3. [x] Defer interrupt work to per-CPU soft IRQ queues when the handler permits it.
4. [x] Remove dynamic dispatch through `dyn DomainOps` from the scheduler.
5. [x] Let drivers recover from eligible faults. Request device removal for IOMMU faults, including SMMUv3 `C_BAD_STE`.

## Executor (EXE)
1. [x] Use task slots to link pending interrupt-context wakeups in `domain.incoming` when the executor cannot enqueue them directly.
2. [x] Consider adding a build flag that uses `u64` executor slab-local indices.

## Error handling (ERH) (all around messy and I need to refactor it, not sure in what direction I want to take it yet)
1. [x] * Figure out how error handling should be refactored
2. [x] Stop using format_args its gonna be none pretty much all the time.  

## Benchmarking (BEN)
1. [ ] An all around mess needs to be cleaned up but im not sure how yet. 

## IoBuffers (IOB)
1. [x] Address the iobuffer back pointer causing performance loss. 
2. [x] Add iobuffer overlap checking without hurting performance.

## Actions (ACT)
1. [x] The benchmarks in the github actions are depend on the compute of the github container. This means we can detect regressions if github is under load assuming they don't guarntee some amount of compute for there containers. Determine if github provides compute guarntees and if they don't maybe find a diffrent service. 
2. [ ] Actions were moved to a host computer but we still need some way for stable io and performance.

## Known Bugs and Correctness Issues (BUG)
1. [x] Save and restore x86-64 FPU state in interrupt assembly with `fxsave64` before handler dispatch and `fxrstor64` on return.

# User Space 
## User Space DLL (USD)
1. [x] Figure out a name for it.
2. [ ] Figure out where it goes.
3. [ ] Figure out what its role and scope is. 
4. [ ] Plan the structure. 
5. [ ] Figure out if i will have the User Space DLL also have a small internal manager for the proc registered IoBuffers. 
## User Space Runtime (USR)
1. [ ] Figure out if I want an actual native runtime or maybe I can do something to support a LeewardRuntime crate or maybe neither.
## Window management (WIM)
1. [ ] Plan Window management
