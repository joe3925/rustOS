# Windward userspace

Leeward starts one process. From there, Windward decides what to start, who can use it and what happens when it exits. The kernel provides processes, memory, handles, message queues and access checks. Windward uses those to build services, user sessions and the desktop. We should be able to change how login or elevation works without changing the kernel.

## From boot to a desktop

On an installed system, Leeward starts `init.exe`. When `xtask` builds the image, it reads the service manifests and puts the initial configuration in the registry. At boot, `init` reads that configuration, gives each service the privileges and device access it needs, and starts services as their dependencies become ready. It supervises them until shutdown.

An elevated application can use `service::install` to install a service without another approval prompt. `sessionmgr` checks the caller and forwards the request to `init`. Before it saves a service definition in `SYSTEM`, `init` checks the requested privileges, device access and object directories. A service installed this way cannot install drivers or other services, write to `SYSTEM` or create privileged processes.

Automatic services start after installation and at boot. Any application can call `service::start(name)` to start a demand service or retry a failed service. Callers share the same startup attempt and wait for the service to report that it is ready. A disabled service cannot start. If a required service is missing, disabled or fails to start, the caller gets a dependency error and can retry when the dependency is available.

Before anyone signs in, `login` runs on a private desktop. The plan is for `auth` to verify the user's identity. Once it confirms who signed in, `sessionmgr` will start a session for that user or restore one they locked earlier. If the machine has exactly one account and that account requires no authentication, we want to go straight into its session.

A session owns the user's running applications. It can have a graphical desktop or run with just a terminal. For a graphical session, `sessionmgr` decides which desktop is active. The display service controls access to each physical output. `desktopmgr` puts the windows together, manages focus, draws the cursor and routes keyboard and mouse input.

Switching users should leave the first user's programs running. Before the next desktop takes over, the old one has to give up the display and input, even if a game had exclusive fullscreen access or was reading raw mouse events. Locking a session takes us back to login. Logging out ends the session. The manager stops accepting launches, asks the applications to close and waits for them to exit. It can stop any that stay open past the deadline.

## Starting a program

If I run a compiler from a shell, the shell should be able to pass arguments, keep its working directory and wait for the exit code. If the compiler starts a linker, that should work the same way. All three programs belong to the same session. Even if I close the shell, the session manager still needs to know which compiler and linker to stop when I log out.

That's why every application launch goes through `sessionmgr`. The manager gets the sender's identity from the kernel, finds its session, starts the child and tracks it until it exits. Ordinary and elevated applications both go through this path. Neither gets `LAUNCH` or `DELEGATE`, and a child doesn't inherit elevation just because its caller is elevated.

Applications use `user_std.dll` to talk to Windward. It runs with the caller's rights and handles the details of finding services and sending requests. A small command-line program can make a blocking call. A program that already has an event loop can use asynchronous I/O without adopting a particular runtime.

The launcher should accept a standalone executable or a [package](applications.md). A package tells Windward which executable to run and carries its libraries and resources. The package manager tracks installation and updates. Each user gets a separate sandbox for preferences, data, cache and temporary files. Updating the program should preserve that user's data.

## Settings that apply to everyone

The registry has two jobs. `SYSTEM` holds internal configuration such as services and drivers. Services and elevated administrators can read it. Writes require explicit system authority. `SETTINGS` holds machine-wide preferences that any application can read. An elevated administrator can change them. A service needs an explicit grant to change them.

For example, the installer and desktop manager both ask `user_std` for the arrow cursor. It reads `Arrow` from `SETTINGS\Appearance\Cursors` and loads the file at that path. The image supplies `C:\system\assets\arrow.cursor` as the default. A user can keep a custom cursor wherever the desktop manager can read it. Changing the setting tells the desktop manager to reload the cursor.

## When a program needs more access

An application requests elevation with `session::launch_elevated`. The caller keeps its original rights. If the user approves, `sessionmgr` starts a new process in the caller's session. Its service manifest gives `sessionmgr` the authority to create that security context. Administrator accounts and passwords stay in userspace.

The user needs to know which program will run, where it came from and who published it. Windward should verify the package or executable signature and show an unknown publisher when it can't verify one. For a program outside the trusted system directory, `sessionmgr` takes a snapshot of the executable and its application libraries before it requests approval. The loader uses the same bytes if the user approves.

`sessionmgr` creates a protected session. The existing `desktopmgr` service gives it a separate desktop. Once `auth` has a window and a raw input queue on that desktop, `sessionmgr` switches the display and input to it. For now the desktop stays blank. Escape cancels the request and returns the user to the original desktop.

When we add the prompt, a user who has already authenticated as an administrator will be able to answer yes or no. Otherwise, an administrator will be able to enter a username and password to approve just that request. The original user stays signed in. Each decision applies once to the operation, requester, session, target and arguments that `auth` confirmed.

There is no time limit for approval. The caller waits while `sessionmgr` continues to handle other requests and process exits. If the requester exits, the user logs out or the protected desktop goes away, `sessionmgr` cancels the request and ignores any later reply.

An elevated application can call `session::install_driver` with the paths to a TOML file and a DLL. The kernel keeps a copy of both files while `sessionmgr` requests a separate decision on the protected desktop. Only `sessionmgr` receives the `DRIVER_INSTALL` privilege from `init`. If the user approves, the kernel uses the saved files once and registers the driver with `Driver::register`. The application gets no write access to `SYSTEM`. We still need to verify the signature over both files before installation.

## Booting the installer

Today, `xtask` makes `installer.exe` the initial process on installation media. That lets setup run before we have startup tasks. The installed system boots into `init.exe`.

Once startup tasks are available, the installation image should boot through `init` too. It will have one administrator account that requires no authentication and a preconfigured elevated startup task for the installer. The normal single-account login rule will take care of signing in.

We want startup tasks to use the same terminal and shell as the installed system. A graphical task can open its own window. A command-line task can keep the terminal open so the user can interact with it and see the result. That way, setup can use the ordinary shell without maintaining a second one or adding installer checks to login, the shell or the desktop manager.
