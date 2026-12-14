# Generated Windows MinGit read-sharing probe

This draft tests whether the fixed MinGit executable and its five package
DLLs can load on a Windows x64 GitHub runner while all six files remain open
with read-only access and `FileShare.Read`. The workflow verifies the
published archive and the six package file pins, starts the original child
on an empty stdin pipe, and checks that two fresh live observations report
all six paths. It closes stdin and requires Git to exit zero with the
known empty-blob SHA-1. It rechecks the six held readers before recording
a success. Nothing from a private checkout or corpus enters the probe.

The reviewed source runs only on the public verification repository's
original parentless branch creation. The workflow retains one JSON result
on success. The temporary files and child belong to the hosted job.
The review and publication record also binds the exact proof root.

`Process.Modules` resolves paths using .NET's enumeration facility, which
may open a separate handle by PID. The process object retains the original
handle and brackets each snapshot with liveness checks. The result supports
loader-path and read-share compatibility. Direct mapped-file identity,
completeness of module enumeration and protected broker custody require
the production rehearsal. No Windows binary has run during local
preparation.

[MinGit release](https://github.com/git-for-windows/git/releases/tag/v2.54.0.windows.1)
· [Read sharing](https://learn.microsoft.com/en-us/dotnet/api/system.io.fileshare)
· [Process module refresh](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.modules)
· [Git hash-object](https://git-scm.com/docs/git-hash-object)
