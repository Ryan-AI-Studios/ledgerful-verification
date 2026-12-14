# Generated MinGit debug event file identity

This one-shot workflow checks whether Windows supplies usable file handles for
the executable and five package DLLs of an owned MinGit child. It uses a fixed
Git for Windows release archive and the generated empty-input Git operation
`hash-object -t blob --stdin`.

The helper holds read-only handles with read sharing to those six regular NTFS files,
hashes them, and compares each handle's `FileIdInfo` with the file handle from its
original debug event. The image name identifies the expected roster entry.
The comparison uses the volume serial and 128-bit file ID directly, with no
path reopen. The process creation event must refer to the held launch process
and initial thread objects. The PID and creation FILETIME tie later observations
to that same process. The child starts suspended into a one-process Job with
kill-on-close. Only the three fixed standard streams are inherited. The helper
resumes the child and processes events on the creating thread, within a deadline
and an event count limit.

On refusal the creating thread resumes any pending event it owns, requests
termination when needed, and drains events until it can continue the exit
notification. It checks the held process signal and Job accounting within a
separate cleanup deadline. An incomplete cleanup emits a failure diagnostic.

The full package witness, original child exit, Job settlement and exact empty
blob output are required before upload. The helper also rechecks all six hashes
and identities through its held readers after the child settles. The JSON lists
only the six verified member basenames, the public archive and empty-blob hashes,
and the count of other named image loads that lacked an event file handle. It
contains no native file IDs, addresses, absolute paths or child output. The
count reports missing identities outside the package roster. A complete image
census and restricted-token or protected-broker qualification require separate
evidence.

GitHub Actions builds the helper and runs it on `windows-2025`. The workflow is
limited to the original creation of the fixed proof branch in the public
verification repository and checks out the exact parentless event commit.

[Windows debugging events](https://learn.microsoft.com/en-us/windows/win32/debug/debugging-events)
· [DLL debug event file handles](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-load_dll_debug_info)
· [File identity](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)
