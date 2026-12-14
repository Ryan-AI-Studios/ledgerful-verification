# Generated MinGit duplicate Job roster observation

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
notification. The log reports those outcomes, the original process signal
and the Job accounting separately. Without a continued exit event, the
process and Job checks sample their current states without waiting. A
package DLL refusal adds a fixed reason and the selected member basename
from the public roster. The refusal log contains no raw file IDs, addresses,
absolute paths, environment or child output. A refusal leaves no artifact.

When a second event names a package DLL at another active base, the helper
still refuses. While the child is stopped, it queries both the event file
handle and the held staged reader. It checks the reader against its original
identity before reporting `same`, `different_volume`, `different_file_id`
or `unavailable`. If the reader fails that check, it reports
`reader_identity_unavailable`. It also records
whether the initial debugger breakpoint had already been continued. The
original Job accounting samples before resuming the child, at the duplicate
stop, and after observing the original process exit. Each sampled triple
records total, active and limit-terminated process counts. The Job total can
include an attempted association that exceeded a limit.
[Windows Job accounting](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information)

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

The Job accounting variant also reports the bounded before-resume and
after-exit counts when a refusal observes the original process signal
without a duplicate event. This is diagnostic output. It leaves the
existing success, failure and upload checks in force.

The Job roster variant records a bounded process-ID list immediately before
the original thread resumes and again after the retained original process
exits zero, before checking Job settlement. To classify the roster, the
list must be complete and agree with the matching accounting samples taken
before and after the list query. The original ID comes from the retained
process handle. The log reports only `original_only`, `other_only`,
`original_plus_other`, `empty` or `inconclusive`, plus bounded counts.
It publishes no process IDs and opens no process from the list. The existing
success, failure and upload checks still apply.
[Windows Job process-ID list](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_process_id_list)

On a duplicate refusal, `stopped_on_duplicate` samples the same Job while
the original debug event is pending. `after_duplicate_cleanup` samples it
after the exit event was continued and the retained original process
signaled within the cleanup deadline. These classifications describe Job
membership at those checkpoints. A duplicate still refuses the proof.
