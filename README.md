# Generated offline retrieval controls

This proof runs 23 standard-library Python tests on Ubuntu with Python 3.13.13.
The fixtures use invented retrieval outcomes to cover replay keys, timing
arithmetic, paired estimates, and missing outcomes.

The workflow runs on the original creation of the proof branch. It verifies
the checked-out files against that parentless commit, then uploads a small
receipt with the passing test count, file count, and SHA-256 of the sorted
source manifest. The receipt covers the generated controls.
