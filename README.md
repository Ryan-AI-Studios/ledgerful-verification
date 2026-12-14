# Generated SQLite BLAKE3 readback

This hosted Ubuntu x86-64 proof pins the official b3sum 1.8.9 binary,
checks two published BLAKE3 examples and compares file and stdin hashing
over the same generated SQLite database. The workflow verifies that the
checkpointed database has no sidecars and uploads the digest receipt.

The fixture contains two invented rows. The digest receipt measures
native tool compatibility for those exact bytes. The workflow pins its
actions and uses read-only repository permissions.
