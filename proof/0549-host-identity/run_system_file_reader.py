"""Read three fixed Windows system roles without inheriting service credentials."""

import re
import sys

from held_embedded_binding import EmbeddedBindingRefused
from native_system_files import collect_native_candidates


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r"[0-9a-f]{64}", sys.argv[1]):
        return 2
    host = sys.stdin.buffer.read(4097)
    if not 0 < len(host) <= 4096:
        return 2
    try:
        result = collect_native_candidates(host, sys.argv[1])
    except EmbeddedBindingRefused as error:
        return error.code
    except (OSError, ValueError):
        return 3
    sys.stdout.buffer.write(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
