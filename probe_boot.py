"""Run from the Edge container's network namespace using the host interpreter."""

from http.client import HTTPConnection
import json
from pathlib import Path
from time import monotonic, sleep


interfaces = {line.split(":", 1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]}
if interfaces != {"lo"}:
    raise SystemExit("Expected an offline network namespace with loopback only")

deadline = monotonic() + 25
while True:
    connection = HTTPConnection("127.0.0.1", 9000, timeout=1)
    try:
        connection.request("POST", "/functions/v1/telemetry-ingest", b"{}", {"Content-Type": "application/json"})
        response = connection.getresponse()
        body = response.read(1025)
    except OSError:
        if monotonic() >= deadline:
            raise SystemExit("Offline ESZIP did not become reachable")
        sleep(0.25)
        continue
    finally:
        connection.close()
    if response.status != 401 or len(body) > 1024 or json.loads(body) != {"error": "unauthorized"}:
        raise SystemExit("Unexpected response from the offline ESZIP")
    print(json.dumps({"network": "loopback-only", "status": 401, "handler_result": "unauthorized"}))
    break
