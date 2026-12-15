#!/usr/bin/env bash
set -euo pipefail
umask 022

readonly product_commit=5eb9559a8ccd238c519847ef35960b6b3478fbca
readonly product_tree=25940f293c292e8eebd8c6eb7b4e6673c8d141f8
readonly lock_sha256=f62debdde2440725c8cc0f407ec15c030402c096a9f89cbfa16aad29ab3b7846
readonly image=docker.io/supabase/edge-runtime@sha256:bf2db6a6a1924ed3d5d56ea884387736bc563037402df06b5e724cfc894368e9
readonly image_config=sha256:8ffacc001ced2752e694a9dc074decc6f5983b4857ac3a5703b1aa49a3786bf4
readonly python_image=docker.io/library/python@sha256:ac76900038d8606cc99b413d4ede77bc7152f1e42b94cf5d50d4b80a999652fe
readonly python_config=sha256:61be0e302c652e7640c09e63a1879e72642e795ca86147dd703874d873f1113a
readonly expected_eszip_bytes=5697390
readonly expected_eszip_sha256=5c79941267241b77577a0a00b59fce2ce89a88db546f9246c39ecfdd06d151dd
readonly expected_envelope_bytes=825942
readonly expected_envelope_sha256=1f059e4051226ff163823c203ad01c175eeab08671ade813385541ee6558f233
readonly product_path=supabase/functions/telemetry-ingest
work="$(mktemp -d "$RUNNER_TEMP/telemetry-eszip.XXXXXX")"
readonly work
readonly container="telemetry-eszip-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
readonly registry="${container}-registry"
readonly builder="${container}-builder"
readonly edge_function="/work/$product_path"
proof_root="$(pwd -P)"
readonly proof_root
retained_dir=
retain_complete=false

remove_owned() {
  local name="$1"
  if [[ "$(docker inspect -f '{{index .Config.Labels "telemetry.proof.run"}}' "$name" 2>/dev/null || true)" == "$GITHUB_RUN_ID" ]]; then
    docker rm -f "$name" >/dev/null
  fi
}

teardown() {
  remove_owned "$builder"
  remove_owned "$container"
  remove_owned "$registry"
  if [[ -n "$retained_dir" && "$retain_complete" != true ]]; then
    rm -rf -- "$retained_dir"
  fi
}
trap teardown EXIT

export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export DENO_NO_PACKAGE_JSON=1 NPM_CONFIG_REGISTRY=https://registry.npmjs.org/
export DENO_DIR="$work/frozen-cache"

git init --bare -q "$work/product.git"
repo=(git --git-dir="$work/product.git")
"${repo[@]}" fetch --no-tags --depth=1 https://github.com/Ryan-AI-Studios/ledgerful-frontend.git "$product_commit"
test "$("${repo[@]}" rev-parse FETCH_HEAD)" = "$product_commit"
test "$("${repo[@]}" rev-parse 'FETCH_HEAD^{tree}')" = "$product_tree"

mkdir -p "$work/function" "$DENO_DIR"
while read -r path blob; do
  test "$("${repo[@]}" rev-parse "$product_commit:$product_path/$path")" = "$blob"
  "${repo[@]}" cat-file blob "$blob" > "$work/function/$path"
done <<'FILES'
.npmrc 48c6388638017e4edf6ef0263b42d4425fbb5adc
deno.json 7bb2f27fc27d7428a42a03989ce7a633c322378d
deno.lock 4cb719d0a7c0f46240e9d48cb1568a975df4691f
handler.ts 80a15e8f337988c7c715ee3562aad0909fb2f711
handler_test.ts d31cbe92cef4931a81c7cdde3dba85c45a34dff2
index.ts 5c86b86bc4815ce2fa380c3d275085949fc7fcb3
FILES

check_lock() {
  printf '%s  %s\n' "$lock_sha256" "$work/function/deno.lock" | sha256sum --check --status
}

check_lock
deno --version | head -n 1 | grep -E '^deno 2\.9\.3( |$)'
test -z "$(find "$DENO_DIR" -mindepth 1 -print -quit)"
(
  cd "$work/function"
  deno cache --frozen --config=deno.json --lock=deno.lock index.ts handler_test.ts
)
check_lock

# Archive admission runs on the host. The bundler can reach only admitted files.
mkdir "$work/tampered" "$work/negative-output" "$work/edge-cache" "$work/negative-cache"
mkdir "$work/output-first" "$work/output-repeat" "$work/edge-cache-repeat"
cp "$work/function/"{.npmrc,deno.json,handler.ts,handler_test.ts,index.ts} "$work/tampered/"
python3 -I -B "$proof_root/verified_registry.py" acquire \
  "$work/function/deno.lock" "$work/registry" "$work/tampered/deno.lock"
check_lock
negative_lock_sha="$(sha256sum "$work/tampered/deno.lock" | cut -d' ' -f1)"

docker pull --platform linux/amd64 "$image"
docker pull --platform linux/amd64 "$python_image"
test "$(docker image inspect --format '{{.Id}}' "$image")" = "$image_config"
test "$(docker image inspect --format '{{.Id}}' "$python_image")" = "$python_config"
test "$(docker run --rm --network none --platform linux/amd64 "$python_image" python -I -B --version)" = 'Python 3.13.11'
# The Edge image manifest and config identify the release. The CLI reports its crate version.
docker run --rm --network none --platform linux/amd64 "$image" --version >/dev/null

start_registry() {
  docker run --detach --name "$registry" --pull never --platform linux/amd64 \
    --network none --label "telemetry.proof.run=$GITHUB_RUN_ID" --read-only \
    --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
    --mount "type=bind,src=$proof_root/verified_registry.py,dst=/proof/verified_registry.py,readonly" \
    --mount "type=bind,src=$work/registry,dst=/registry,readonly" \
    "$python_image" python -I -B /proof/verified_registry.py serve /registry >/dev/null
  test "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$registry")" = none
  local pid
  pid="$(docker inspect -f '{{.State.Pid}}' "$registry")"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]]
  # Check the actual namespace and wait without making an extra registry request.
  sudo -n nsenter --target "$pid" --net python3 -I -B -c \
    'from pathlib import Path; assert {x.split(":", 1)[0].strip() for x in Path("/proc/net/dev").read_text().splitlines()[2:]} == {"lo"}'
  for _ in {1..40}; do
    if docker logs "$registry" 2>&1 | grep -Fqx '{"kind": "ready"}'; then
      return 0
    fi
    sleep 0.25
  done
  printf '%s\n' 'Loopback registry failed to become ready' >&2
  return 1
}

create_builder() {
  local source="$1" output="$2" cache="$3" registry_id
  test -z "$(find "$cache" -mindepth 1 -print -quit)"
  registry_id="$(docker inspect -f '{{.Id}}' "$registry")"
  [[ "$registry_id" =~ ^[a-f0-9]{64}$ ]]
  docker create --name "$builder" --pull never --platform linux/amd64 \
    --network "container:$registry_id" --label "telemetry.proof.run=$GITHUB_RUN_ID" \
    --env DENO_NO_PACKAGE_JSON=1 --env DENO_DIR=/tmp/proof-deno \
    --env NPM_CONFIG_REGISTRY=http://127.0.0.1:4873/ \
    --env NO_PROXY=127.0.0.1 --env no_proxy=127.0.0.1 \
    --env HTTP_PROXY= --env HTTPS_PROXY= --env ALL_PROXY= \
    --env http_proxy= --env https_proxy= --env all_proxy= \
    --mount "type=bind,src=$source,dst=$edge_function,readonly" \
    --mount "type=bind,src=$output,dst=/out" \
    --mount "type=bind,src=$cache,dst=/tmp/proof-deno" \
    --workdir "$edge_function" "$image" bundle --entrypoint "$edge_function/index.ts" \
    --output /out/telemetry.eszip --checksum sha256 --disable-module-cache --timeout 120 >/dev/null
  test "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$builder")" = "container:$registry_id"
}

run_positive() {
  local run="$1" cache="$2"
  start_registry
  create_builder "$work/function" "$work/output-$run" "$cache"
  if ! docker start --attach "$builder" > "$work/positive-$run-process.log" 2>&1; then
    printf '%s\n' 'A cold bundle failed using the verified loopback registry' >&2
    return 1
  fi
  test "$(docker inspect -f '{{.State.ExitCode}}' "$builder")" = 0
  test -s "$work/output-$run/telemetry.eszip"
  docker logs "$registry" > "$work/positive-$run-requests.jsonl" 2>&1
  remove_owned "$builder"
  remove_owned "$registry"
  check_lock
}

run_positive first "$work/edge-cache"
run_positive repeat "$work/edge-cache-repeat"

start_registry
create_builder "$work/tampered" "$work/negative-output" "$work/negative-cache"
# The CLI's own recorded exit status distinguishes a rejected bundle from an
# attach error. The package-specific diagnostic distinguishes it from startup.
docker start --attach "$builder" > "$work/negative-process.log" 2>&1 || true
negative_exit="$(docker inspect -f '{{.State.ExitCode}}' "$builder")"
[[ "$negative_exit" =~ ^[1-9][0-9]*$ ]]
test -z "$(find "$work/negative-output" -mindepth 1 -print -quit)"
test "$(sha256sum "$work/tampered/deno.lock" | cut -d' ' -f1)" = "$negative_lock_sha"
docker logs "$registry" > "$work/negative-requests.jsonl" 2>&1
remove_owned "$builder"
remove_owned "$registry"
check_lock
python3 -B -m unittest test_inspect test_verified_registry
for run in first repeat; do
  python3 -I -B "$proof_root/verified_registry.py" verify "$work/registry" \
    "$work/positive-$run-requests.jsonl" "$work/negative-requests.jsonl" \
    "$work/negative-process.log" "$work/registry-$run.json"
  python3 -I -B "$proof_root/inspect_eszip.py" "$work/output-$run/telemetry.eszip" \
    "$work/function/deno.lock" "$work/inventory-$run.json"
done

readonly first="$work/output-first/telemetry.eszip"
readonly repeat="$work/output-repeat/telemetry.eszip"
readonly envelope="$work/telemetry.ezbr"
node_version="$(node --version)"
test "$node_version" = v24.24.0

docker run --detach --name "$container" --platform linux/amd64 --network none \
  --label "telemetry.proof.run=$GITHUB_RUN_ID" --env TELEMETRY_REQUIRE_TOKEN=true \
  --mount "type=bind,src=$first,dst=/proof/telemetry.eszip,readonly" \
  "$image" start --ip 127.0.0.1 --port 9000 --main-service /proof/telemetry.eszip \
  --disable-module-cache >/dev/null
test "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$container")" = none
pid="$(docker inspect -f '{{.State.Pid}}' "$container")"
[[ "$pid" =~ ^[1-9][0-9]*$ ]]
sudo -n nsenter --target "$pid" --net python3 -I -B "$proof_root/probe_boot.py" > "$work/boot.json"
teardown
containers="$(docker container ls -a --filter "label=telemetry.proof.run=$GITHUB_RUN_ID" --format '{{.Names}}')"
test -z "$containers"

outcome=hold
pin_mismatch=false
if cmp -s "$first" "$repeat"; then
  node "$proof_root/write-ezbr.mjs" "$first" "$envelope"
  node "$proof_root/verify-ezbr.mjs" "$first" "$envelope" > "$work/envelope.json"
  outcome=pass
  eszip_bytes="$(stat -c %s "$first")"
  eszip_sha256="$(sha256sum "$first" | cut -d' ' -f1)"
  envelope_bytes="$(stat -c %s "$envelope")"
  envelope_sha256="$(sha256sum "$envelope" | cut -d' ' -f1)"
  if [[ "$eszip_bytes" != "$expected_eszip_bytes" || "$eszip_sha256" != "$expected_eszip_sha256" || "$envelope_bytes" != "$expected_envelope_bytes" || "$envelope_sha256" != "$expected_envelope_sha256" ]]; then
    outcome=hold
    pin_mismatch=true
  fi
fi

retained_envelope=
retained=false
if [[ "$outcome" == pass ]]; then
  retained_dir="$(mktemp -d "$RUNNER_TEMP/telemetry-ezbr-retained.XXXXXX")"
  cp -- "$envelope" "$retained_dir/telemetry.ezbr"
  if [[ "$(stat -c %s "$retained_dir/telemetry.ezbr")" == "$expected_envelope_bytes" && "$(sha256sum "$retained_dir/telemetry.ezbr" | cut -d' ' -f1)" == "$expected_envelope_sha256" ]]; then
    retained_envelope="$retained_dir/telemetry.ezbr"
    retained=true
  else
    rm -rf -- "$retained_dir"
    retained_dir=
    outcome=hold
    pin_mismatch=true
  fi
fi

python3 -I -B - "$work" "$product_commit" "$product_tree" "$lock_sha256" \
  "$image" "$image_config" "$python_image" "$python_config" "$node_version" "$outcome" \
  "$expected_eszip_bytes" "$expected_eszip_sha256" "$expected_envelope_bytes" "$expected_envelope_sha256" \
  "$retained" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

(base, commit, tree, lock, image, image_config, python_image, python_config, node, outcome,
 expected_eszip_bytes, expected_eszip_sha256, expected_envelope_bytes, expected_envelope_sha256,
 retained) = sys.argv[1:]
expected_eszip_bytes = int(expected_eszip_bytes)
expected_envelope_bytes = int(expected_envelope_bytes)
retained = retained == "true"
base = Path(base)

def load(name):
    return json.loads((base / name).read_text(encoding="utf-8"))

def sha256(data):
    return hashlib.sha256(data).hexdigest()

inventories = {}
raw_bundles = {}
registries = {}
for run in ("first", "repeat"):
    inventory = load(f"inventory-{run}.json")
    raw = (base / f"output-{run}" / "telemetry.eszip").read_bytes()
    if (sha256(raw), len(raw)) != (inventory["eszip_sha256"], inventory["eszip_bytes"]):
        raise SystemExit("ESZIP changed following independent inspection")
    inventories[run] = inventory
    raw_bundles[run] = raw
    registries[run] = load(f"registry-{run}.json")
    registry = registries[run]
    if registry["positive_archive_ids"] != registry["positive_packument_ids"]:
        raise SystemExit("A cold bundle did not obtain the complete verified archive set")

equal = raw_bundles["first"] == raw_bundles["repeat"]

envelope_receipt = None
pins_match = False
if equal:
    envelope_receipt = load("envelope.json")
    envelope = (base / "telemetry.ezbr").read_bytes()
    if envelope_receipt != {
        "magic": "EZBR",
        "ezbr_bytes": len(envelope),
        "ezbr_sha256": sha256(envelope),
        "decompressed_eszip_sha256": inventories["first"]["eszip_sha256"],
    } or not envelope.startswith(b"EZBR"):
        raise SystemExit("Independent EZBR and ESZIP digest checks disagreed")
    pins_match = (
        len(raw_bundles["first"]) == expected_eszip_bytes
        and sha256(raw_bundles["first"]) == expected_eszip_sha256
        and len(envelope) == expected_envelope_bytes
        and sha256(envelope) == expected_envelope_sha256
    )
if (outcome == "pass") != (equal and pins_match):
    raise SystemExit("Independent ESZIP byte comparisons disagreed")
if retained != (outcome == "pass"):
    raise SystemExit("Unexpected envelope retention state")

report = {
    "schema": "ledgerful-telemetry-offline-ezbr-v1",
    "outcome": outcome,
    "proof_repository_id": os.environ["GITHUB_REPOSITORY_ID"],
    "proof_ref": os.environ["GITHUB_REF"],
    "proof_commit": os.environ["GITHUB_SHA"],
    "proof_tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip(),
    "run_id": os.environ["GITHUB_RUN_ID"],
    "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
    "product_commit": commit,
    "product_tree": tree,
    "lock_sha256": lock,
    "deno_version": "2.9.3",
    "edge_version": "1.81.0",
    "edge_image": image,
    "edge_image_config": image_config,
    "python_version": "3.13.11",
    "python_image": python_image,
    "python_image_config": python_config,
    "node_version": node,
    "wire_format_source_commit": "24b49f242c9fbf3a268f0b47cc15de8278f225b5",
    "verified_registry": registries["first"],
    "repeat_registry_requests": {
        "packument_ids": registries["repeat"]["positive_packument_ids"],
        "archive_ids": registries["repeat"]["positive_archive_ids"],
    },
    "inventory": inventories["first"],
    "cold_eszip_repeatability": {
        "result": "byte-identical" if equal else "hold-raw-bytes-differ",
        "first_sha256": inventories["first"]["eszip_sha256"],
        "repeat_sha256": inventories["repeat"]["eszip_sha256"],
        "repeat_bytes": inventories["repeat"]["eszip_bytes"],
    },
    "ezbr": {"brotli_quality": 6, **envelope_receipt} if equal else None,
    "offline_main_service": load("boot.json"),
    "resources_cleaned_up": True,
    "retained_envelope": retained,
    "deployment_admission": "unverified",
}
with (base / "receipt.json").open("x", encoding="utf-8") as output:
    document = json.dumps(report, indent=2) + "\n"
    if len(document.encode("utf-8")) > 32 * 1024:
        raise SystemExit("Unexpected proof receipt size")
    output.write(document)
PY
printf 'receipt=%s\n' "$work/receipt.json" >> "$GITHUB_OUTPUT"
if [[ "$outcome" == hold ]]; then
  if [[ "$pin_mismatch" == true ]]; then
    printf '%s\n' 'HOLD: a pinned ESZIP or EZBR size or SHA-256 did not match; no envelope was retained' >&2
  else
    printf '%s\n' 'HOLD: the two cold ESZIP outputs differed; no EZBR was generated' >&2
  fi
  exit 1
fi
printf 'envelope=%s\n' "$retained_envelope" >> "$GITHUB_OUTPUT"
retain_complete=true
