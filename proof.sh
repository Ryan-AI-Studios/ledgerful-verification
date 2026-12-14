#!/usr/bin/env bash
set -euo pipefail

readonly product_commit=5eb9559a8ccd238c519847ef35960b6b3478fbca
readonly product_tree=25940f293c292e8eebd8c6eb7b4e6673c8d141f8
readonly lock_sha256=f62debdde2440725c8cc0f407ec15c030402c096a9f89cbfa16aad29ab3b7846
readonly image=docker.io/supabase/edge-runtime@sha256:bf2db6a6a1924ed3d5d56ea884387736bc563037402df06b5e724cfc894368e9
readonly image_config=sha256:8ffacc001ced2752e694a9dc074decc6f5983b4857ac3a5703b1aa49a3786bf4
readonly product_path=supabase/functions/telemetry-ingest
work="$(mktemp -d "$RUNNER_TEMP/telemetry-eszip.XXXXXX")"
readonly work
readonly container="telemetry-eszip-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
proof_root="$(pwd -P)"
readonly proof_root

teardown() {
  if [[ "$(docker inspect -f '{{index .Config.Labels "telemetry.proof.run"}}' "$container" 2>/dev/null || true)" == "$GITHUB_RUN_ID" ]]; then
    docker rm -f "$container" >/dev/null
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

mkdir -p "$work/function" "$work/output" "$DENO_DIR"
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

docker pull --platform linux/amd64 "$image"
test "$(docker image inspect --format '{{.Id}}' "$image")" = "$image_config"
# The manifest and config identify the release. The CLI reports its crate version.
docker run --rm --network none --platform linux/amd64 "$image" --version >/dev/null

docker run --rm --platform linux/amd64 \
  --env DENO_NO_PACKAGE_JSON=1 --env NPM_CONFIG_REGISTRY=https://registry.npmjs.org/ \
  --mount "type=bind,src=$work/function,dst=/work/function,readonly" \
  --mount "type=bind,src=$work/output,dst=/out" \
  --workdir /work/function "$image" bundle --entrypoint /work/function/index.ts \
  --output /out/telemetry.eszip --checksum sha256 --disable-module-cache --timeout 120
check_lock
python3 -B -m unittest test_inspect
python3 -I -B "$proof_root/inspect_eszip.py" "$work/output/telemetry.eszip" \
  "$work/function/deno.lock" "$work/inventory.json"

docker run --detach --name "$container" --platform linux/amd64 --network none \
  --label "telemetry.proof.run=$GITHUB_RUN_ID" --env TELEMETRY_REQUIRE_TOKEN=true \
  --mount "type=bind,src=$work/output/telemetry.eszip,dst=/proof/telemetry.eszip,readonly" \
  "$image" start --ip 127.0.0.1 --port 9000 --main-service /proof/telemetry.eszip \
  --disable-module-cache >/dev/null
test "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$container")" = none
pid="$(docker inspect -f '{{.State.Pid}}' "$container")"
[[ "$pid" =~ ^[1-9][0-9]*$ ]]
sudo -n nsenter --target "$pid" --net python3 -I -B "$proof_root/probe_boot.py" > "$work/boot.json"
teardown
test "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null || true)" != true

python3 -I -B - "$work" "$product_commit" "$product_tree" "$lock_sha256" "$image" "$image_config" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

base, commit, tree, lock, image, image_config = sys.argv[1:]
base = Path(base)
inventory = json.loads((base / "inventory.json").read_text())
boot = json.loads((base / "boot.json").read_text())
bundle = base / "output" / "telemetry.eszip"
if hashlib.sha256(bundle.read_bytes()).hexdigest() != inventory["eszip_sha256"]:
    raise SystemExit("ESZIP changed following independent inspection")
report = {
    "schema": "ledgerful-telemetry-eszip-proof-v1",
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
    "edge_image": image,
    "edge_image_config": image_config,
    "inventory": inventory,
    "offline_main_service": boot,
    "deployment_admission": "unverified",
}
with (base / "receipt.json").open("x", encoding="utf-8") as output:
    output.write(json.dumps(report, indent=2) + "\n")
PY
printf 'TELEMETRY_ESZIP_RECEIPT=%s\n' "$work/receipt.json" >> "$GITHUB_ENV"
