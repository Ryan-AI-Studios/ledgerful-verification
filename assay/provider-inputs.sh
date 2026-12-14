#!/usr/bin/env bash
set -euo pipefail
umask 077

repository='Ryan-AI-Studios/ledgerful-verification'
repository_id=1493979590
branch='proof/generated-index-v020-terminal-diagnostic'
ref="refs/heads/$branch"
workflow='.github/workflows/generated-index-v020-protected.yml'
job_name='Protected generated index'
upstream='Ryan-AI-Studios/Ledgerful'
release_tag='v0.2.20'
release_ref="refs/tags/$release_tag"
release_commit='f1bc47f4be20b0770c5474c07cea76e7a44ffb50'
certificate="https://github.com/$upstream/.github/workflows/release.yml@$release_ref"
oidc='https://token.actions.githubusercontent.com'
asset='ledgerful-x86_64-unknown-linux-gnu.tar.gz'
asset_id=846952397
archive_bytes=31486429
archive_sha='f37bb0dc5309fa521a19393df8c830b2e502c5f89b392b7c2ef2a629e462ab39'
bundle_sha='3ebddfe45ba8c71536a0bc3b7dabb01e669ed855cfd0f8bd8ebac0b62e40b429'
release_run=47883535300
release_job=146862743118
build_invocation="https://github.com/$upstream/actions/runs/$release_run/attempts/1"
inputs='assay/payload/0549-public-v020-indexer-input-custody'
bundle="$inputs/linux-x86_64.github-provenance.bundle.json"

test "${GITHUB_REPOSITORY:-}" = "$repository"
test "${GITHUB_REPOSITORY_ID:-}" = "$repository_id"
test "${GITHUB_REF:-}" = "$ref"
test "${GITHUB_WORKFLOW_REF:-}" = "$repository/$workflow@$ref"
test "${GITHUB_WORKFLOW_SHA:-}" = "${GITHUB_SHA:-}"
test "${GITHUB_EVENT_NAME:-}" = push
test "${GITHUB_RUN_ATTEMPT:-}" = 1
test "${GITHUB_JOB:-}" = protected-index
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${RUNNER_OS:-}" = Linux
test "${RUNNER_ARCH:-}" = X64
test "${ImageOS:-}" = ubuntu24
[[ ${ImageVersion:-} =~ ^[0-9]{8}\.[0-9]{1,4}\.[0-9]{1,4}$ ]]
[[ ${GITHUB_SHA:-} =~ ^[0-9a-f]{40}$ ]]
[[ ${GITHUB_RUN_ID:-} =~ ^[1-9][0-9]*$ ]]

jq -e --arg sha "$GITHUB_SHA" --arg ref "$ref" --arg repository "$repository" \
  --argjson id "$repository_id" '
  .repository.id == $id and .repository.full_name == $repository and
  .repository.private == false and .ref == $ref and .created == true and
  .forced == false and .deleted == false and .before == ("0" * 40) and .after == $sha
' "${GITHUB_EVENT_PATH:?}" >/dev/null

test "$(git --no-replace-objects rev-parse --verify HEAD)" = "$GITHUB_SHA"
commit_headers="$(git --no-replace-objects cat-file commit "$GITHUB_SHA" | sed -n '1,/^$/p')"
if grep -q '^parent ' <<<"$commit_headers"; then
  printf '%s\n' 'The generated index proof requires a parentless source commit.' >&2
  exit 1
fi
source_tree="$(git --no-replace-objects rev-parse --verify HEAD^{tree})"
git --no-replace-objects diff --exit-code --no-ext-diff --quiet HEAD --
test -z "$(git ls-files --others --exclude-standard)"

proof="$(mktemp -d "${RUNNER_TEMP:?}/generated-index-v020.XXXXXXXX")"
export GH_HOST=github.com
export GH_PROMPT_DISABLED=1

gh api "repos/$repository/actions/runs/$GITHUB_RUN_ID" >"$proof/run.json"
gh api "repos/$repository/actions/runs/$GITHUB_RUN_ID/attempts/1/jobs?per_page=100" >"$proof/jobs.json"
workflow_id="$(jq -er --argjson run "$GITHUB_RUN_ID" --argjson repo "$repository_id" \
  --arg sha "$GITHUB_SHA" --arg branch "$branch" '
  select(.id == $run and .repository.id == $repo and .head_repository.id == $repo and
         .event == "push" and .run_attempt == 1 and .head_branch == $branch and
         .head_sha == $sha and .status == "in_progress") |
  .workflow_id | select(type == "number" and . > 0 and . == floor)
' "$proof/run.json")"
gh api "repos/$repository/actions/workflows/$workflow_id" >"$proof/workflow.json"
jq -e --arg workflow "$workflow" --argjson id "$workflow_id" \
  '.id == $id and .path == $workflow' "$proof/workflow.json" >/dev/null
job_id="$(jq -er --argjson run "$GITHUB_RUN_ID" --arg sha "$GITHUB_SHA" --arg job "$job_name" '
  select(.total_count == 1 and (.jobs | length) == 1) |
  .jobs[0] | select(.run_id == $run and .head_sha == $sha and .name == $job and
                   .status == "in_progress" and .conclusion == null) |
  .id | select(type == "number" and . > 0 and . == floor)
' "$proof/jobs.json")"

jq -n --arg repository "$repository" --argjson repository_id "$repository_id" \
  --argjson run_id "$GITHUB_RUN_ID" --argjson job_id "$job_id" --argjson workflow_id "$workflow_id" \
  --arg workflow_path "$workflow" --arg branch "$ref" --arg source_sha "$GITHUB_SHA" \
  --arg source_tree "$source_tree" --arg image_version "$ImageVersion" '
  {$repository, $repository_id, $run_id, attempt: 1, $job_id, $workflow_id,
   $workflow_path, $branch, $source_sha, $source_tree, $image_version,
   event: "push", first_public_push: true}
' >"$proof/provider-input.json"

printf '%s  %s\n' '098f69fb51323b193d4617259f808a0ac0317ae991cd30577d1b59c23d7d2c74' \
  "$inputs/release-custody.json" | sha256sum --check --strict --quiet
printf '%s  %s\n' "$bundle_sha" "$bundle" | sha256sum --check --strict --quiet

gh api "repos/$upstream/releases/tags/$release_tag" >"$proof/release.json"
gh api "repos/$upstream/actions/runs/$release_run/attempts/2" >"$proof/release-publication.json"
gh api "repos/$upstream/actions/runs/$release_run/attempts/1/jobs?per_page=100" >"$proof/release-build-jobs.json"
jq -e --arg tag "$release_tag" --arg asset "$asset" --arg digest "sha256:$archive_sha" \
  --argjson id "$asset_id" --argjson size "$archive_bytes" '
  .tag_name == $tag and .draft == false and
  ([.assets[] | select(.id == $id and .name == $asset and .size == $size and
                      .state == "uploaded" and (.digest == null or .digest == $digest))] | length) == 1
' "$proof/release.json" >/dev/null
jq -e --argjson run "$release_run" --arg sha "$release_commit" '
  .id == $run and .head_sha == $sha and .run_attempt == 2 and
  .status == "completed" and .conclusion == "success"
' "$proof/release-publication.json" >/dev/null
jq -e --argjson run "$release_run" --argjson job "$release_job" --arg sha "$release_commit" '
  .total_count == (.jobs | length) and
  ([.jobs[] | select(.id == $job and .run_id == $run and .head_sha == $sha and
                    .status == "completed" and .conclusion == "success")] | length) == 1
' "$proof/release-build-jobs.json" >/dev/null

# The asset download is public. No API authorization header is forwarded to the download host.
(
  cd "$proof"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --max-time 90 --max-filesize "$archive_bytes" \
    --output "$asset" "https://github.com/$upstream/releases/download/$release_tag/$asset"
  test "$(wc -c <"$asset")" -eq "$archive_bytes"
  printf '%s  %s\n' "$archive_sha" "$asset" | sha256sum --check --strict --quiet
)
gh attestation verify "$proof/$asset" --bundle "$bundle" -R "$upstream" \
  --cert-identity "$certificate" --cert-oidc-issuer "$oidc" --source-ref "$release_ref" \
  --source-digest "$release_commit" --deny-self-hosted-runners --format json >"$proof/verified-attestation.json"
jq -e --arg asset "$asset" --arg sha "$archive_sha" --arg certificate "$certificate" \
  --arg invoke "$build_invocation" --arg repository "https://github.com/$upstream" \
  --arg ref "$release_ref" --arg commit "$release_commit" '
  type == "array" and length == 1 and
  (.[0].verificationResult.statement |
   ._type == "https://in-toto.io/Statement/v1" and
   .predicateType == "https://slsa.dev/provenance/v1" and
   .subject == [{name: $asset, digest: {sha256: $sha}}] and
   .predicate.runDetails.builder.id == $certificate and
   .predicate.runDetails.metadata.invocationId == $invoke and
   .predicate.buildDefinition.externalParameters.workflow ==
     {path: ".github/workflows/release.yml", ref: $ref, repository: $repository} and
   .predicate.buildDefinition.resolvedDependencies ==
     [{digest: {gitCommit: $commit}, uri: ("git+" + $repository + "@" + $ref)}])
' "$proof/verified-attestation.json" >/dev/null

# Construct release-helper fields only after the independent verifications above.
jq -n --arg asset_name "$asset" --argjson asset_id "$asset_id" --arg subject_sha256 "$archive_sha" \
  --arg bundle_sha256 "$bundle_sha" --arg source_commit "$release_commit" --arg source_ref "$release_ref" \
  --arg certificate_identity "$certificate" --arg oidc_issuer "$oidc" --arg build_invocation "$build_invocation" \
  --argjson build_job_id "$release_job" --argjson release_run_id "$release_run" '
  {$asset_name, $asset_id, $subject_sha256, $bundle_sha256, $source_commit, $source_ref,
   $certificate_identity, $oidc_issuer, runner_environment: "github-hosted", $build_invocation,
   $build_job_id, $release_run_id, release_completed_attempt: 2}
' >"$proof/release-provenance.json"
provider_input_sha256="$(/usr/bin/sha256sum <"$proof/provider-input.json")"
release_provenance_sha256="$(/usr/bin/sha256sum <"$proof/release-provenance.json")"
printf 'input_directory=%s\nprovider_input_sha256=%s\nrelease_provenance_sha256=%s\nsource_tree=%s\nimage_version=%s\n' \
  "$proof" "${provider_input_sha256%% *}" "${release_provenance_sha256%% *}" "$source_tree" "$ImageVersion" \
  >>"${GITHUB_OUTPUT:?}"
