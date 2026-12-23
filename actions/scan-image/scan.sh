#!/usr/bin/env bash
set -euo pipefail

TRIVY_IMAGE=aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969
CACHE_REPOSITORY=ghcr.io/cbusillo/trivy-database-cache

public_cache_metadata() {
  curl --disable --fail --silent --show-error --retry 2 --max-time 20 "https://api.github.com$1"
}

authenticated_cache_metadata() {
  gh api --method GET "$1"
}

cache_receipt() {
  local read_metadata="${1:-public_cache_metadata}"
  local api=/repos/cbusillo/.github run records attempt sha main comparison jobs receipt
  records="$("${read_metadata}" "${api}/actions/workflows/trivy-database-cache.yml/runs?branch=main&status=success&per_page=10" |
    jq -r '.workflow_runs[] | select(.head_branch == "main" and .conclusion == "success" and
      .head_repository.full_name == "cbusillo/.github" and
      (.event == "schedule" or .event == "workflow_dispatch")) |
      [.id, .run_attempt, .head_sha] | @tsv')" || return 1
  if [[ -z "${records}" ]]; then return 0; fi
  main="$("${read_metadata}" "${api}/git/ref/heads/main" | jq -er '.object.sha | select(test("^[a-f0-9]{40}$"))')" || return 1
  while IFS=$'\t' read -r run attempt sha; do
    [[ "${run}" =~ ^[0-9]+$ && "${attempt}" =~ ^[0-9]+$ && "${sha}" =~ ^[a-f0-9]{40}$ ]] || continue
    if [[ "${sha}" != "${main}" ]]; then
      comparison="$("${read_metadata}" "${api}/compare/${sha}...${main}" | jq -er '.merge_base_commit.sha | strings')" || return 1
      [[ "${comparison}" == "${sha}" ]] || continue
    fi
    jobs="$("${read_metadata}" "${api}/actions/runs/${run}/attempts/${attempt}/jobs")" || return 1
    if receipt="$(
      jq -er '
      def pair($kind):
        [.[] | select(.conclusion == "success") | .name |
          capture("^Trivy cache " + $kind + " (?<current>sha256:[a-f0-9]{64}) (?<previous>sha256:[a-f0-9]{64})$")] |
        if length == 1 then .[0] else error("No unique cache receipt for " + $kind) end;
      [.jobs[] | select(.conclusion == "success" and .name == "Record cache digests") | .steps[]] |
      pair("db") as $db | pair("java-db") as $java |
      [$db.current, $java.current, $db.previous, $java.previous] | join(" ")
    ' <<< "${jobs}"
    )"; then
      printf '%s\n' "${receipt}"
      return 0
    fi
  done <<< "${records}"
}

if [[ "${1:-}" == --cache-receipt ]]; then
  cache_receipt authenticated_cache_metadata
  exit
fi
if [[ "${1:-}" == --cache-repository ]]; then
  printf '%s\n' "${CACHE_REPOSITORY}"
  exit
fi

work=
verdict=
cleanup() {
  local status=$?
  if [[ -n "${work}" ]]; then rm -rf -- "${work}"; fi
  if [[ -z "${verdict}" ]]; then
    echo "Image scan could not run or verify its report. This is not a vulnerability finding." >&2
    exit 2
  fi
  exit "${status}"
}
trap cleanup EXIT

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/trivy.XXXXXX")"

scanner=(docker run --rm --user "$(id -u):$(id -g)" --env HOME=/tmp --workdir /tmp)
docker_config="${DOCKER_CONFIG:-${HOME}/.docker}/config.json"
authenticated_scanner=("${scanner[@]}")
if [[ -f "${docker_config}" ]]; then
  authenticated_scanner+=(--env DOCKER_CONFIG=/docker --volume "${docker_config}:/docker/config.json:ro")
fi

registry_digest() {
  local digest
  digest="$(docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}')" &&
    [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] && printf '%s\n' "${digest}"
}

download_database() {
  local kind="$1" reference="$2"
  rm -rf -- "${db_cache:?}/${kind}"
  "${scanner[@]}" --volume "${db_cache}:/cache" "${TRIVY_IMAGE}" image --cache-dir /cache \
    "--${kind}-repository" "${reference}" "--download-${kind}-only" --no-progress >&2
}

download_fresh_database() {
  local kind="$1" tag="$2" attempt repository digest
  for attempt in 1 2; do
    for repository in "mirror.gcr.io/aquasec/trivy-${kind}" "ghcr.io/aquasecurity/trivy-${kind}"; do
      if digest="$(registry_digest "${repository}:${tag}")" &&
        download_database "${kind}" "${repository}@${digest}"; then
        return 0
      fi
    done
    if [[ "${attempt}" == 1 ]]; then sleep 2; fi
  done
  echo "Unable to download a pinned Trivy ${kind} from either registry" >&2
  return 1
}

database_timestamp() {
  jq -er '.UpdatedAt | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601' "${db_cache}/$1/metadata.json"
}

read_cached_database() {
  local kind="$1" digest="$2" database=trivy.db updated
  if [[ "${kind}" == java-db ]]; then database=trivy-java.db; fi
  if ! download_database "${kind}" "${CACHE_REPOSITORY}@${digest}" || [[ ! -s "${db_cache}/${kind}/${database}" ]]; then
    echo "No usable Trivy ${kind} at ${digest}." >&2
    return 1
  fi
  if ! updated="$(database_timestamp "${kind}")"; then
    echo "Cannot read the update date for the cached Trivy ${kind}." >&2
    return 1
  fi
  printf '%s\n' "${updated}"
}

restore_database() {
  local kind="$1" digest previous db java_db previous_db previous_java_db updated age_hours
  if [[ -z "${cached_digests}" ]]; then
    if ! cached_digests="$(cache_receipt)" || [[ -z "${cached_digests}" ]]; then
      echo "No successful shared Trivy cache refresh could be verified through GitHub." >&2
      return 1
    fi
  fi
  read -r db java_db previous_db previous_java_db <<< "${cached_digests}"
  if [[ "${kind}" == db ]]; then
    digest="${db}"
    previous="${previous_db}"
  else
    digest="${java_db}"
    previous="${previous_java_db}"
  fi
  if ! updated="$(read_cached_database "${kind}" "${digest}")"; then
    [[ "${previous}" != "${digest}" ]] || return 1
    updated="$(read_cached_database "${kind}" "${previous}")" || return 1
  fi
  age_hours=$(( ($(date -u +%s) - updated) / 3600 ))
  summary "Using the last good cached Trivy ${kind} for \`${SCAN_IMAGE}\` (${age_hours} hours old)."
}

database_hash() {
  (cd "${db_cache}" && find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
}

summary() {
  printf '%s\n' "$*"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '%s\n' "$*" >> "${GITHUB_STEP_SUMMARY}"
  fi
}

db_cache="${work}/cache"
if [[ "${1:-}" == --validate-cache ]]; then
  [[ "${2:-}" =~ ^sha256:[a-f0-9]{64}$ && "${3:-}" =~ ^sha256:[a-f0-9]{64}$ ]] || exit 2
  mkdir -p "${db_cache}"
  read_cached_database db "$2" >/dev/null || exit 2
  read_cached_database java-db "$3" >/dev/null || exit 2
  verdict=complete
  exit
fi

if [[ ! "${SCAN_IMAGE}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}$ ]]; then
  echo "Expected a registry image reference pinned to a sha256 digest" >&2
  exit 2
fi
manifest="$(docker buildx imagetools inspect --raw "${SCAN_IMAGE}")"
images="$(jq -er --arg image "${SCAN_IMAGE}" '
  if has("manifests") then
    [.manifests[] | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest" or
       .platform.os != "unknown" or .platform.architecture != "unknown") |
      if (.mediaType == "application/vnd.oci.image.manifest.v1+json" or
          .mediaType == "application/vnd.docker.distribution.manifest.v2+json")
          and (.digest | test("^sha256:[0-9a-f]{64}$"))
      then ($image | split("@")[0]) + "@" + .digest else error("Invalid platform manifest") end]
    | if length > 0 then .[] else error("Image index has no runnable platform") end
  elif has("config") and has("layers") then $image
  else error("Expected an image manifest") end
' <<< "${manifest}")"

cached_digests=
if [[ -z "${SCAN_DATABASE_CACHE:-}${SCAN_DATABASE_SHA256:-}${SCAN_JAVA_DATABASE_SHA256:-}" ]]; then
  mkdir -p "${db_cache}"
  download_fresh_database db 2 || restore_database db || exit 2
  download_fresh_database java-db 1 || restore_database java-db || exit 2
else
  : "${SCAN_DATABASE_CACHE:?Expected a Trivy cache for the supplied database hashes}"
  : "${SCAN_DATABASE_SHA256:?Expected the vulnerability database hash}"
  : "${SCAN_JAVA_DATABASE_SHA256:?Expected the Java database hash}"
  db_cache="$(cd "${SCAN_DATABASE_CACHE}" && pwd)"
fi

test -s "${db_cache}/db/trivy.db"
test -s "${db_cache}/java-db/trivy-java.db"
db_sha256="$(database_hash ./db)"
java_db_sha256="$(database_hash ./java-db)"
if [[ -n "${SCAN_DATABASE_CACHE:-}" ]] \
  && [[ "${db_sha256}" != "${SCAN_DATABASE_SHA256}" || "${java_db_sha256}" != "${SCAN_JAVA_DATABASE_SHA256}" ]]; then
  echo "Trivy database hashes do not match resolved inputs" >&2
  exit 2
fi

severities=HIGH,CRITICAL
if [[ -n "${SCAN_REPORT_PATH:-}" ]]; then
  severities=LOW,MEDIUM,HIGH,CRITICAL
  if [[ "${images}" == *$'\n'* ]]; then
    echo "Pass a platform digest when saving a single Trivy report." >&2
    exit 2
  fi
fi

version="$(docker run --rm "${TRIVY_IMAGE}" --version --format json | jq -er '.Version')"
configuration="$(jq -cn \
  --arg image "${TRIVY_IMAGE}" --arg version "${version}" \
  --arg db "${db_sha256}" --arg java_db "${java_db_sha256}" --arg severities "${severities}" \
  --arg report_path "${SCAN_REPORT_PATH:-}" \
  '{image: $image, version: $version, databases_sha256: $db, java_database_sha256: $java_db,
    scanners: ["vulnerability"], severities: ($severities | split(",")), ignore_unfixed: ($report_path != ""),
    ignorefile: "/dev/null", skipped_files: [], skip_java_database: false}')"
echo "Trivy configuration: ${configuration}"
count=0
while IFS= read -r image; do
  "${authenticated_scanner[@]}" --tmpfs /cache \
    --volume "${db_cache}/db:/cache/db:ro" --volume "${db_cache}/java-db:/cache/java-db:ro" \
    "${TRIVY_IMAGE}" image \
    --cache-dir /cache --skip-db-update --skip-java-db-update --skip-version-check \
    --image-src remote --scanners vulnerability --ignorefile /dev/null \
    --severity "${severities}" --format json "${image}" > "${work}/report.json"

  jq -se --arg image "${image}" '
    length == 1 and (.[0] | .SchemaVersion == 2 and .ArtifactType == "container_image" and .ArtifactName == $image
    and (if .Results == null then [] else .Results end | type == "array" and all(.[];
      type == "object" and (.Target | type == "string") and
      (if .Vulnerabilities == null then [] else .Vulnerabilities end | type == "array" and all(.[];
        type == "object" and ([.VulnerabilityID, .PkgName, .InstalledVersion, .Severity] | all(type == "string" and length > 0))
        and (.FixedVersion == null or (.FixedVersion | type == "string")))))))
  ' "${work}/report.json" >/dev/null
  if [[ -n "${SCAN_REPORT_PATH:-}" ]]; then
    mkdir -p "$(dirname "${SCAN_REPORT_PATH}")"
    jq '(.Results[]? | select(.Vulnerabilities != null) | .Vulnerabilities) |=
      map(select(.FixedVersion // "" | length > 0))' "${work}/report.json" > "${SCAN_REPORT_PATH}"
  fi

  findings="$(jq -c '[.Results[]? as $result | $result.Vulnerabilities[]? |
    select(.Severity == "HIGH" or .Severity == "CRITICAL") |
    {target: $result.Target, class: $result.Class, id: .VulnerabilityID, package: .PkgName,
     severity: .Severity, installed: .InstalledVersion, fixed: (.FixedVersion // "")}]' "${work}/report.json")"
  lines="$(jq -r --arg base "${SCAN_BASE_REFERENCE:-}" '.[] |
    if .fixed == "" then
      "Warning only: " + ([.severity, .id, .package, .installed, "no fixed version", .target] | @tsv)
    else
      "Blocked: " + ([.severity, .id, .package, .installed, ("fixed in " + .fixed), .target,
        (if $base == "" then "update the base image pin or dependency lock for this package"
         elif .class == "os-pkgs" then "update build.base_runtime_image in workspace.toml (" + $base + ")"
         else "update the dependency in pyproject.toml / uv.lock, Devkit docker/runtime-python/uv.lock, or build.base_runtime_image in workspace.toml (" + $base + ")" end)] | @tsv)
    end' <<< "${findings}")"
  if [[ -n "${lines}" ]]; then
    summary "Image scan for \`${image}\`"
    summary '~~~text'
    summary "${lines}"
    summary '~~~'
  fi
  count=$((count + $(jq 'map(select(.fixed != "")) | length' <<< "${findings}")))
done <<< "${images}"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "configuration=${configuration}"
    echo "blocking-findings=${count}"
  } >> "${GITHUB_OUTPUT}"
fi
verdict=complete
echo "${SCAN_IMAGE}: ${count} fixable high or critical vulnerabilities"
if [[ "${count}" != 0 ]]; then exit 1; fi
