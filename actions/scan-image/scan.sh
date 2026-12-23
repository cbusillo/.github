#!/usr/bin/env bash
set -euo pipefail

TRIVY_IMAGE=aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969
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

if [[ ! "${SCAN_IMAGE}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}$ ]]; then
  echo "Expected a registry image reference pinned to a sha256 digest" >&2
  exit 2
fi
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/trivy.XXXXXX")"
manifest="$(docker buildx imagetools inspect --raw "${SCAN_IMAGE}")"
images="$(jq -er --arg image "${SCAN_IMAGE}" '
  if has("manifests") then
    [.manifests[] | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest") |
      if (.mediaType == "application/vnd.oci.image.manifest.v1+json" or
          .mediaType == "application/vnd.docker.distribution.manifest.v2+json")
          and (.digest | test("^sha256:[0-9a-f]{64}$"))
      then ($image | split("@")[0]) + "@" + .digest else error("Invalid platform manifest") end]
    | if length > 0 then .[] else error("Image index has no runnable platform") end
  elif has("config") and has("layers") then $image
  else error("Expected an image manifest") end
' <<< "${manifest}")"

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
  local kind="$1" reference="$2" digest
  shift 2
  rm -rf -- "${db_cache:?}/${kind}"
  if digest="$(registry_digest "${reference}")" \
    && "$@" --volume "${db_cache}:/cache" "${TRIVY_IMAGE}" image --cache-dir /cache \
      "--${kind}-repository" "${reference%:*}@${digest}" "--download-${kind}-only" --no-progress >&2; then
    printf '%s@%s\n' "${reference%:*}" "${digest}"
    return 0
  fi
  return 1
}

download_fresh_database() {
  local kind="$1" tag="$2" attempt
  for attempt in 1 2; do
    if download_database "${kind}" "mirror.gcr.io/aquasec/trivy-${kind}:${tag}" "${scanner[@]}" ||
      download_database "${kind}" "ghcr.io/aquasecurity/trivy-${kind}:${tag}" "${scanner[@]}"; then
      return 0
    fi
    if [[ "${attempt}" == 1 ]]; then sleep 2; fi
  done
  echo "Unable to download a pinned Trivy ${kind} from either registry" >&2
  return 1
}

restore_database() {
  local kind="$1" updated age_hours
  if [[ -z "${cache_prefix}" ]] || ! download_database "${kind}" "${cache_prefix}-${kind}" "${authenticated_scanner[@]}" >/dev/null; then
    echo "No usable last good Trivy ${kind} cache is available." >&2
    return 1
  fi
  if ! updated="$(jq -er '.UpdatedAt | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601' "${db_cache}/${kind}/metadata.json")"; then
    echo "Cannot read the update date for the cached Trivy ${kind}." >&2
    return 1
  fi
  age_hours=$(( ($(date -u +%s) - updated) / 3600 ))
  summary "Using the last good cached Trivy ${kind} for \`${SCAN_IMAGE}\` (${age_hours} hours old)."
}

refresh_database_cache() {
  local kind="$1" upstream="$2" cache
  cache="${cache_prefix}-${kind}"
  if [[ -z "${cache_prefix}" || -z "${upstream}" || "$(registry_digest "${cache}" 2>/dev/null)" == "${upstream##*@}" ]]; then
    return 0
  fi
  if ! docker buildx imagetools create --prefer-index=false --tag "${cache}" "${upstream}"; then
    summary "Could not refresh the last good Trivy ${kind} cache."
  fi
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

cache_prefix="${SCAN_DATABASE_CACHE_IMAGE:-}"
db_cache="${work}/cache"
fresh_db=
fresh_java_db=
if [[ -z "${SCAN_DATABASE_CACHE:-}${SCAN_DATABASE_SHA256:-}${SCAN_JAVA_DATABASE_SHA256:-}" ]]; then
  mkdir -p "${db_cache}"
  fresh_db="$(download_fresh_database db 2)" || restore_database db || exit 2
  fresh_java_db="$(download_fresh_database java-db 1)" || restore_database java-db || exit 2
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

refresh_database_cache db "${fresh_db}"
refresh_database_cache java-db "${fresh_java_db}"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "configuration=${configuration}"
    echo "blocking-findings=${count}"
  } >> "${GITHUB_OUTPUT}"
fi
verdict=complete
echo "${SCAN_IMAGE}: ${count} fixable high or critical vulnerabilities"
if [[ "${count}" != 0 ]]; then exit 1; fi
