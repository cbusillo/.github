#!/usr/bin/env bash
set -euo pipefail

if [[ ! "${SCAN_IMAGE}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}$ ]]; then
  echo "Expected a registry image reference pinned to a sha256 digest" >&2
  exit 1
fi

manifest="$(docker buildx imagetools inspect --raw "${SCAN_IMAGE}")"
if ! jq -e 'if has("manifests") then
  [.manifests[] | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest")] | length == 1
  else has("config") and has("layers") end' <<< "${manifest}" >/dev/null; then
  echo "Expected one image platform. Pass each platform manifest digest separately." >&2
  exit 1
fi

work="$(mktemp -d "${RUNNER_TEMP}/trivy.XXXXXX")"
trap 'rm -rf -- "${work}"' EXIT
mkdir -p "${work}/cache"

scanner=(docker run --rm --user "$(id -u):$(id -g)" --env HOME=/tmp --workdir /tmp)
cache_args=(--volume "${work}/cache:/cache")
db_cache="${work}/cache"
if [[ -z "${SCAN_DATABASE_CACHE}" && -z "${SCAN_DATABASE_SHA256}" ]]; then
  "${scanner[@]}" "${cache_args[@]}" "${TRIVY_IMAGE}" image --cache-dir /cache --download-db-only --no-progress
else
  : "${SCAN_DATABASE_CACHE:?Expected a Trivy cache for the supplied database hash}"
  : "${SCAN_DATABASE_SHA256:?Expected the hash of the supplied Trivy cache}"
  db_cache="${SCAN_DATABASE_CACHE}"
  cache_args+=(--volume "${db_cache}/db:/cache/db:ro")
fi

# Use the same paths and byte hashes as the Odoo database archive.
database_hash() {
  (cd "$1" && find "$2" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
}

test -s "${db_cache}/db/trivy.db"
db_sha256="$(database_hash "${db_cache}" ./db)"
if [[ -n "${SCAN_DATABASE_SHA256}" && "${db_sha256}" != "${SCAN_DATABASE_SHA256}" ]]; then
  echo "Trivy database digest does not match resolved inputs" >&2
  exit 1
fi

docker_config="${DOCKER_CONFIG:-${HOME}/.docker}/config.json"
if [[ -f "${docker_config}" ]]; then
  scanner+=(--env DOCKER_CONFIG=/docker --volume "${docker_config}:/docker/config.json:ro")
fi
severities=HIGH,CRITICAL
if [[ -n "${SCAN_REPORT_PATH}" ]]; then
  severities=LOW,MEDIUM,HIGH,CRITICAL
fi

"${scanner[@]}" "${cache_args[@]}" "${TRIVY_IMAGE}" image \
  --cache-dir /cache --skip-db-update --skip-version-check \
  --image-src remote --scanners vulnerability --ignorefile /dev/null --ignore-unfixed \
  --severity "${severities}" --format json "${SCAN_IMAGE}" > "${work}/report.json"

java_db_sha256=""
if [[ -d "${work}/cache/java-db" ]]; then
  java_db_sha256="$(database_hash "${work}/cache" ./java-db)"
fi
version="$(docker run --rm "${TRIVY_IMAGE}" --version --format json | jq -er '.Version')"
configuration="$(jq -cn \
  --arg image "${TRIVY_IMAGE}" --arg version "${version}" \
  --arg db "${db_sha256}" --arg java_db "${java_db_sha256}" --arg severities "${severities}" \
  '{image: $image, version: $version, databases_sha256: $db, java_database_sha256: ($java_db | select(length > 0) // null),
    scanners: ["vulnerability"], severities: ($severities | split(",")), ignore_unfixed: true,
    ignorefile: "/dev/null", skipped_files: [], skip_java_database: false}')"
echo "Trivy configuration: ${configuration}"
jq -e --arg image "${SCAN_IMAGE}" '
  .SchemaVersion == 2 and .ArtifactType == "container_image" and .ArtifactName == $image
  and (.Results == null or (.Results | type == "array"))
' "${work}/report.json" >/dev/null
if [[ -n "${SCAN_REPORT_PATH}" ]]; then
  mkdir -p "$(dirname "${SCAN_REPORT_PATH}")"
  cp "${work}/report.json" "${SCAN_REPORT_PATH}"
fi

findings="$(jq -c '[.Results[]? as $result | $result.Vulnerabilities[]? |
  select((.Severity == "HIGH" or .Severity == "CRITICAL") and (.FixedVersion // "" | length > 0)) |
  {target: $result.Target, id: .VulnerabilityID, package: .PkgName,
   severity: .Severity, installed: .InstalledVersion, fixed: .FixedVersion}]' "${work}/report.json")"
count="$(jq 'length' <<< "${findings}")"
{
  echo "configuration=${configuration}"
  echo "blocking-findings=${count}"
} >> "${GITHUB_OUTPUT}"

echo "${SCAN_IMAGE}: ${count} fixable high or critical vulnerabilities"
if [[ "${count}" != 0 ]]; then
  jq -r '.[] | "  " + ([.severity, .id, .package, .installed, ("fix: " + .fixed), .target] | @tsv)' <<< "${findings}"
  exit 1
fi
