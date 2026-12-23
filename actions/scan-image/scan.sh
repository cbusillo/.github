#!/usr/bin/env bash
set -euo pipefail

TRIVY_IMAGE=aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969

work=
verdict=
cleanup() {
  local status=$?
  if [[ -n "${work}" ]] && ! rm -rf -- "${work}"; then
    echo "Could not remove the temporary scan directory." >&2
  fi
  if [[ -z "${verdict}" ]]; then
    local message="Image scan could not run or verify its report. This is not a vulnerability finding. Rerun the build."
    if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
      printf '::error::%s\n' "${message}"
    else
      printf '%s\n' "${message}" >&2
    fi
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

download_database() {
  local kind="$1" tag="$2" attempt repository digest
  for attempt in 1 2; do
    for repository in "mirror.gcr.io/aquasec/trivy-${kind}" "ghcr.io/aquasecurity/trivy-${kind}"; do
      if digest="$(docker buildx imagetools inspect "${repository}:${tag}" --format '{{.Manifest.Digest}}')" &&
        [[ "${digest}" =~ ^sha256:[a-f0-9]{64}$ ]] &&
        rm -rf -- "${database_dir:?}/${kind}" &&
        "${scanner[@]}" --volume "${database_dir}:/cache" "${TRIVY_IMAGE}" image --cache-dir /cache \
          "--${kind}-repository" "${repository}@${digest}" "--download-${kind}-only" --no-progress >&2; then
        return 0
      fi
    done
    if [[ "${attempt}" == 1 ]]; then sleep 2; fi
  done
  echo "Unable to download the Trivy ${kind} database after retrying both registries." >&2
  return 1
}

database_hash() {
  (cd "${database_dir}" && find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
}

summary() {
  printf '%s\n' "$*"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '%s\n' "$*" >> "${GITHUB_STEP_SUMMARY}"
  fi
}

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

if [[ "${1:-}" == --download-databases ]]; then
  unset SCAN_DATABASE_CACHE SCAN_DATABASE_SHA256 SCAN_JAVA_DATABASE_SHA256
fi
database_dir="${work}/cache"
if [[ -z "${SCAN_DATABASE_CACHE:-}${SCAN_DATABASE_SHA256:-}${SCAN_JAVA_DATABASE_SHA256:-}" ]]; then
  mkdir -p "${database_dir}"
  download_database db 2
  download_database java-db 1
else
  : "${SCAN_DATABASE_CACHE:?Expected a Trivy cache for the supplied database hashes}"
  : "${SCAN_DATABASE_SHA256:?Expected the vulnerability database hash}"
  : "${SCAN_JAVA_DATABASE_SHA256:?Expected the Java database hash}"
  database_dir="$(cd "${SCAN_DATABASE_CACHE}" && pwd)"
fi

test -s "${database_dir}/db/trivy.db"
test -s "${database_dir}/java-db/trivy-java.db"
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
    --volume "${database_dir}/db:/cache/db:ro" --volume "${database_dir}/java-db:/cache/java-db:ro" \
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
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    jq -r '.[] | select(.fixed != "") |
      "\(.severity) \(.id) - \(.package) installed \(.installed), fixed in \(.fixed)" |
      "::error::" + (gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A"))' <<< "${findings}"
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
