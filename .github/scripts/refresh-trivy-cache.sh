#!/usr/bin/env bash
set -euo pipefail

scan=actions/scan-image/scan.sh
cache="$(bash "${scan}" --cache-repository)"
api="/users/${GITHUB_REPOSITORY_OWNER}/packages/container/${cache##*/}/versions"

versions_with_digests() {
  local attempt versions required
  required="$(printf '%s\n' "$@" | jq -Rsc 'split("\n") | map(select(length > 0)) | unique')"
  for attempt in 1 2 3; do
    if versions="$(gh api --paginate --slurp "${api}?state=active&per_page=100")" &&
      jq -e --argjson required "${required}" '($required - [ .[][] | .name ]) | length == 0' <<< "${versions}" >/dev/null; then
      printf '%s\n' "${versions}"
      return 0
    fi
    if [[ "${attempt}" != 3 ]]; then sleep 5; fi
  done
  echo "Registry has not listed all required cache digests." >&2
  return 1
}

if [[ "${1:-}" == --prune ]]; then
  shift
  [[ "$#" == 4 ]] || exit 1
  for digest in "$@"; do [[ "${digest}" =~ ^sha256:[a-f0-9]{64}$ ]] || exit 1; done
  keep="$(printf '%s\n' "$@" | jq -Rsc 'split("\n") | map(select(length > 0)) | unique')"
  versions="$(versions_with_digests "$@")"
  to_delete="$(jq -r --argjson keep "${keep}" '
    .[][] | select(.name as $name | $keep | index($name) | not) | .id |
    if type == "number" then . else error("Invalid cache package version ID") end
  ' <<< "${versions}")"
  while IFS= read -r version; do
    if [[ -n "${version}" ]]; then gh api --method DELETE "${api}/${version}"; fi
  done <<< "${to_delete}"
  exit
fi

previous="$(bash "${scan}" --cache-receipt)"
if [[ "${GITHUB_EVENT_NAME:-}" == schedule && -z "${previous}" ]]; then
  echo "The cache needs its first verified refresh from a manual run on main." >&2
  exit 1
fi
read -r db java_db previous_db previous_java_db <<< "${previous}"

printf '%s\n' "${GH_TOKEN}" | docker login ghcr.io --username "${GITHUB_ACTOR}" --password-stdin
trap 'docker logout ghcr.io >/dev/null' EXIT

copy_database() {
  local kind="$1" schema="$2" source current
  for source in "ghcr.io/aquasecurity/trivy-${kind}" "mirror.gcr.io/aquasec/trivy-${kind}"; do
    if current="$(docker buildx imagetools inspect "${source}:${schema}" --format '{{.Manifest.Digest}}')" &&
      [[ "${current}" =~ ^sha256:[a-f0-9]{64}$ ]]; then
      docker buildx imagetools create --prefer-index=false --tag "${cache}:${kind}" "${source}@${current}" >&2 || return 1
      if [[ "$(docker buildx imagetools inspect "${cache}:${kind}" --format '{{.Manifest.Digest}}')" != "${current}" ]]; then
        echo "Registry digest did not match the public Trivy ${kind}." >&2
        return 1
      fi
      printf '%s\n' "${current}"
      return 0
    fi
  done
  echo "Could not resolve the public Trivy ${kind}." >&2
  return 1
}

current_db="$(copy_database db 2)"
current_java_db="$(copy_database java-db 1)"
if [[ "${db}" != "${current_db}" ]]; then previous_db="${db:-${current_db}}"; fi
if [[ "${java_db}" != "${current_java_db}" ]]; then previous_java_db="${java_db:-${current_java_db}}"; fi

versions="$(versions_with_digests "${current_db}" "${current_java_db}")"
if ! jq -e --arg digest "${previous_db}" 'any(.[][]; .name == $digest)' <<< "${versions}" >/dev/null; then
  previous_db="${current_db}"
fi
if ! jq -e --arg digest "${previous_java_db}" 'any(.[][]; .name == $digest)' <<< "${versions}" >/dev/null; then
  previous_java_db="${current_java_db}"
fi

{
  printf 'db=%s\n' "${current_db}"
  printf 'java-db=%s\n' "${current_java_db}"
  printf 'previous-db=%s\n' "${previous_db}"
  printf 'previous-java-db=%s\n' "${previous_java_db}"
} >> "${GITHUB_OUTPUT}"
