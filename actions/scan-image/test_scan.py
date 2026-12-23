from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class ScanImageTests(unittest.TestCase):
    def test_report_verdict_and_summary(self) -> None:
        repository = "registry.example/fixture"
        index_digest, first_digest, second_digest = (
            "sha256:" + letter * 64 for letter in "abc"
        )
        image = f"{repository}@{second_digest}"
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            stub = root / "docker"
            stub.write_text(
                """#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  buildx) cat "$TEST_INDEX" ;;
  run)
    if [[ "$*" == *--version* ]]; then
      printf '{"Version":"fixture"}\\n'
    elif [[ "${@: -1}" == "$TEST_FIRST_IMAGE" ]]; then
      printf '{"SchemaVersion":2,"ArtifactType":"container_image","ArtifactName":"%s"}\\n' "$TEST_FIRST_IMAGE"
    else
      cat "$TEST_REPORT"
    fi ;;
esac
"""
            )
            stub.chmod(0o755)
            index = root / "index.json"
            index.write_text(
                json.dumps(
                    {
                        "manifests": [
                            {
                                "digest": digest,
                                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                                "annotations": {
                                    "vnd.docker.reference.type": "attestation-manifest"
                                },
                                "platform": {"architecture": "amd64", "os": "linux"},
                            }
                            for digest in (first_digest, second_digest)
                        ]
                    }
                )
            )
            report = root / "report.json"
            summary = root / "summary.md"
            cache = root / "cache"
            database_hashes = []
            for kind, file_name in (("db", "trivy.db"), ("java-db", "trivy-java.db")):
                (cache / kind).mkdir(parents=True)
                (cache / kind / file_name).write_text(kind)
                database_hashes.append(
                    subprocess.check_output(
                        [
                            "bash",
                            "-c",
                            'find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum',
                            "_",
                            f"./{kind}",
                        ],
                        cwd=cache,
                        text=True,
                    ).split()[0]
                )
            environment = {
                "PATH": f"{root}:{os.environ['PATH']}",
                "RUNNER_TEMP": str(root),
                "HOME": str(root),
                "TEST_REPORT": str(report),
                "TEST_INDEX": str(index),
                "TEST_FIRST_IMAGE": f"{repository}@{first_digest}",
                "SCAN_IMAGE": f"{repository}@{index_digest}",
                "SCAN_BASE_REFERENCE": "registry.example/base",
                "SCAN_DATABASE_CACHE": str(cache),
                "SCAN_DATABASE_SHA256": database_hashes[0],
                "SCAN_JAVA_DATABASE_SHA256": database_hashes[1],
                "GITHUB_STEP_SUMMARY": str(summary),
            }
            finding = {
                "VulnerabilityID": "TEST-ADVISORY",
                "PkgName": "example-package",
                "Severity": "HIGH",
                "InstalledVersion": "1.2.0",
            }
            for fixed_version, status in (("1.2.1", 1), (None, 0)):
                with self.subTest(fixed_version=fixed_version):
                    summary.write_text("")
                    report.write_text(
                        json.dumps(
                            {
                                "SchemaVersion": 2,
                                "ArtifactType": "container_image",
                                "ArtifactName": image,
                                "Results": [
                                    {
                                        "Target": "fixture OS",
                                        "Class": "os-pkgs",
                                        "Vulnerabilities": [
                                            dict(finding, FixedVersion=fixed_version)
                                        ],
                                    }
                                ],
                            }
                        )
                    )
                    result = self.run_scan(environment)
                    self.assertEqual(result.returncode, status, result.stderr)
                    notice = summary.read_text()
                    self.assertIn(finding["PkgName"], notice)
                    self.assertIn(finding["InstalledVersion"], notice)
                    self.assertIn(image, notice)
                    if fixed_version:
                        self.assertIn(fixed_version, notice)
                        self.assertIn("workspace.toml", notice)
            for invalid_report in (
                "{",
                json.dumps(
                    {
                        "SchemaVersion": 2,
                        "ArtifactType": "container_image",
                        "ArtifactName": image,
                        "Results": False,
                    }
                ),
            ):
                with self.subTest(invalid_report=invalid_report):
                    report.write_text(invalid_report)
                    result = self.run_scan(environment)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("not a vulnerability finding", result.stderr)

    def test_cached_database_requires_a_readable_update_date(self) -> None:
        image = "registry.example/fixture@sha256:" + "a" * 64
        database_digest = "sha256:" + "b" * 64
        java_database_digest = "sha256:" + "c" * 64
        previous_digest = "sha256:" + "f" * 64
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            stub = root / "docker"
            stub.write_text(
                """#!/usr/bin/env bash
case "$1 $2" in
  "buildx imagetools")
    if [[ "$4" == --raw ]]; then
      printf '{"config":{},"layers":[]}\n'
    else
      exit 1
    fi ;;
  *)
    while [[ "$#" -gt 0 ]]; do
      case "$1" in
        --volume) cache="${2%:/cache}"; shift ;;
        --db-repository|--java-db-repository)
          expected="$TEST_DIGEST"
          if [[ "$1" == --java-db-repository ]]; then expected="$TEST_JAVA_DIGEST"; fi
          requested="${2##*@}"
          [[ "$2" == "$TEST_CACHE@$expected" ||
             ("$1" == --db-repository && "$2" == "$TEST_CACHE@$TEST_PREVIOUS_DIGEST") ]] || exit 9
          shift ;;
        --download-db-only) kind=db; database=trivy.db ;;
        --download-java-db-only) kind=java-db; database=trivy-java.db ;;
        --version) printf '{"Version":"fixture"}\n'; exit 0 ;;
      esac
      shift
    done
    if [[ -n "${kind:-}" ]]; then
      mkdir -p "$cache/$kind"
      printf '%s\n' "$kind" > "$cache/$kind/$database"
      if [[ "$kind" == db && "$requested" == "$TEST_DIGEST" ]]; then
        cp "$TEST_METADATA" "$cache/$kind/metadata.json"
      else
        printf '{"UpdatedAt":"2026-01-01T00:00:00Z"}\n' > "$cache/$kind/metadata.json"
      fi
    else
      printf '{"SchemaVersion":2,"ArtifactType":"container_image","ArtifactName":"%s"}\n' "$SCAN_IMAGE"
      touch "$TEST_SCANNED"
    fi ;;
esac
"""
            )
            stub.chmod(0o755)
            api = root / "curl"
            api.write_text(
                """#!/usr/bin/env bash
case "${@: -1}" in
  */runs[?]*) printf '%s\n' "$TEST_RUNS" ;;
  */git/ref/heads/main) printf '{"object":{"sha":"%s"}}\n' "$TEST_MAIN" ;;
  */compare/*) printf '{"merge_base_commit":{"sha":"%s"}}\n' "$TEST_MAIN" ;;
  */runs/1/attempts/1/jobs) printf '%s\n' "$TEST_JOBS" ;;
  *) exit 1 ;;
esac
"""
            )
            api.chmod(0o755)
            sleep = root / "sleep"
            sleep.write_text("#!/usr/bin/env bash\nexit 0\n")
            sleep.chmod(0o755)
            metadata = root / "metadata.json"
            scanned = root / "scanned"
            script = Path(__file__).with_name("scan.sh")
            cache = subprocess.check_output(
                ["bash", str(script), "--cache-repository"], text=True
            ).strip()
            environment = {
                "PATH": f"{root}:{os.environ['PATH']}",
                "RUNNER_TEMP": str(root),
                "HOME": str(root),
                "SCAN_IMAGE": image,
                "TEST_CACHE": cache,
                "TEST_PREVIOUS_DIGEST": previous_digest,
                "TEST_DIGEST": database_digest,
                "TEST_MAIN": "d" * 40,
                "TEST_METADATA": str(metadata),
                "TEST_SCANNED": str(scanned),
                "TEST_JAVA_DIGEST": java_database_digest,
            }
            for content, trusted, previous, expected in (
                ("{", True, database_digest, 2),
                ("{}", True, database_digest, 2),
                ('{"UpdatedAt":"unreadable"}', True, database_digest, 2),
                ('{"UpdatedAt":"2026-01-01T00:00:00.123Z"}', False, database_digest, 2),
                ('{"UpdatedAt":"2026-01-01T00:00:00.123Z"}', True, database_digest, 0),
                ("{}", True, previous_digest, 0),
            ):
                with self.subTest(content=content, trusted=trusted, previous=previous):
                    environment["TEST_JOBS"] = json.dumps(
                        {
                            "jobs": [
                                {
                                    "name": "Record cache digests",
                                    "conclusion": "success",
                                    "steps": [
                                        {
                                            "name": f"Trivy cache db {database_digest} {previous}",
                                            "conclusion": "success",
                                        },
                                        {
                                            "name": f"Trivy cache java-db {java_database_digest} {java_database_digest}",
                                            "conclusion": "success",
                                        },
                                    ],
                                }
                            ]
                        }
                    )
                    metadata.write_text(content)
                    verified_run = {
                        "id": 1,
                        "run_attempt": 1,
                        "head_branch": "main",
                        "head_repository": {"full_name": "cbusillo/.github"},
                        "head_sha": environment["TEST_MAIN"],
                        "conclusion": "success",
                        "event": "workflow_dispatch",
                    }
                    foreign_run = dict(verified_run, id=2, head_sha="e" * 40)
                    environment["TEST_RUNS"] = json.dumps(
                        {
                            "workflow_runs": [foreign_run, verified_run]
                            if trusted
                            else [foreign_run]
                        }
                    )
                    scanned.unlink(missing_ok=True)
                    result = subprocess.run(
                        [
                            "bash",
                            "-c",
                            'if source "$1"; then exit 0; else exit $?; fi',
                            "_",
                            str(script),
                        ],
                        env=environment,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(scanned.exists(), expected == 0)

    @staticmethod
    def run_scan(environment: dict[str, str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(Path(__file__).with_name("scan.sh"))],
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
