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
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            stub = root / "docker"
            stub.write_text(
                """#!/usr/bin/env bash
case "$1 $2" in
  "buildx imagetools")
    if [[ "$4" == --raw ]]; then
      printf '{"config":{},"layers":[]}\n'
    elif [[ "$4" == registry.example/* ]]; then
      printf '%s\n' "${SCAN_IMAGE##*@}"
    else
      exit 1
    fi ;;
  *)
    while [[ "$#" -gt 0 ]]; do
      case "$1" in
        --volume) cache="${2%:/cache}"; shift ;;
        --download-db-only) kind=db; database=trivy.db ;;
        --download-java-db-only) kind=java-db; database=trivy-java.db ;;
        --version) printf '{"Version":"fixture"}\n'; exit 0 ;;
      esac
      shift
    done
    if [[ -n "${kind:-}" ]]; then
      mkdir -p "$cache/$kind"
      printf '%s\n' "$kind" > "$cache/$kind/$database"
      if [[ "$kind" == db ]]; then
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
            sleep = root / "sleep"
            sleep.write_text("#!/usr/bin/env bash\nexit 0\n")
            sleep.chmod(0o755)
            metadata = root / "metadata.json"
            scanned = root / "scanned"
            environment = {
                "PATH": f"{root}:{os.environ['PATH']}",
                "RUNNER_TEMP": str(root),
                "HOME": str(root),
                "SCAN_IMAGE": image,
                "SCAN_DATABASE_CACHE_IMAGE": "registry.example/fixture:cache",
                "TEST_METADATA": str(metadata),
                "TEST_SCANNED": str(scanned),
            }
            script = Path(__file__).with_name("scan.sh")
            for content, expected in (
                ("{", 2),
                ("{}", 2),
                ('{"UpdatedAt":"unreadable"}', 2),
                ('{"UpdatedAt":"2026-01-01T00:00:00.123Z"}', 0),
            ):
                with self.subTest(content=content):
                    metadata.write_text(content)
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
