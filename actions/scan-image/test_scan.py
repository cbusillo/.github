from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote


class ScanImageTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        repository = "registry.example/fixture"
        index, first, second = (f"sha256:{letter * 64}" for letter in "abc")
        self.image = f"{repository}@{second}"
        self.root = root
        self.report = root / "report.json"
        self.summary = root / "summary.md"
        self.attempts = root / "attempts"
        self.cache = root / "databases"
        index_file = root / "index.json"
        platform = {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "platform": {"os": "linux", "architecture": "amd64"},
            "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
        }
        index_file.write_text(json.dumps({"manifests": [dict(platform, digest=digest) for digest in (first, second)]}))
        self.environment = {
            "PATH": f"{root}:{os.environ['PATH']}",
            "HOME": str(root),
            "RUNNER_TEMP": str(root),
            "SCAN_IMAGE": f"{repository}@{index}",
            "SCAN_BASE_REFERENCE": "registry.example/base",
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "TEST_INDEX": str(index_file),
            "TEST_FIRST_IMAGE": f"{repository}@{first}",
            "TEST_REPORT": str(self.report),
            "TEST_ATTEMPTS": str(self.attempts),
        }
        docker = root / "docker"
        docker.write_text(
            """#!/usr/bin/env bash
case "$1" in
  buildx)
    if [[ "$4" == --raw ]]; then cat "$TEST_INDEX"; else printf '%s\\n' "$4" >> "$TEST_ATTEMPTS"; exit 1; fi ;;
  run)
    case "${@: -1}" in
      json) printf '{"Version":"fixture"}\\n' ;;
      "$TEST_FIRST_IMAGE")
        printf '{"SchemaVersion":2,"ArtifactType":"container_image","ArtifactName":"%s"}\\n' "$TEST_FIRST_IMAGE" ;;
      *) cat "$TEST_REPORT" ;;
    esac ;;
esac
"""
        )
        sleep = root / "sleep"
        sleep.write_text("#!/usr/bin/env bash\nexit 0\n")
        for stub in (docker, sleep):
            stub.chmod(0o755)

    def test_report_verdict(self) -> None:
        environment = dict(self.environment, SCAN_DATABASE_CACHE=str(self.cache), GITHUB_ACTIONS="true")
        for file_name, digest_key in (
            ("db/trivy.db", "SCAN_DATABASE_SHA256"),
            ("java-db/trivy-java.db", "SCAN_JAVA_DATABASE_SHA256"),
        ):
            database = self.cache / file_name
            database.parent.mkdir(parents=True)
            database.write_bytes(b"fixture")
            digest = hashlib.sha256(database.read_bytes()).hexdigest()
            environment[digest_key] = hashlib.sha256(f"{digest}  ./{file_name}\n".encode()).hexdigest()
        finding = {"VulnerabilityID": "TEST-ADVISORY", "PkgName": "example-package", "Severity": "HIGH", "InstalledVersion": "1.2.0"}
        report = {"SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": self.image}
        for fixed, status, message in (("1.2.1", 1, environment["SCAN_BASE_REFERENCE"]), ("", 0, "Warning")):
            with self.subTest(fixed=fixed):
                self.summary.write_text("")
                unusual = dict(finding, PkgName="package,%0A:\r\nnext", InstalledVersion="2%3", FixedVersion=fixed)
                findings = [dict(finding, FixedVersion=fixed), unusual]
                results = [{"Target": "fixture", "Class": "os-pkgs", "Vulnerabilities": findings}]
                self.report.write_text(json.dumps(dict(report, Results=results)))
                result = self.run_scan(environment)
                self.assertEqual(result.returncode, status, result.stderr)
                annotations = [
                    unquote(line.removeprefix("::error::")) for line in result.stdout.splitlines() if line.startswith("::error::")
                ]
                self.assertEqual(len(annotations), 2 if fixed else 0)
                for annotation, item in zip(annotations, findings):
                    for field in ("PkgName", "InstalledVersion", "FixedVersion"):
                        self.assertIn(item[field], annotation)
                notice = self.summary.read_text()
                for value in (self.image, finding["PkgName"], finding["InstalledVersion"], fixed or "no fixed version", message):
                    self.assertIn(value, notice)
        for invalid in ("{", json.dumps(dict(report, Results=False)), json.dumps(dict(report, ArtifactName="wrong"))):
            with self.subTest(invalid=invalid):
                self.report.write_text(invalid)
                self.assertEqual(self.run_scan(environment).returncode, 2)

    def test_database_outage_retries_both_registries_and_fails_closed(self) -> None:
        cleanup = self.root / "rm"
        cleanup.write_text("#!/usr/bin/env bash\nexit 1\n")
        cleanup.chmod(0o755)
        environment = dict(self.environment, SCAN_DATABASE_CACHE=str(self.cache))
        result = self.run_scan(environment, "--download-databases")
        self.assertNotIn("::error::", result.stdout)
        annotations = self.run_scan(dict(environment, GITHUB_ACTIONS="true"), "--download-databases")
        self.assertEqual(annotations.returncode, 2)
        commands = [line for line in annotations.stdout.splitlines() if line.startswith("::error::")]
        self.assertEqual(len(commands), 1)
        self.assertIn("not a vulnerability finding", commands[0])
        hosts = [attempt.split("/")[0] for attempt in self.attempts.read_text().splitlines()]
        self.assertEqual(hosts, ["mirror.gcr.io", "ghcr.io"] * 4)
        self.assertEqual(result.returncode, 2, result.stderr)
        for phrase in (
            "could not run",
            "not a vulnerability finding",
            "Rerun the build",
        ):
            self.assertIn(phrase, result.stderr)

    @staticmethod
    def run_scan(environment: dict[str, str], *arguments: str) -> subprocess.CompletedProcess[str]:
        command = ["bash", str(Path(__file__).with_name("scan.sh")), *arguments]
        return subprocess.run(command, env=environment, text=True, capture_output=True, check=False)
