from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class RefreshTests(unittest.TestCase):
    def test_retains_current_and_previous_distinct_versions(self) -> None:
        fresh_db, db, java, old_db, old_java = (
            f"sha256:{letter * 64}" for letter in "abcde"
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            docker = root / "docker"
            docker.write_text(
                """#!/usr/bin/env bash
case "$1" in
  login|logout|buildx)
    if [[ "${1:-} ${2:-} ${3:-}" == "buildx imagetools inspect" ]]; then
      if [[ "$4" == *java-db* ]]; then printf '%s\\n' "$TEST_JAVA"; else printf '%s\\n' "$TEST_FRESH_DB"; fi
    fi ;;
  *) exit 1 ;;
esac
"""
            )
            gh = root / "gh"
            gh.write_text(
                """#!/usr/bin/env bash
if [[ "$2" == --paginate ]]; then
  cat "$TEST_VERSIONS"
elif [[ "$2" == --method && "$3" == DELETE ]]; then
  printf '%s\\n' "${@: -1}" >> "$TEST_REMOVED"
else
  case "${@: -1}" in
    */runs[?]*) printf '%s\\n' "$TEST_RUNS" ;;
    */git/ref/heads/main) printf '{"object":{"sha":"%s"}}\\n' "$TEST_MAIN" ;;
    */runs/1/attempts/1/jobs) printf '%s\\n' "$TEST_JOBS" ;;
    *) exit 1 ;;
  esac
fi
"""
            )
            sleep = root / "sleep"
            sleep.write_text("#!/usr/bin/env bash\nexit 0\n")
            for command in (docker, gh, sleep):
                command.chmod(0o755)
            versions = root / "versions.json"
            removed = root / "removed"
            output = root / "output"
            environment = {
                "PATH": f"{root}:{os.environ['PATH']}",
                "GH_TOKEN": "test-token",
                "GITHUB_ACTOR": "test-actor",
                "GITHUB_REPOSITORY_OWNER": "cbusillo",
                "GITHUB_OUTPUT": str(output),
                "TEST_FRESH_DB": fresh_db,
                "TEST_JAVA": java,
                "TEST_MAIN": "a" * 40,
                "TEST_RUNS": json.dumps(
                    {
                        "workflow_runs": [
                            {
                                "id": 1,
                                "run_attempt": 1,
                                "head_branch": "main",
                                "head_repository": {"full_name": "cbusillo/.github"},
                                "head_sha": "a" * 40,
                                "conclusion": "success",
                                "event": "schedule",
                            }
                        ]
                    }
                ),
                "TEST_VERSIONS": str(versions),
                "TEST_REMOVED": str(removed),
                "TEST_JOBS": json.dumps(
                    {
                        "jobs": [
                            {
                                "name": "Record cache digests",
                                "conclusion": "success",
                                "steps": [
                                    {
                                        "name": f"Trivy cache db {db} {old_db}",
                                        "conclusion": "success",
                                    },
                                    {
                                        "name": f"Trivy cache java-db {java} {old_java}",
                                        "conclusion": "success",
                                    },
                                ],
                            }
                        ]
                    }
                ),
            }
            repo = Path(__file__).resolve().parents[2]
            published_versions = [
                {"id": number, "name": digest}
                for number, digest in enumerate(
                    (old_db, old_java, db, java, fresh_db), 1
                )
            ]
            for listed, has_complete_inventory in (
                (published_versions[:-1], False),
                (published_versions, True),
            ):
                with self.subTest(has_complete_inventory=has_complete_inventory):
                    versions.write_text(json.dumps([listed]))
                    result = subprocess.run(
                        ["bash", ".github/scripts/refresh-trivy-cache.sh"],
                        cwd=repo,
                        env=environment,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if not has_complete_inventory:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertFalse(removed.exists())
                        self.assertFalse(output.exists())
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(removed.exists())
                    prune = subprocess.run(
                        [
                            "bash",
                            ".github/scripts/refresh-trivy-cache.sh",
                            "--prune",
                            fresh_db,
                            java,
                            db,
                            old_java,
                        ],
                        cwd=repo,
                        env=environment,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(prune.returncode, 0, prune.stderr)
                    package = subprocess.check_output(
                        ["bash", "actions/scan-image/scan.sh", "--cache-repository"],
                        cwd=repo,
                        text=True,
                    ).strip()
                    self.assertEqual(
                        removed.read_text().splitlines(),
                        [
                            f"/users/cbusillo/packages/container/{package.rsplit('/', 1)[1]}/versions/1"
                        ],
                    )
                    self.assertEqual(
                        dict(
                            line.split("=", 1)
                            for line in output.read_text().splitlines()
                        ),
                        {
                            "db": fresh_db,
                            "java-db": java,
                            "previous-db": db,
                            "previous-java-db": old_java,
                        },
                    )
