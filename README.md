# .github

Shared issue templates for repositories that do not have their own set.
Repositories with local issue templates keep their local choices.

This repository also provides the [default security policy](SECURITY.md) and
[pull request template](.github/pull_request_template.md). GitHub uses each
default when the repository has no local equivalent.

Run `ruby .github/scripts/lint_issue_templates.rb` to check YAML syntax and
required Markdown template fields. The Issue templates workflow runs this
check on pull requests, the default branch and merge-train candidates.

The [shared Renovate preset](renovate/default.json) keeps dependency updates
consistent across the Director's repositories. Extend
`github>cbusillo/.github//renovate/default` from the repository's Renovate config.

### Client review on Renovate pull requests

The `stop-updating` label holds the entire PR, including grouped dependencies.
If the PR needs an update or becomes conflicted during Client review, use the
[waiting handoff](https://github.com/cbusillo/launchplane/blob/main/docs/merge-train-policy.md#ready-handoffs)
to pause landing. Renovate rebuilds the branch and description on a rebase,
so preserve any agent commits before ticking that PR's rebase/retry checkbox.
Leave the label applied and use the per-PR checkbox to refresh only that PR.
Dependency Dashboard requests, including bulk requests, can also bypass the
hold. Review the refreshed diff, restore any intended changes and test notes,
and follow the PR's Renovate review instructions.

## Python package releases

Call [the reusable PyPI release workflow](.github/workflows/pypi-release.yml)
from the package repository's `publish.yml` at a full commit SHA. The caller
supplies the PyPI name, the CI workflow filename and the optional manual
version. The shared workflow checks the lockfile, compares the installed
contents with the latest PyPI wheel and calculates the version. A deliberate
higher version in `pyproject.toml` takes effect when installed contents change.
Public API comparison covers top-level packages with an `__init__.py`.

Pull requests report the release decision. A successful push CI run on
`main` can produce the release distributions. Keep the upload job in the
package repository's top-level `publish.yml` with `environment: pypi` and
`id-token: write`. PyPI binds its trusted publisher to that filename and
environment.

Run `uv run --no-project --python 3.14 --with griffe --with packaging --with pytest python -m pytest tests`
to verify the shared decision logic.

## Container image publishing

Use the [image scan action](actions/scan-image/action.yml) in the publishing
job after resolving the image's registry digest, before uploading the
release manifest or promoting any tags. A composite action fits here because
it runs in the caller's job with the same registry login.

```yaml
- uses: cbusillo/.github/actions/scan-image@<full-commit-sha> # main
  with:
    image: ${{ steps.result.outputs.image }}
```

Supply the exact `registry/repository@sha256:...` reference. The runner needs
Docker with Buildx, Bash and jq. For a private image, log in to its registry
on Linux so Trivy can read the Docker auth file. The scanner checks every
runnable platform in an image index. Supply a single platform digest when
saving a report with `report-path`.

The scanner fails on fixable high and critical findings and summarizes
unfixed high and critical findings as warnings. It uses a digest-pinned
Trivy image and logs the hashes of both advisory databases. Callers can
reuse databases resolved earlier in the run by supplying `database-cache`,
`database-sha256`, and `java-database-sha256`. The saved fixable-only report
also includes low and medium findings.

The script is also the entry point for Devkit's publisher. It retries both
upstream registries, then reads the shared fallback by the exact digests
recorded by the last successful default-branch cache workflow. Product jobs
read the public cache without a registry login. The build summary gives the
age of each cached database used.

The [daily refresh workflow](.github/workflows/trivy-database-cache.yml)
copies the public Trivy OCI artifacts to the shared cache and retains the
current and previous distinct digest for each database. Its repository token
writes the cache. An anonymous registry check opens both databases before recording their
digests. The scanner verifies the receipt's commit is on the protected main
branch. Fallback uses the recorded current digest, then the previous digest
if needed. A cleanup failure does not discard a verified receipt.

Run the first refresh manually from main. GHCR creates the package privately,
so anonymous verification waits for the package to be public. After the first copy,
the package owner uses [Package Settings](https://github.com/users/cbusillo/packages/container/trivy-database-cache/settings)
to change visibility to Public. Re-run the refresh on main to verify anonymous
reads. The package contains only public upstream database artifacts.
