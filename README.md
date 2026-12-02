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

For a Client-visible update, apply Renovate's `stop-updating` label before
replacing the generated `## Client test notes`. Verify the label, the notes,
and the exact PR head before requesting Client review. Keep the label through
landing so scheduled Renovate runs leave the reviewed head and description in place.

To deliberately refresh a held PR, coordinate with the product seat through
its normal waiting handoff. A PR rebase/retry or Dependency Dashboard request
can override the label. Once the refresh completes, restore the hold and the
notes for the current head, then follow the product's normal Client review path.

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
with `docker/login-action` on Linux so Trivy can read the Docker auth file.
For a multi-platform image, call the action once for each platform manifest
digest. Keep the `# main` annotation so Renovate can update the commit pin.

The action logs fixable high and critical findings and fails on any of them.
It uses a digest-pinned Trivy image and logs the hashes of both advisory
databases. It resolves both database downloads to OCI digests before scanning.
Callers can reuse the databases resolved earlier in the run by supplying
`database-cache`, `database-sha256`, and `java-database-sha256`. The scan
mounts both databases read-only and skips database updates. Use `report-path`
to keep the JSON evidence.
