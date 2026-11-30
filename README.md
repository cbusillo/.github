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
