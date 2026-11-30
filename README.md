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
