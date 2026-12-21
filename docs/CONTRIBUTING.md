# Contributing

Follow the [repository map](../AGENTS.md#repository-map) from action metadata to
the planner, platform adapters, and tests. Use the [configuration reference](CONFIGURATION.md)
for inputs and behavior, and [runner support](RUNNER-SUPPORT.md#image-drift-and-ci-coverage)
to decide whether a change needs a real runner check. Report suspected
vulnerabilities privately using the [security policy](SECURITY.md).

## Prerequisites

Development requires Node.js 22 or newer, npm, and pre-commit. Create a branch
from `main`. Install dependencies using the first command under [Required validation](#required-validation),
then install the hooks:

```bash
pre-commit install --hook-type pre-commit --hook-type pre-push
```

- Keep `@types/node` on the Node.js 22 line to check the minimum supported development runtime.
- The published action uses Node.js 24. Review a runtime-floor change separately before allowing Dependabot to upgrade Node types across majors.

## Cleanup changes

Start with the [destructive-change rules](../AGENTS.md#destructive-change-rules).
Update the deterministic tests and a representative runner check for behavior
changes. Rebuild `dist/` if the action bundle changes.

## Required validation

Run before pushing:

```bash
npm ci --ignore-scripts
npm test
npm run format:check
npm run check-dist
pre-commit run --all-files --hook-stage pre-push
```

## Pull request expectations

- Use a conventional-style commit where practical.
- Describe the change and any runner or toolchain risk.
- Include validation results and update docs for public behavior changes.
- Follow the [PR validation standard](../AGENTS.md#pr-validation).

## Release gate

A release is a separate maintainer action. Use evidence from the exact, signed
commit the version tag will point to.

1. Confirm the PR passed CI and Codex review, then confirm Test and Lint on the
   signed squash commit on `main`.
2. Open [Runner compatibility sweep](https://github.com/justinthelaw/maximize-github-runner-space/actions/workflows/compatibility.yml).
   Select **Run workflow**, choose `main`, enter the full SHA in
   `release_candidate`, and start the run. The job checks that GitHub
   recognizes the candidate signature and the checkout matches it.
3. Confirm the entire run passed: generated bundle, the 17 exact labels, and
   all seven no-input default-max jobs. The run summary must show the matching
   SHA under **Release candidate**. A green dispatch with an empty
   `release_candidate` does not verify a signed candidate, and scheduled runs
   omit default max.
4. Add the exact SHA and successful workflow URL to the release notes. If the
   candidate changes, run the checks again before publishing.
