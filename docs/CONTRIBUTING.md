# Contributing

See [AGENTS](../AGENTS.md) for the repository map and [configuration](CONFIGURATION.md) for action behavior.

## Prerequisites

Development requires Node.js 22 or newer, npm, and pre-commit. Create a branch
from `main`, install locked dependencies, then install the hooks:

```bash
pre-commit install --hook-type pre-commit --hook-type pre-push
```

- Keep `@types/node` on the Node.js 22 line to check the minimum supported development runtime.
- The published action uses Node.js 24. Review a runtime-floor change separately before allowing Dependabot to upgrade Node types across majors.

## Safety rules

- Keep destructive targets bounded by runner context, package metadata, or
  pinned runner-image definitions; never infer broad paths or home identities.
- Preserve filesystem-root, home, workspace, action, runtime, and unsafe-link
  boundaries. Stop services before deleting live data.
- Update deterministic tests and representative smoke coverage when cleanup
  behavior changes. Test grouped-component and `max`/`skip-components`
  interactions directly.
- Keep `action.yml`, public documentation, support labels, compatibility
  workflow coverage, and the runtime image-data registry aligned. Rebuild
  `dist/` when source changes it.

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

- Require green PR CI and completed automated review from Codex.
- Manually dispatch the seven-class, no-input default-`max` matrix. Its `generated-dist` dependency verifies that the jobs use the committed bundle on fresh runners.
- Run the 18-label bounded compatibility sweep. Scheduled runs never use default `max`.
- Require numeric outputs and zero failed operations from every destructive smoke job.
