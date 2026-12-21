# CI and dependency maintenance

- Keep the required job names stable. Keep PR and merge-queue coverage aligned
  with pushes to main, and cancel superseded runs.
- Keep planner, path, and adapter-shape tests in Linux Quality. Exercise the
  seven standard runner classes once per PR; do not multiply every component
  across every OS. Use the scheduled/manual sweep for exact image labels and
  previews and the manual-only sweep for default max.
- Keep jobs time-bounded and limit matrix parallelism. Do not weaken safety,
  artifact, or compatibility assertions to make a PR green.
- Use read-only repository permissions unless a job needs more. Pin external
  actions and hooks to full SHAs with recognizable release comments; keep
  weekly Dependabot groups by ecosystem and review the changes together.
- For a release, follow the [signed-candidate gate](../docs/CONTRIBUTING.md#release-gate).
