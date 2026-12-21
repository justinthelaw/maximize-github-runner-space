# Maximize GitHub Runner Space

Reclaim disk space on standard GitHub-hosted Linux, macOS, and Windows runners
before a large build. Platform and architecture are detected automatically.

> [!WARNING]
> This action is intentionally destructive. It removes preinstalled tools,
> SDKs, services, and caches that later workflow steps might need. Run it near
> the start of a job and explicitly retain every component your workflow uses.

## Quick start

Start with `custom` on a new workflow. Opt in only to components you have measured as disposable.

- Use a full commit SHA for an immutable pin. The examples pin the signed [v0.12.5 release][release].
- Quote `remove-*` values: `custom` selects a component only when its input is exactly the string `"true"`.
- Omitting `with:` selects the destructive default `max` profile.

### Custom profile

```yaml
jobs:
  build:
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest, windows-latest]
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Free runner space
        id: cleanup
        uses: justinthelaw/maximize-github-runner-space@1405e66dd76b2abd1af227ecae08ffcea76a934d # v0.12.5
        with:
          cleanup-profile: custom
          remove-codeql: "true"
          remove-cached-go: "true"
      - run: echo "Reclaimed ${{ steps.cleanup.outputs.reclaimed-bytes }} bytes"
```

### Max profile

Protect every required component and opt into swap separately.

```yaml
- uses: justinthelaw/maximize-github-runner-space@1405e66dd76b2abd1af227ecae08ffcea76a934d # v0.12.5
  with:
    skip-components: java,browsers,docker-engine,docker-images
    # Optional: privileged Linux VM only; omit on macOS, Windows, or containers.
    swapfile-size: 2GiB
```

## Profiles at a glance

| Setting | Behavior |
| --- | --- |
| `max` (default) | Removes all components applicable to the runner unless listed in `skip-components`. |
| `custom` | Removes only components whose `remove-*` input equals `"true"`; ignores `skip-components`. |
| `swapfile-size` | Separate opt-in for privileged Linux VMs; omit to leave swap unchanged. |

- Protect PowerShell 7 on Windows, unselected Xcodes on macOS, and any required Docker data or build tools on Linux and Windows.
- On Linux and macOS, Gradle cleanup owns the shared `~/.gradle` user state. Under `max`, skipping either Android or Gradle preserves it.
- Check [component ownership and skip precedence](docs/CONFIGURATION.md#profile-and-skip-semantics) before protecting shared toolchains or grouped components.

## Runner support

Use ephemeral, standard GitHub-hosted runners. See the [support matrix](docs/RUNNER-SUPPORT.md) for exact labels and platform caveats.

- **Supported:** Ubuntu, Windows, and macOS standard runner images, including supported x64 and arm64 families.
- **Limited:** `ubuntu-slim` uses capability-aware cleanup without swap, mounts, or a Docker daemon.
- **Not supported:** Self-hosted runners, larger runners, and arbitrary job containers.
- **Before cleanup:** The action validates fixed runner-image metadata. Absent components report a no-op or unsupported result.

## Outputs

| Output | Meaning |
| --- | --- |
| `available-bytes-before` | Available bytes on the runner system volume before cleanup. |
| `available-bytes-after` | Available bytes on the runner system volume after cleanup. |
| `reclaimed-bytes` | Net additional available bytes after cleanup. |
| `failed-operations` | Number of best-effort cleanup operations that failed. |
| `platform` | Detected platform: `linux`, `macos`, or `windows`. |
| `architecture` | Detected architecture: `x64` or `arm64`. |

## Documentation

- [Configuration reference](docs/CONFIGURATION.md): all inputs, component
  applicability, precedence, swap behavior, outputs, and failure semantics.
- [Runner support](docs/RUNNER-SUPPORT.md): supported labels, runtime image
  validation, platform constraints, and CI coverage.
- [Migration notes](docs/MIGRATIONS.md): actionable upgrade guidance.
- [Contributing](docs/CONTRIBUTING.md): local development and change guidance.
- [Releasing](docs/RELEASE.md): maintainer checklist for verifying and publishing a version.
- [Security policy](docs/SECURITY.md): vulnerability reporting and disclosure.
- [Support](docs/SUPPORT.md): help and issue-routing guidance.
- [License](LICENSE): project license terms.

[release]: https://github.com/justinthelaw/maximize-github-runner-space/releases/tag/v0.12.5
