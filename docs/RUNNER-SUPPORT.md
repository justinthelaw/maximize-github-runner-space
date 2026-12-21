# Runner support

This action supports ephemeral, standard GitHub-hosted runner images. It does not support self-hosted runners, GitHub-hosted larger runners, or arbitrary job containers. A larger runner using the same runner-image family can be indistinguishable at runtime, so it remains unsupported rather than a guaranteed rejection case.

## Supported runner families

| Environment class | Support | Important behavior |
| --- | --- | --- |
| Ubuntu x64 VM | Full and backward-compatible | Existing no-input `max`, component names, skips, and optional swap behavior remain supported. |
| Ubuntu arm64 VM | Full, capability-aware | Architecture-specific omissions are successful no-ops. |
| `ubuntu-slim` x64 container | Limited | Uses only available permissions and tools; swap, mounts, low-level kernel work, and Docker-daemon cleanup are unsupported. |
| Windows x64 VM | Full | Uses Windows-native package, service, path, and process handling. |
| Windows arm64 VM | Full, capability-aware | Components absent from the image are not errors. |
| macOS Intel VM | Full | Uses the Intel Homebrew layout and preserves the selected Xcode. |
| macOS arm64 VM | Full, capability-aware | Uses the Apple Silicon Homebrew layout and preserves the selected Xcode. |

- **Full support:** Absent components still report `not-found` or `unsupported`.
- **Label source:** GitHub's [public-runner](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#standard-github-hosted-runners-for-public-repositories) and [private-runner](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#standard-github-hosted-runners-for-private-repositories) tables list current resources and labels. Explicit labels select an OS family, not a frozen image; `-latest` can move.

### Compatibility sweep labels

<!-- compatibility-labels:start -->
- Linux: `ubuntu-slim`, `ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-26.04`,
  `ubuntu-22.04-arm`, `ubuntu-24.04-arm`, `ubuntu-26.04-arm`.
- Windows: `windows-2022`, `windows-2025`, `windows-2025-vs2026`,
  `windows-11-arm`, `windows-11-vs2026-arm`.
- macOS: `macos-15`, `macos-26`, `xcode-27`,
  `macos-15-intel`, `macos-26-intel`.
<!-- compatibility-labels:end -->

## Runtime image validation

The action does not authorize cleanup from workflow-overridable values such as `ImageOS`, `ImageVersion`, `HOME`, or a selected path. Before it initializes an adapter or package manager, it reads the fixed runner-images image-data record:

- Ubuntu: `/imagegeneration/imagedata.json`
- macOS: `/Users/runner/imagedata.json`
- Windows: `C:\imagedata.json`

- **VM:** Accept only one supported `Runner Image` identity whose label, numeric version, source branch, manifest path, OS, and architecture agree.
- **Container:** Accept only the runner-images `ubuntu:24.04` Docker identity used by `ubuntu-slim`.
- **Reject before mutation:** Missing, malformed, linked, oversized, duplicate, or mismatched records, plus all other job containers.
- **Trust limit:** This is compatibility evidence, not signed attestation. A prior privileged step can alter local state, and the check cannot prove a billing or size class.

## Platform constraints and destructive caveats

| Platform | What to preserve or expect |
| --- | --- |
| [`ubuntu-slim`](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#single-cpu-runners) | Unprivileged minimal container; no swap, mounts, or Docker-daemon cleanup; 15-minute job timeout. Missing inventory is expected. |
| Windows | `max` can remove PowerShell 7, the default shell. Protect `powershell`, use `custom`, or explicitly choose a remaining shell. Base-image Edge is preserved and reports unsupported; its separately installed WebDriver can be removed. The inbox Windows PowerShell Pester module is preserved without changing ownership or permissions. |
| macOS | Xcode cleanup preserves the Xcode selected by `xcode-select`. Homebrew checks the architecture-specific executable and preserves both prefixes and unknown workflow-installed packages. |
| Linux | [`swapfile-size`](CONFIGURATION.md#swapfile-size) works only on privileged VMs. Container Linux, macOS, and Windows requests fail before cleanup without changing swap. |

## Safety and result semantics

- The complete plan is validated before mutation. Targets come from runner context, package metadata, resolved executables, or bounded runner-image definitions. Protected roots and unsafe paths are rejected.
- Linux recursive removal refuses a mount point or mounted descendant.
- See [failure behavior](CONFIGURATION.md#failure-behavior) for fatal preflight and cleanup failures, transactional swap rollback, and best-effort operation results.

## Image drift and CI coverage

Runner images change independently of action releases. Pin an explicit runner label to reduce surprises, and use a full action commit SHA for an immutable action pin (see the [quick start](../README.md#quick-start) for the signed release pin).

- Track GitHub's [latest-image migration process](https://github.com/actions/runner-images#latest-migration-process), [support policy](https://github.com/actions/runner-images#support-policy), and [available images](https://github.com/actions/runner-images#available-images).
- Treat absent components as normal image variation and re-measure reclaimed space after image changes.
- Keep per-component safety and behavior in fast tests instead of testing every component against every image.

| When | Coverage |
| --- | --- |
| PR | Deterministic quality checks, Ubuntu swap and skip coverage, and representative destructive smoke tests. Smoke jobs assert numeric output contracts and zero failed operations. Windows also verifies Visual Studio inventory and eligible standalone SDK registration without mutation. |
| Scheduled or manual | Exact 17-label bounded compatibility matrix for native adapters. Scheduled runs never execute default `max`. |
| Manual only | Seven-class default-max matrix with no inputs on fresh runners: `ubuntu-latest`, `ubuntu-24.04-arm`, `ubuntu-slim`, `windows-latest`, `windows-11-arm`, `macos-latest`, and `macos-15-intel`. The generated-dist job must pass first. Each job checks that an installed AzCopy is removed and the byte outputs agree. |

See the [release gate](CONTRIBUTING.md#release-gate) for prerequisites.
