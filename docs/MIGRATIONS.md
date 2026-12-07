# Migrations

Use these notes when moving between action releases. See the [configuration reference](CONFIGURATION.md) for the current input catalog.

## v0.12.2 to v0.12.3

`v0.12.3` introduces no new inputs or workflow syntax; profiles, component IDs, defaults, outputs, and runner classes keep their names and selection syntax. Targeted behavior changes include rejecting mounts and adjusting shared Gradle ownership.

| Area | Change | Upgrade action |
| --- | --- | --- |
| Linux mounts | Recursive cleanup fails closed instead of recursively deleting across the mount. | Unmount first or preserve the affected component. |
| Linux swap | Replacement does stronger rollback checks. | No input change. |
| Java | Skipping `maven` under `max` implicitly preserves Java. | No input change. |
| Android and Gradle | On macOS, Android owns the SDK/NDK and `.android`. Android-only cleanup now preserves `.gradle`; Gradle cleanup removes it on Linux and macOS. | Review `remove-gradle` before upgrading: leave it disabled in `custom` or use `skip-components` for Android or Gradle under `max`. |
| macOS safety | Cleanup revalidates targets at mutation time and uses a validated selected-Xcode snapshot. | No input change. |
| Azure CLI | Cleanup also owns the Azure DevOps extension. | Preserve Azure CLI if the extension is needed. |
| Windows cleanup | Docker includes current runner-image helper paths; SDK removal includes Visual Studio-owned components and eligible standalone bundles from strict registry metadata, including current version-suffixed names. | Preserve any Docker or SDK components required by later steps. |

- Release validation separates the bounded 18-label sweep from the manual seven-class default-`max` matrix on fresh runners.
- The matrix depends on the generated distribution job and checks numeric outputs and zero failed operations.

## v0.11.x to v0.12.0

`v0.12.0` introduced cross-platform support and the three OS-specific inputs: `remove-xcode`, `remove-visual-studio`, and `remove-windows-sdk`.

- **Existing Ubuntu workflows:** Historical inputs stay optional with their existing names and defaults. Omitting `with:` selects `max`; `custom` requires exact `"true"` values; omitted `swapfile-size` leaves swap alone.
- **New macOS or Windows workflows:** Start with `custom` and enable only measured disposable components. Under `max`, use `skip-components` to protect needed tools; macOS can remove unselected Xcodes, and Windows can remove eligible Visual Studio/SDK payloads and PowerShell 7.
- **Linux Homebrew:** Cleanup preserves the prefix and workflow-installed packages, so it may reclaim less space than older releases.
- **Runner validation:** Self-hosted runners, arbitrary job containers, and unrecognized runner-image identities fail before cleanup. Review [runner support](RUNNER-SUPPORT.md).

## v0.8.x to v0.9.0

Invalid `cleanup-profile` values and unknown `skip-components` entries now fail before cleanup begins. Correct misspelled or obsolete values instead of relying on them being ignored.

## v0.7.x to v0.8.0

Swapfile management became explicitly opt-in through `swapfile-size`:

- Replace `remove-swapfile: "true"` with `swapfile-size: 0`.
- Remove `swapfile` from `skip-components`; omitting `swapfile-size` now leaves runner swap unchanged.
- To resize swap, set a positive value such as `2G`.

## v0.6.x to v0.7.0

The default `cleanup-profile: max` began removing a wider set of preinstalled tools: cloud and Kubernetes CLIs, container tooling, build tools, package managers, browsers, toolcache subsets, databases, and services.

- Add tools needed by later steps to `skip-components` or switch to `custom` and select only intentional removals.
- Skipping a browser child (`chrome`, `chromium`, `edge`, `firefox`, `webdrivers`, `selenium`) disables the broad `browsers` operation.
- Skipping a toolcache child (`cached-go`, `cached-node`, `cached-python`, `cached-pypy`, `cached-ruby`) disables broad `cached-tools` cleanup.
- `remove-docker-engine` became part of `max`; preserve `docker-engine` when later steps use Docker.
