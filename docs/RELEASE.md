# Releasing Runner Space

A release is a separate maintainer action. Use evidence from the exact, signed
commit the version tag will point to.

## Verify the candidate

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

## Publish

- If the candidate changes, repeat verification before publishing.
- Publish the version tag and release for the verified commit. Include the
  exact SHA and successful workflow URL in the release notes.
- Confirm the published tag resolves to that SHA.
