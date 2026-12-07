## Summary

Describe what changed and why.

## Validation and review

- [ ] `npm ci --ignore-scripts && npm test && npm run format:check && npm run check-dist`
- [ ] `pre-commit run --all-files --hook-stage pre-push`
- [ ] Representative runner smoke tests remain accurate
- [ ] Required CI passed on the latest commit
- [ ] Codex Code Review completed with no unresolved P0/P1 findings
- [ ] README and docs updated for behavior changes

## Checklist

- [ ] Scope is focused and reviewable
- [ ] Destructive behavior impact reviewed
- [ ] Platform and architecture applicability reviewed against runner-images
- [ ] Group/skip overlap behavior reviewed
- [ ] Security impact considered
