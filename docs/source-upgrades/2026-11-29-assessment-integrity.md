# ARTEX source milestone: assessment integrity and recovery

This source milestone includes the accumulated assessment controller improvements since commit `bff2328f26808613caa36971e2949dad456bd5f2`. No Windows executable was built or replaced.

## Behavior

- Negative controls require a recorded negative signal. Missing, failed, empty, or oversized tool output cannot be treated as proof that a marker was absent.
- Tool-start observations capture the current hypothesis revision. A call started before registration cannot be credited after registration, and duplicate events cannot be rescored against a later hypothesis.
- Changing a marker or expected behavior invalidates prior signals and finding records. A finding must reference its hypothesis's evidence and separate evidence/control/recheck calls. Control input fingerprints must differ from both positive calls.
- Rejected commands and failed checkpoint writes restore the previous in-memory state. New assessment work reopens completed assessments. Completion rechecks evidence validity.
- `resume` adds filtered, paginated access to the recovery queue. Stale coverage and specialist evidence appear as actionable recovery items, including during a running session.
- Specialist evidence is linked to the exact current browser input digest. Repeated evidence checks within one queue/gap calculation reuse a local cache; no cache survives the request.

## Migration

The checkpoint retains schema 1 and adds signal version 2. Older marker signals cannot establish tool-start ordering or output completeness, so their signal credit and invalid finding records are removed on load. Coverage, hypotheses, and tool provenance remain available. Fresh calls are required before affected hypotheses can regain finding credit.

## Validation

Executed in the Linux development environment with Go 1.26.11:

```
go test ./agent -count=1
go test -race ./agent -run 'TestAssessment' -count=1
git diff --check
```

All passed. Regression cases cover pre-registration controls, empty and oversized outputs, missing call events, calls started before registration, duplicate results, changed hypotheses, mismatched controls, legacy signal migration, failed command/save rollback, reopening completed work, live stale dependencies, and recovery pagination beyond 100 entries.

These tests validate workflow consistency. Literal marker matching applies to tool output text, which can contain request echoes; it does not establish vulnerability impact or independent semantic verification. Input fingerprints compare tool arguments, not normalized HTTP requests. The existing traffic-backed reporting workflow is still required. Windows runtime and live provider behavior were not exercised in this milestone.

## Source preservation

The milestone is preserved on `source/assessment-integrity-20261129`, based on the existing development branch. The repository's push build filters target `main` and `feature/adaptive-lab-windows-build`, while releases use version tags. This source branch is created without a pull request, release tag, or workflow dispatch, so it does not request a Windows build.
