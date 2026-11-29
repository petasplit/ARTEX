# Mission checkpoint and long-run evidence retention

## Preserved executable

This checkpoint includes the source upgrades through `82ec26de150d4df3940448fb0b6c7c1f827fecdd`: the architecture-wide fixes, OTP delivery checks, and durable mission requirements. The history changes described below are later source work and are not in this executable.

| Property | Value |
|---|---|
| Filename | `ARTEX-checkpoint-20261129-82ec26de-windows-amd64.exe` |
| Size | 499,474,944 bytes |
| SHA-256 | `335fbeff6f06a65e1bf94ef11bc178e70f6b7975c766be912a460c442ff76164` |
| Embedded runtime SHA-256 | `102edb9cad04dddcaca50f96420b36e248b31a626de4a47afef09fa151cb46f4` |
| Frozen source | 1,343 files checked against Git blob hashes |
| Runtime | 1,660 files, including the matching browser and OTP code |
| Frontend | Existing validated production export reused after all frontend source files were verified unchanged |

The actual payload passed ZIP integrity checks, extraction, required runtime-file checks, executable-manifest hashes and full comparison against the embedded archive. The executable's payload bytes match the verified archive digest. Windows amd64 compilation and PE format checks passed. Native Windows startup and bundled Python/Chromium execution were not performed in this Linux workspace. PostgreSQL and a configured model remain required.

The executable, checksum, manifest and notes are saved separately. No previous checkpoint was overwritten.

## Problem found in the review

The assessment observer previously returned without recording anything once either its input map or successful-result map reached 1,000 entries. That made long assessments stop accumulating new controller evidence even though tools continued running. Failed calls could also fill the input map permanently. Increasing the limit alone would retain the same failure mode and increase checkpoint size.

## Source changes

`agent/assessment_history.go` introduces bounded history maintenance used by the controller's normal observation path.

- A recent history retains up to 1,000 records across input/result metadata. Failed calls can rotate too; inputs without successful results no longer permanently occupy every slot.
- Evidence referenced by coverage, hypotheses, specialist records or findings is protected. Every finding's evidence, negative control and recheck references are protected together. In-flight calls are also protected.
- When a new call needs room, the oldest unreferenced completed record is removed. Its input/output fingerprints, lookup entry and marker-match entries are removed together. The stored finding/coverage records remain unchanged.
- A compact SHA-256 set remembers seen call IDs even after record eviction. An evicted ID cannot be replayed as a new call and rescored against a later hypothesis, including after a restart. This stores ID hashes, not tool arguments, responses, OTPs or credentials.
- The seen-ID set has an explicit 20,000-ID limit per assessment scope. It is separate from the 1,000 retained records. Reaching that limit or filling all retained slots with protected records increments the dropped-event count and reopens the assessment.
- A dropped-event gap is visible in `snapshot.history`, in the assessment gaps and in the recovery queue under `category=history`. The assessment can finish only as partial while this gap exists. A new scoped assessment/session is needed for continued capture after reviewing capacity; existing checkpoints should be preserved.
- The existing 8 MiB checkpoint bound is retained. Before rejecting an oversized checkpoint, saving may trim additional unreferenced history. It never evicts protected references to make a save fit. A checkpoint that cannot fit its protected data fails explicitly.
- Legacy checkpoints reconstruct a deterministic history order from retained inputs/results and seed the seen-ID set. Where earlier metadata contains no input ordering, remaining inputs use a deterministic ID order. Earlier tool provenance remains available.
- Failed saves restore the pre-mutation state, including any evictions, admission changes and ID hashes. Changing assessment scope clears its history metadata and counters together with other scope-specific state.
- If observing a tool event fails to save, the current controller instance records a persistence failure outside the rolled-back plan. The run cannot receive completion credit and the recovery queue exposes the failure. This flag is current-run state: it does not pretend to persist into a storage location whose write failed. Restart review must use the last durable checkpoint and run logs.

Evidence lookup now prioritizes references belonging to the requested hypothesis, coverage item or specialist key, including a finding's controls and recheck, before listing recent calls. This makes protected older evidence accessible even when it is no longer among the latest 24 records. Lookup entries show whether the record is pinned.

### Snapshot metrics

`assessment_control snapshot` exposes:

| Field | Meaning |
|---|---|
| `history.retained` | Number of retained history records |
| `history.retained_limit` | Current retained-record ceiling: 1,000 |
| `history.seen_ids` | Number of remembered call-ID hashes |
| `history.seen_id_limit` | Current seen-ID ceiling: 20,000 |
| `history.evicted_unreferenced` | Number of records rotated without protected references |
| `history.dropped_events` | Events that could not be admitted because capacity was unavailable |
| `history.pinned` | Number of referenced or in-flight tool IDs |

For an existing finding, use `{"action":"evidence","key":"<hypothesis-key>"}` to recover its older protected references. History counters describe controller metadata, not network request counts or vulnerability verification.

## Validation

The repository Go suite passed. After the final evidence-lookup change, the full agent suite, focused assessment race tests, `go vet ./agent` and `git diff --check` passed.

New regression cases cover:

- Recording new results after a full recent-history window.
- Preserving evidence, negative control and recheck references for existing findings.
- Looking up protected references older than the latest result page.
- Rejecting replay of evicted IDs under a changed hypothesis and after restart.
- Preserving in-flight calls during rotation.
- Rolling back eviction and ID-admission changes when checkpoint writes fail.
- Explicit capacity gaps and partial outcomes when every record is protected.
- Recovery of capacity previously occupied by failed calls.
- Seen-ID capacity limits, legacy metadata migration and scope resets.
- Blocking current-run completion after an observation persistence error while preserving the last saved checkpoint.

PostgreSQL-dependent tests can skip when no database is configured; no live database integration run or model-inference benchmark is claimed. The checkpoint's archive tests exercise actual payload bytes on Linux, not native Windows execution.

## Limits and next work

This is bounded controller metadata retention. It is not a tamper-proof audit log, an archive of raw response bodies, or a replacement for ARTEX's traffic evidence store. Unreferenced old records and their marker checks can rotate; any result needed for a finding should be attached to its assessment record promptly. Delayed out-of-order events with no observed start cannot establish marker-based proof. Write failures still require attention to the underlying storage error.

The [22-area system review](2026-11-29-system-review.md) and [mission milestone review](2026-11-29-mission-requirements.md) remain the full cross-system backlog. This milestone advances the recovery/persistence and memory-retention items. Cross-process checkpoint ownership, task/solo mission adapters, challenge discovery/mailbox integration, session renewal, causal/traffic proof validators, actual model benchmarks, PostgreSQL integration and Windows runtime validation remain open.

The final upgraded executable remains deferred. These history changes are committed only as source in this milestone.
