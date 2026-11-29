# Browser assessment checkpoint ownership

Source continuation from `615c03bf8a4a7afe571d33cf633d213e08167779` on `source/assessment-integrity-20261129`. No executable is built for this milestone.

## Failure mode and change

Two browser runner processes could use the same assessment output directory. Both could read an incomplete checkpoint, each spend the remaining request budget, and then overwrite the other's snapshot and progress. Atomic replacement alone made each file parseable but did not provide exclusive ownership of the run.

The runner now holds a nonblocking operating-system file lock in the output directory from before reading the checkpoint until after writing the final assessment report. Another participating process receives `browser_run_already_active` and cannot start that intent. The lock file remains after release to preserve its inode identity; it contains no account or route data. The lock is released when the run returns or raises, so a crashed process can be resumed. On Windows it uses `msvcrt.locking`; on POSIX it uses `flock`. This is an intra-host local-filesystem coordination contract, not a distributed lease for network filesystems.

The CLI previously rewrote its final report after `run()` returned and released ownership. It now relies on the report written inside the locked run, eliminating that second write window. Runner calls without a checkpoint path remain standalone and do not acquire a directory lock.

Checkpoint ingestion now opens the file with no-follow semantics where supported, validates the opened descriptor is a regular single-link file, and caps the actual read to 2 MiB. Malformed `request_budget` or nonboolean route protection metadata is rejected as unusable inventory rather than crashing or silently changing route classification. On platforms without `O_NOFOLLOW`, checks still reject an observed path symlink; protection against a hostile actor replacing filesystem entries concurrently requires an OS-specific handle-based path policy and is not established here.

Browser context setup now closes a newly created context if HTTP routing, WebSocket routing, page creation or timeout setup fails. The earlier role-level cleanup only covered failures after `_fresh_context` returned.

## Checks and limits

The browser-engine suite passed 99 tests, including a second process failing to enter the same output directory, lock release after exceptions, symlink lock rejection, malformed checkpoint rejection, and failed-context cleanup. `git diff --check` passed. The Playwright end-to-end suite was attempted but could not launch Chromium in this environment because the Linux headless-shell binary is absent; no live browser result is claimed from that attempt. The Windows locking branch and packaged-runtime startup still require testing on Windows before release.

This advances the recovery and session lifecycle items in the [system review](2026-11-29-system-review.md). Pending work includes a server-issued intent generation/ownership token across solo/task handoff, durable request accounting across unrelated tools, Windows and PostgreSQL integration runs, capture-linked route attestations, and model/provider benchmarks. The 22-area review remains the broader source backlog; its coverage is an architecture review, not a claim that every execution path has been exhaustively tested.
