# Checkpoint executable and next source milestone

## Preserved checkpoint

The completed upgrades through `a9879eae709c91ff947dbc73223362ed0b61312f` were frozen before further source changes.

| Item | Value |
|---|---|
| Executable | `ARTEX-checkpoint-20261129-a9879eae-windows-amd64.exe` |
| Version | `checkpoint-20261129-a9879eae` |
| Platform | Windows amd64, Go 1.26.11, CGO disabled |
| Size | 499,443,712 bytes |
| SHA-256 | `dde21cf6b2abeb419b6c1f9c01d44c6bdf102b029d5b51e487e70ecc126d0d4e` |
| Embedded runtime SHA-256 | `439fd2c04adcc3d790415addc889136274811f5df27453eaff201a0f95542e1d` |
| Source comparison | 1,336 source files matched the saved commit; checkout CRLF in `start.bat` normalized to the matching Git blob |
| Frontend | Fresh production static export, 33 routes |
| Payload | 1,657 archive files; refreshed skills from the frozen source |

The exact archive extracted successfully and passed ARTEX's runtime-file checks, executable-manifest hashes and full archive/file comparison on Linux. The executable contains the same payload bytes. The Windows PE format and Go build tags/target were checked. Native Windows startup and execution of bundled Windows Python/Chromium were **not** run here: no Windows executor or Wine was available. This is a preserved checkpoint, not the final validated release.

The runtime includes Python, Playwright, Chromium, Node/MCP and ARTEX skills. PostgreSQL and a configured LLM service/local model remain external requirements. The executable, checksum, manifest and usage notes have been saved as separate deliverables. Stop ARTEX before swapping executables and retain the existing configuration/database. No automatic local installation replacement was performed.

## Source-only OTP upgrade

The next source changes are deliberately later than the checkpoint and are not included in that executable.

`skills/authenticated-browser-engine/scripts/otp_inbox.py` adds a bounded provider reader used by the normal login, declared multi-step flow and popup SSO callbacks.

- The reader belongs to a specific role and login attempt. Structured deliveries must identify that role and include challenge ID, issuance time, expiry and code.
- An optional `otp_challenge_id` in the approved role or SSO configuration requires an exact match. It requires a file provider; an unstructured environment code cannot satisfy that setting.
- Issuance must be no earlier than the attempt boundary minus five seconds of clock tolerance. Future issuance beyond that tolerance, expiry at/before now, and a lifetime longer than ten minutes are rejected.
- Legacy text files must be freshly written for this attempt, no more than ten minutes old, and within the bounded clock tolerance. Empty, malformed, oversized, symlink and changed-file-identity inputs are rejected.
- Accepted codes are 4–24 ASCII alphanumeric characters. Long values are rejected rather than silently truncated. Space-separated/split-digit OTP widgets remain a separate future adapter task.
- A consumed role/challenge/code fingerprint cannot be reused by the same provider instance. Raw codes are not retained in that instance or added to assessment/progress reports. Consumption tracking is in memory for the login attempt, not a cross-process replay database.
- Waiting uses a monotonic deadline with a maximum of 45 seconds. Late/missing deliveries leave an authentication blocker; they do not grant authenticated coverage.

### Provider contract

Keep the file path in the existing operator-controlled `ARTEX_TEST_*` environment entry. Managed tasks continue to require their task-prefixed credential names and exact approved plan digest.

Example approved role settings:

```json
{
  "otp_file_env": "ARTEX_TEST_T42_OTP_FILE",
  "otp_challenge_id": "member-login-01"
}
```

The authorized inbox adapter publishes a JSON object with these fields:

| Field | Required value |
|---|---|
| `schema` | Integer `1` |
| `role` | Exact role ID from the plan |
| `challenge_id` | Current challenge ID; must match `otp_challenge_id` when set |
| `issued_at_unix` | Actual integer Unix issuance timestamp |
| `expires_at_unix` | Actual integer Unix expiry timestamp, after issuance and at most ten minutes later |
| `code` | Exact 4–24 character ASCII alphanumeric OTP |

An adapter should publish by atomic replacement rather than partial writes. Partial writes are treated as temporarily unreadable and can recover on the next poll. The reader does not modify/delete the inbox file, send email, discover mailboxes, request fresh OTPs, bypass challenges or implement a provider-specific mailbox integration. Inline environment codes remain supported as explicit, unbound operator input without expiry metadata.

These checks prevent accidental stale or mismatched delivery. They do not authenticate a malicious file writer or constitute an OS isolation boundary. Unique challenge IDs must be supplied by the authorized workflow; automatically extracting a server challenge is still future work.

## Validation and remaining scope

- 75 browser-engine unit tests and 4 provider-contract tests passed. New cases exercise expiry, future issuance, wrong role/challenge, duplicate consumption, oversized/partial/symlink files, inline compatibility, monotonic waiting and declared OTP-field submission through the runner with a simulated page.
- A real-browser localhost fixture covers successful JSON delivery and rejection of expired/wrong challenges. Execution was attempted, but the local Chromium launcher pointed at a missing executable. The test now uses the matching Playwright browser and reports a skip when that browser is absent. It was **not** validated against a running Chromium here.
- The checkpoint's actual embedded archive passed the extraction/full verification test; Windows compilation and production frontend export passed.

The architecture-wide review and prioritized backlog remain in [the system review](2026-11-29-system-review.md). It covers 22 areas spanning planning, solo/task coordination, tools, authentication, sessions, browser/API/SPA coverage, verification, reporting, recovery, memory, providers, budgets, egress, UI, secrets/isolation, packaging, benchmarks and database integration.

The OTP item is now partially implemented with explicit compatibility and validation limits. Common mission state, session renewal, semantic/traffic proof contracts, checkpoint capacity management, actual model-inference benchmarks, PostgreSQL integration and Windows runtime validation remain open. No claim that every line or every external workflow has been exhaustively validated is made.

The next source milestone is committed on the source development branch. No executable containing these new OTP changes is built in this milestone.
