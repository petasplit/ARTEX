# Preserved OTP checkpoint and durable mission requirements

## Checkpoint executable

The checkpoint preserves all completed upgrades through source revision `cb2447956f254d35fc8a879315e94d86494ea66a`, including the preceding OTP changes.

| Property | Value |
|---|---|
| Filename | `ARTEX-checkpoint-20261129-cb244795-windows-amd64.exe` |
| Version | `checkpoint-20261129-cb244795` |
| Size | 499,450,368 bytes |
| SHA-256 | `ddfec67b34a267ee65ede8887dea2098fff626d63be6ba83dc78d5d2fffb3ad1` |
| Embedded runtime SHA-256 | `345767179ca5a760a2975f3188353ffa87790a89cecb5463c1bed1b4908ee65d` |
| Frozen source | 1,340 files verified against the saved commit |
| Runtime payload | 1,660 files, including the matching OTP module and tests |
| Frontend | Validated production export reused after all frontend source files were shown unchanged |

Windows amd64 compilation, ZIP integrity, extraction, runtime executable manifest checks, full payload file comparison and embedded-payload digest comparison passed. The native Windows executable was not launched in this Linux workspace. PostgreSQL and a configured model remain external requirements. The executable, checksum, manifest and usage notes are saved separately; earlier checkpoints remain available.

## New source behavior after the checkpoint

The next upgrade adds a typed `mission` record to the solo assessment controller. It records the declared role and test denominator independently from whatever a later browser report happens to contain. The checkpoint executable above does **not** contain these mission changes.

The controller now requires mission requirements before accepting assessment closure. An assessment without a mission appears in the recovery queue; a previously completed checkpoint with unfinished mission requirements reopens on load. Existing coverage, hypotheses and findings remain available.

### Contract

After recording the approved scope, the agent supplies `assessment_control` with:

```json
{
  "action": "mission",
  "roles": ["member", "admin"],
  "require_browser": true,
  "requirements": [
    {"role": "member", "method": "BROWSER", "surface": "https://example.test/account", "risk": "navigation"},
    {"role": "admin", "method": "POST", "surface": "https://example.test/api/orders", "risk": "authorization"}
  ]
}
```

Roles and requirements must be derived from the user's requested work and approved assessment inputs. This is a persisted execution contract, not a separate authorization boundary or proof that the target inventory is exhaustive.

- A mission has 1–6 distinct roles and 1–250 distinct requirements. Each requirement identifies role, method, exact surface and risk. Supported methods are `BROWSER`, `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH` and `DELETE`.
- Requirements merge by exact role/method/surface/risk key. Omitting a previously declared role or surface from a later update does not remove it. Required browser evidence stays required once enabled. A changed scope starts a new mission and clears prior scope-specific work.
- Each non-`anonymous` role requires a verified authentication record with usable evidence or an explicit authentication blocker. The authentication stage checks every required role. A public-only mission can use `anonymous` and advance without inventing a login requirement.
- A `navigation` requirement can be satisfied by a visited record with usable evidence. A security-test requirement needs a verified coverage record. Merely visiting an API or observing passive browser traffic does not satisfy it.
- A missing or stale requirement prevents completion. A requirement explicitly marked blocked/skipped with a reason can lead to a partial outcome. Blocking one role still permits work on other roles.
- Browser imports do not own or shrink the mission. If an import contains only member coverage, required admin work remains in the recovery queue and blocks a complete outcome.
- The mission appears in snapshots; outstanding mission work is available through the existing filtered/paginated `resume` action under `category=mission`.
- Mission mutations use the existing rollback protection. Failed validation and failed checkpoint writes restore the previous plan; new requirements reopen completed work.

Coverage verification here still checks the existing evidence reference mechanics. It does not independently judge the semantic correctness of a security test. Traffic-backed verification and reporting remain required.

## Validation

The full agent test suite, focused assessment race tests, `go vet ./agent` and `git diff --check` passed. New regression cases cover:

- Authentication for every required role, rather than just one successful login.
- Public-only missions that do not require credentials.
- Requirement/role preservation across updates, restarts and smaller browser imports.
- Preventing navigation from satisfying a required security test.
- Explicit blockers producing partial outcomes and new work reopening completed assessments.
- Rejected inputs and failed mission saves leaving the plan unchanged.
- Older completed records without a mission losing completion credit until reconciled.

The actual checkpoint runtime archive separately passed extraction and full file-hash verification. Native Windows startup, real external provider login, PostgreSQL integration and model-inference performance were not established here.

## System-wide review status

The [architecture-wide review](2026-11-29-system-review.md) retains the detailed evidence and priorities for 22 areas. This table keeps the next work explicit; it does not claim that every line or live workflow is validated.

| Area | Current work and next gap |
|---|---|
| Startup/configuration | Checkpoint source/build provenance retained; capability readiness inventory still needed |
| Task planning | Durable mission denominator added to solo controller; task-engine adapter remains open |
| Solo/task coordination | Mission schema is typed and persisted; cross-path handoff remains open |
| Tools/skills | Existing visibility/deferred loading retained; missing-tool/dependency diagnostics remain open |
| Authentication/signup | OTP path strengthened; variable signup forms and login-state transitions remain open |
| OTP | Role/challenge/expiry and in-attempt consumption implemented; automatic challenge discovery and mailbox adapters remain open |
| Session lifecycle | Vault and restore checks retained; mid-run renewal and account identity binding remain open |
| Browser coverage | Shared reconciliation plus pinned mission denominator; capture attestation remains open |
| API discovery | Passive APIs enter work queue; parameter/schema and business-workflow modeling remain open |
| SPA discovery | Link navigation retained; richer router/action graph remains open |
| Verification | Marker/control mechanics retained; typed causal/impact validators remain open |
| Reporting | Evidence-qualified summaries retained; complete hypothesis/control/traffic linkage remains open |
| Recovery/persistence | Mission rollback/restart added; history capacity and cross-process ownership remain open |
| Memory/context | Existing compaction retained; mission/evidence survival under context pressure remains open |
| Model/provider health | Existing failover retained; operator-visible degradation and measured reasoning quality remain open |
| Budgets/loop recovery | Existing limits/detectors retained; typed failures and progress-aware rescheduling remain open |
| Scope/network | Existing pin/proxy/quota restrictions retained; universal OS egress verification remains open |
| Dashboard | Prior coverage/polling fixes retained; unified mission/stage/blocker panel remains open |
| Secrets/isolation | Existing controls retained; Windows-specific runtime/isolation validation remains open |
| Packaging/supply chain | New checkpoint compiled and payload-verified; native Windows candidate test remains open |
| Benchmarks | Existing harness tests retained; repeated actual model runs remain open |
| Database/integration | Existing integration tests retained; configured PostgreSQL execution remains open |

All source changes are saved on the source development branch. No executable containing this new mission layer is built in this milestone. The final upgraded release remains deferred.
