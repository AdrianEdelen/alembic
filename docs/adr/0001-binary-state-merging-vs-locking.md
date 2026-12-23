# ADR-0001: Binary State Merging vs. Locking

- **Status:** Proposed
- **Resolves:** `functional-os-model.md` §6.1 (enforcing §4 Invariants #3 and #4)

## Context

PureOS models persistent storage as CoW **State Volumes** (`State_in -> State_out`) that ephemeral workspaces can branch, diff, and atomically commit or discard. CoW branching works cleanly for file trees and source repos, but breaks for opaque binary/database state (Postgres, SQLite, RocksDB):

1. **Divergent DB writes cannot be merged at the CoW layer.** If permanent service `V` mutates `S0 -> S1` while ephemeral workspace `W` runs on branch `S0 -> S0'`, swapping `HEAD := S0'` silently drops `S0 -> S1`, while file-level merging corrupts multi-file DB invariants (`pg_wal` + `base/` + `pg_xact`).
2. **Concurrent workspaces collide even on file volumes.** Two workspaces branching from `S0` cannot blindly promote branches without lost updates, yet putting file/DB merge logic inside PID 1 violates Layer 1's tiny formally verified TCB.
3. **Hard constraints:** §4 Invariant #3 (**State Exclusivity**: no two live writers mount the same writable volume or branch simultaneously; nothing writes outside declared volumes) and Invariant #4 (**Atomic A/B Commits**: power loss at any step leaves a cleanly bootable generation and uncorrupted state).

## Options & Trade-offs

| Option | Mechanism | Guarantees | Architectural Costs / Failure Modes |
| :--- | :--- | :--- | :--- |
| **1. Strict Exclusive Lease (All Volumes)** | Any committable branch acquires an exclusive lease on the base volume for the workspace's entire lifetime (`ro`/`fork_discard` stay lock-free). | Trivial single-owner model (`None \| Permanent \| Workspace`); zero merge logic; impossible lost updates. | Freezes permanent DBs or serializes all concurrent repo workspaces for long-running AI tasks, even when branches are later discarded. |
| **2. Immutable Input + New Output Volume Only** | Ephemeral workspaces never commit back to an input volume: `(Vol_in_ro) -> Vol_out_new`. Live DB mutations go strictly over `vsock` Pipes. | Purest functional semantics; zero lock contention on permanent services; trivial Invariant #3/#4 proofs. | Breaks §3's branch-diff-commit loop for in-place repo/config evolution; forces volume-ID churn and consumer rebinding on every edit. |
| **3. Typed Volume Modes (`exclusive` + `branchable` CAS) + Pure Mounts** | Volumes declare `mode: exclusive` (default) or `branchable`. `exclusive` uses single-writer leases; `branchable` allows concurrent branches with Layer 1 Compare-And-Swap (CAS) commit and no in-core merging. Both allow lock-free `ro`, `fork_discard`, and `output` mounts. | Safe-by-default for DBs; concurrent non-blocking repo workflows; zero merge code in Layer 1; crash-safe rollback for every commit path. | Slightly larger State Manager model (2 modes + 5 mount intents); `branchable` callers must reconcile CAS conflicts outside Layer 1. |

## Provisional Recommendation

Adopt **Option 3**, with **`exclusive` as the fail-closed default** when `mode` is omitted:

### 1. Orthogonal Workspace Mount Intents
- `ro`: pinned immutable snapshot (never blocks writers).
- `fork_discard`: private writable CoW clone (`commit_eligible = false`), destroyed on exit. Enables safe migration dry-runs or inspection against live DBs without pausing them.
- `output`: brand-new empty State Volume published atomically on clean exit (`State_in -> State_out` handoff).
- `branch_commit` (`branchable` only) and `exclusive_maintenance` (`exclusive` only): committable CoW branches.

### 2. Volume Mode Semantics
- **`exclusive` (default — databases, binary state, permanent services):**
  - At most one actor holds `lease ∈ {None, Permanent(svc), Maint(ws)}`. Normal live DB mutations traverse the service's declared `vsock` Pipe (app-level ACID transactions), never CoW commits.
  - Offline migrations/repairs use `exclusive_maintenance`: Supervisor cleanly stops `svc`, seals `S_pre`, grants `Maint(ws)` on a CoW branch `B` cloned from `S_pre`, and atomically swaps `HEAD: S_pre -> S_branch` only after clean exit and approval. Mid-run crashes or power loss leave `S_pre` untouched and drop the uncommitted lease on boot.
  - Live `ro`/`fork_discard` forks of a running `exclusive` volume use an **atomic single-volume CoW snapshot** (crash-consistent point-in-time image recovered via DB WAL). DB data and WAL **must** live in one State Volume.
- **`branchable` (opt-in — source repos, configs, document trees):**
  - No permanent service may mount a `branchable` volume RW (permanent services mount pinned `ro` snapshots).
  - Concurrent workspaces mount distinct CoW branches `B1 ≠ B2` from `S_base`. Commit requires clean exit, unmount, `fsync`, sealing `B` read-only (`S_branch`), and an atomic Layer 1 **CAS (`vol.head == S_base ⇒ vol.head := S_branch`)**.
  - On conflict (`vol.head != S_base`), Layer 1 rejects commit with `Conflict(current_head, S_branch)` and **never merges**. Reconciliation runs outside PID 1 in a fresh workspace mounting `(ro: current_head, ro: S_branch)` and retries with a new CAS.

### 3. Mechanically Checkable Layer 1 Invariants
```text
Volume { mode: Exclusive | Branchable, head: SnapId, lease: None | Permanent(Actor) | Maint(Ws) }
Branch { vol: VolId, base: SnapId, creator: Ws, live_owner: Option<Actor>, frozen: bool, intent: Discard | Commit | Maint }

Inv3 (Exclusivity): ∀ live a1 ≠ a2: writable_mounts(a1) ∩ writable_mounts(a2) = ∅
                    ∧ (vol.mode == Branchable ⇒ vol.lease == None)
                    ∧ (b.intent == Maint ⇒ vol.mode == Exclusive ∧ vol.lease == Maint(b.creator))
Inv4 (CAS Commit):  commit(b) requires b.live_owner == None ∧ b.frozen ∧ vol.head == b.base
                    ∧ ((b.intent == Commit ∧ vol.mode == Branchable)
                       ∨ (b.intent == Maint ∧ vol.lease == Maint(b.creator)))
                    ⇒ atomic_catalog_tx { vol.head := snap(b); if Maint { vol.lease := None } }
```
- **Outside-volume write guard (§4 #3):** Guest `Artifact` rootfs is mounted strictly RO; ephemeral scratch (`/tmp`) is RAM-only and discarded on exit.
- **Crash-safety boundary (§4 #4):** Steady-state DB durability relies on WAL within the live subvolume; all generation switches and workspace commits mutate `HEAD` solely via a single `fsync`ed catalog swap onto an already-unmounted, sealed snapshot (power loss before swap keeps `S_base` and reaps orphan branches on boot).

## Consequences & Deferred Work

- **Coupling to ADR-0003:** CoW backend must provide atomic single-volume snapshots, independent writable CoW clones, RO branch sealing, snapshot diffing (`S_base` vs `S_branch`), and atomic catalog/head swaps. `SystemSpec` gains `volume.mode` and workspace mount intents.
- **Explicitly deferred (non-goals for Stage 0–2):**
  - No CRDTs, SQL/DB-aware mergers, or 3-way file merging inside Layer 1.
  - No multi-volume atomic commits (2PC); co-dependent state (e.g., Postgres data + WAL) must share one State Volume.
  - No live guest freeze/thaw (`FIFREEZE`) protocol in Stage 1.
  - Historical snapshot garbage collection and retention policies (deferred to Stage 2).

## Human Decision Needed

1. **Adopt Option 3 upfront, or start Stage 1 with Option 1 (`exclusive` only)?** Option 3 adds minimal formal state while unlocking concurrent repo workspaces immediately; Option 1 defers `branchable` CAS until Stage 2.
2. **Live unquiesced `fork_discard` on `exclusive` volumes:** Permit by default (relying on atomic single-volume CoW snapshot + DB WAL crash recovery), or require explicit per-volume opt-in (`allow_live_snapshot: true`)?
3. **On `branchable` CAS conflict:** Retain the sealed conflicting `S_branch` as a short-lived RO snapshot for userspace rebase/inspection, or discard immediately?
