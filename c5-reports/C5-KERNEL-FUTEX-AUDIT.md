# C5-KERNEL-FUTEX-AUDIT — Z1-F11-C5-5 `sys_z1_futex` + K5 scheduler interaction

- **Task:** ZN-C5-KERNEL (specialist wave, owner mandate 2026-10-12)
- **Branch:** `agents/zn/kernel-c5-futex` (base `641e91593`, frozen overlay of `fix/kwa-v2.1-z1-gabi` + uncommitted futex/TLS/socket-stub work)
- **Audited:** `arch/wasm/kernel/syscall.c` futex section (base lines 471–548)
- **Outcome:** 3 blocking defects confirmed and **fixed in-place** (minimal patch, same file); build gate `KMAKE_EXIT=0`, candidate sha256 below.
- **Browser E2E:** not run — exclusive lease held by ZN-GATES (per mandate). Gate B execution is the coordinator's integration job.

---

## 0. Environment facts the verdicts rest on

| Fact | Evidence |
|---|---|
| SMP is always on (`CONFIG_SMP def_bool y`, `NR_CPUS` up to 64); secondary CPUs boot as host continuations | `arch/wasm/Kconfig:33-43`, `arch/wasm/kernel/smp.c:8-27,80-95` |
| Atomics are real (`__atomic_*` SEQ_CST cmpxchg/xchg) over shared memory | `arch/wasm/include/asm/cmpxchg.h:7-12` |
| Preemption inside kernel code is **cooperative**: continuations suspend only at explicit `kwa_context_suspend` / `yield` points; nothing preempts a pure-C critical section | `arch/wasm/kernel/process.c:51-54`, `wasm_imports.h` (`kernel,yield` doc) |
| Syscalls run as their own continuations on the task's kernel stack and can park across `schedule()` | `arch/wasm/kernel/syscall.c:164-175, 257-275` |
| Generic Linux futex (`CONFIG_FUTEX`) is **not built** | `.config:131` (`# CONFIG_FUTEX is not set`); `kernel/Makefile:60` |

Consequence: two futex syscalls can genuinely interleave on different CPUs at instruction granularity, but a spinlock held across a section containing no suspend point always makes progress. So the correct minimal fix is a lock, **not** timeouts and **not** a rewrite on top of `CONFIG_FUTEX` (enabling it would pull `arch_futex_atomic_op_inuser`/`futex_atomic_cmpxchg_inuser`, robust-list exit and hrtimer timeouts — far outside a C5 minimal patch; recorded as the long-term consolidation path in §4).

## 1. Findings (base `641e91593`, pre-fix line numbers)

### F1 — BLOCKING: waiter node lives on the syscall stack, WAKE calls `kfree()` on it
- Evidence: `syscall.c:508` (`struct z1_futex_q q;` — stack), `:522` (`z1_futex_enqueue(&q)` — global list), `:540` (`kfree(q)` in WAKE).
- `kfree()` on a never-`kmalloc`ed stack pointer corrupts slab metadata on **every successful WAKE**. Even with `kfree` removed, the node is a dangling stack pointer the moment the WAIT frame returns; any signal/spurious wake left it in the bucket for later WAKEs to dereference (stack reuse → arbitrary garbage `task`/`next`).
- Fix: node is `kmalloc(GFP_KERNEL)`'d (new `syscall.c:558`), freed exactly once — waker after unlink (`:627`), or the waiter itself on non-futex resume (`:606`). Guard is `q->task == NULL` set by the waker (`:624`) before `wake_up_process`, so exactly one side frees.

### F2 — BLOCKING: identity key is an XOR digest, not full (mm, uaddr) equality
- Evidence: `syscall.c:486-489` (`((unsigned long)current->mm >> 4) ^ (unsigned long)uaddr`), matched with full-key equality at `:536`.
- Distinct `(mmA, uaddrA) ≠ (mmB, uaddrB)` pairs can XOR-collide → a WAKE in process A dequeues and wakes process B's waiter, which returns 0 = "lock acquired" → **mutex double-acquire across processes**. Within one mm the XOR reduces to `uaddr` (exact), which is why single-process Gate B never saw it.
- Fix: identity is the tuple — node stores `mm` + `uaddr` (`:500-505`), WAKE matches `q->mm == current->mm && q->uaddr == uaddr` (`:620`). The XOR survives **only** as the 16-bucket index (`:510-513`); bucket collisions cost traversal, never a false match. `FUTEX_PRIVATE_FLAG` stays accepted-and-masked; identity-by-mm is correct private semantics because this port has no inter-process shared mappings (each exec'd image owns a separate user memory).

### F3 — BLOCKING: bucket lists unserialized → lost wakeups + list corruption
- Evidence: base `:484` (bare `z1_futex_buckets[16]`, no lock anywhere), WAIT enqueue `:522` vs WAKE traversal `:533-545` on concurrent CPUs.
- Two failure modes: (a) structural — concurrent enqueue/traverse/unlink corrupts the singly-linked list (torn `next`, leaked nodes, infinite loop); (b) **lost wakeup** — WAIT read the futex word *before* enqueueing with no serialization, so the interleaving `waiter-load(old) → waker-store(new) → WAKE-scan(empty) → waiter-enqueue → sleep` parks a thread forever while userspace believes the handoff completed.
- Fix: single `DEFINE_SPINLOCK(z1_futex_lock)` (`:508`); WAIT does dup-check + **word re-read + enqueue + `set_current_state`** under the lock (`:562-585`) — the same lock pairing upstream uses between `hb->lock` and the value load, so either the WAKE scan finds the waiter, or the waiter's load is ordered after the waker's store (store precedes WAKE by program order; lock handoff orders the rest). WAKE unlinks under the lock (`:616-632`) and wakes under it, matching upstream `futex_wake_mark` ordering. `spin_lock_irqsave` is used because the port's IRQ/re-entry model is unusual (per-cpu `irqflags`, host-mediated); the cost is negligible on this path. Deadlock-free per §0: no critical section here contains a suspend point.

### F4 — MEDIUM (fixed): unreadable `uaddr` silently compared garbage
- Evidence: base `:519-520` — `raw_copy_from_user()` return ignored; `cur` stays 0 and the compare runs on garbage.
- Fix: `raw_copy_from_user(&cur, uaddr, sizeof(cur))` checked → `-EFAULT` (`:576-577`). Host import validates the range (`wasm_imports.h:86`, returns nonzero on fault).

### F5 — MEDIUM (fixed): unaligned `uaddr` accepted
- Base had no alignment check. The futex word must be a naturally aligned `u32` (upstream `-EINVAL`s on misalignment); a guest passing a misaligned pointer is unvalidated input at a trust boundary and may trap in host import paths.
- Fix: `(unsigned long)uaddr & (sizeof(u32) - 1)` → `-EINVAL` (`:555-556`).

### F6 — MEDIUM (fixed): signal/spurious wake reported as success (fake 0) + leaked node
- Evidence: base `:525-528` — `TASK_INTERRUPTIBLE` + `schedule()`, then unconditional `return 0`; any non-WAKE resume (signal) returned "woken/acquired" and left the node queued (→ F1's dangling reference).
- Fix: after `schedule()`, if still linked → self-unlink + `-EINTR` (`:597-604`), matching upstream futex interruption semantics musl expects.

### F7 — LOW, accepted (documented, not a defect): wake order is LIFO, no fairness guarantee
- Enqueue is head-insert (LIFO) and WAKE wakes up to `val` most-recent waiters. Upstream Linux futex also makes **no FIFO/fairness promise** (wake order is unspecified, mutex handoff can barge). No starvation guarantee is required or provided by the real futex contract either; Gate B (busybox) is unaffected. Verdict: matches upstream semantics — do not "fix" with rotation queues.

### F8 — OUT OF SCOPE (documented): timeouts and forced host unwind
- Timeout cmds (`FUTEX_WAIT_BITSET`/timed waits) return `-ENOSYS` (3-arg syscall, Gate scope — unchanged, comment `:499`). musl falls back per its timedwait strategy.
- A task force-unwound by the host while parked (no kernel C code runs) leaks one bounded node per event. This is the residual gap; the alternative (exit-path purge hook) requires touching `kernel/exit.c`, outside this wave's file scope. Recorded for the coordinator; no dangling dereference is possible (heap node, never matched to a live task after free — it simply is never freed).

## 2. Required verdicts

| Verdict | Before patch | After patch |
|---|---|---|
| **Identity-key** | **BROKEN** — XOR digest as identity (F2) | **PASS** — exact (mm, uaddr) tuple; XOR is bucket index only |
| **Lost-wakeup** | **BROKEN** — unserialized lists + check-then-park race (F3) | **PASS** — lock-serialized load/enqueue/wake, upstream-style closure |
| **EAGAIN (mismatch)** | Correct in isolation (`cur != val` before park) but raced (F3) and garbage-compared on EFAULT (F4) | **PASS** — `-EAGAIN` preserved, read under lock, `-EFAULT` on unreadable, `-EINVAL` unaligned |
| **Starvation** | No guarantee (LIFO wake, barging) | **PASS (documented)** — same lack of guarantee as upstream futex; no rotation/timeout hacks added |
| **Wake counts** | Correct (0..val) | **PASS** — unchanged, now race-free |
| **Timeout/signal** | Timeout: ENOSYS by design; signal: fake 0 + leaked node (F6) | **PASS** — signal → `-EINTR` + self-unlink; timeout still Gate-scope ENOSYS |
| **Waiter cleanup** | Broken (F1/F6) | **PASS** — single-owner free; bounded leak only in host force-unwind corner (F8) |
| **Gate B non-regression** | — | **PASS by construction** — ABI identical (`SYSCALL_DEFINE3`, same table entry `unistd.h:49`); single-process busybox behavior unchanged (within one mm, tuple identity ≡ old XOR key; `-EINTR`/`-EFAULT`/`-EINVAL` paths are new strictly-for-error paths). Execution remains ZN-GATES' job. |

## 3. Build evidence

- Incremental build, clean synced tree `/tmp/zn-ctx/zn-clean-src`: **`KMAKE_EXIT=0`** (`/tmp/zn-ctx/zn-kb-out/make.log`).
- Candidate artifact: `vmlinux.wasm`, 3,565,365 bytes.
- **sha256: `b2723f40915bab36780aa4fbad4b238f3ae3e5bf73ae88922cb672b4e47d0d33`**
- Nothing repinned in `ZERONODE/public` (coordinator's integration job), per mandate.

## 4. Recommendation (non-blocking)

`CONFIG_FUTEX` remains off; the minimal `z1_futex` is the right C5 vehicle. When timeouts/robust lists/PI are actually needed, consolidate by enabling upstream `kernel/futex/` + writing the two wasm futex-atomic primitives, and delete this file's futex section — do not grow `z1_futex` toward that feature set.

## 5. Changed files

- `arch/wasm/kernel/syscall.c` — futex section rewritten in place (base 471–548 → 471–636); all other sections untouched (socket stubs `:455-468`, TLS `copy_thread` and Z1EXEC/Z1OPEN markers outside this file's diff, verified intact by `git diff` scope).
- `c5-reports/C5-KERNEL-FUTEX-AUDIT.md` (this file)
- `c5-reports/C5-KERNEL-NEGATIVE-TESTS.json`
- `c5-reports/C5-KERNEL-CANDIDATE-MANIFEST.json`
