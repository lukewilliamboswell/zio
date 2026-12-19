# Checking ZIO with Quint and Stateful Fuzzing

Start in the repository root. The Nix shell provides Zig 0.17.1,
Quint 0.33.1 and Apalache 0.62.4 with Java. With these tools already on
your path, skip the first command.

```sh
nix develop
zig build models
zig build models -Dverify -Dmutate
zig build fuzz
```

The `models` step builds and runs the Zig recorder with a 30-second timeout
(writing trace records to stdout so stderr stays free for `SafeAllocator` leak
diagnostics and logs), validates each observed step, runs the models' example
tests and simulates 500 traces of up to 20 steps per model. The seed defaults
to `0x210`. For a longer run, use `zig build models -Dsamples=5000 -Dmodel-seed=0x1234`.

- `-Dverify` asks Apalache to check `allInvariants` for every modeled path
  using per-model calibrated depths (10 steps for `async_notify`, `atomic_file`,
  `rwlock`, `task_cancel`, and `task_group`; 8 for `broadcast_channel` and
  `channel`; 7 for `semaphore`; 6 for `completion_queue`). Pass `-Dsteps=N` to
  override the depth for all models. Verification runs under a stable
  `zig-out/models/apalache/` directory so Quint's persistent Apalache server
  retains its log directory across models.
- `-Dmutate` exercises three independent mutation layers:
  1. **Trace corruption** (4 variants per model: final result, final snapshot,
     intermediate result, and single-element snapshot perturbation).
  2. **Spec-invariant mutations** (`spec_cases` in [mutations.zig](mutations.zig)):
     mutates transitions in each `.qnt` spec and requires `allInvariants` to
     fail under simulation (and Apalache when `-Dverify` is set), proving the
     invariants are non-tautological.
  3. **Isolated ZIO source mutations** (`cases` in [mutations.zig](mutations.zig)):
     builds one faulty ZIO variant at a time in the Zig build cache and
     requires a failed `QNT508` expectation in a recorded scenario. A missing
     mutation target, failed build, crash, timeout or surviving mutation fails
     the run.

## What the models observe

Each pair of files shares a name. The Zig probe drives real APIs under
`std.heap.SafeAllocator` (failing on any memory leak) and records results via
[recorder.zig](recorder.zig). The Quint model determines which actions are
enabled and what each action should return. The last column gives the integer
snapshot in log order. Boolean fields use 0 and 1.

| Model | Scope | Snapshot |
| --- | --- | --- |
| [async_notify](async_notify.qnt) | `.new`/`.armed`/`.queued`/`.dead` lifecycle, pre-cancel, coalescing, `busy`/`wake_async`/retry protocol, cancel, re-add, and `Loop.deinit` disarm | Phase, latched, busy, wake_async, fired, stopped |
| [atomic_file](atomic_file.qnt) | Borrowed vs owned parent dir (`sub/dest`), TOCTOU `seed` while staged, direct `replace` FD close, `IsDir` error, live-canceled `deleteFileUncancelable` cleanup, reuse | Dest (0 absent, 1 old, 2 new, 3 dir), staged, file_open, owned_dir, canceled |
| [broadcast_channel](broadcast_channel.qnt) | Capacity 3 ring buffer, two consumers, blocking `receive`, `AsyncReceive`/`select`, `popAll` wakes, cancel without spurious wake transfer, lag recovery, resubscription | Value or 0, sent, reader A pos, reader B pos, closed, A parked, B parked |
| [channel](channel.qnt) | Capacity 3 FIFO, open wrap/reuse, parked senders/receivers, `admitSender`, direct handoff, claimed-cancel `recancel`, graceful and immediate close | Value or 0, buffered count, closed, parked senders, parked receivers, handoff/admitted |
| [completion_queue](completion_queue.qnt) | Two reusable named ops, FIFO `pending`/`ready` queues, exact `*Completion` ID, single-op `cancel`, `next`, parked `wait`, `cancelWait` (`closeAndKeepResults`), `interrupt`, `cancelAll` | Returned op ID or -1, pending count, ready count, closed, drained, driver wait, interrupted |
| [rwlock](rwlock.qnt) | Up to two readers, two writers (`writer_mask`), blocking `lock`/`lockShared` and uncancelable variants, mutex/semaphore cancellation, post-cancel observable blocking | Readers, queued writers, writing, semaphore permits, blocked readers |
| [semaphore](semaphore.qnt) | Up to three FIFO waiters, `wait`/`waitUncancelable`/`waitTimeout`, barging + `while` re-park, head/tail/signaled cancellation, cascade wakes | Permits, queued waiters, signaled waiters, acquired count |
| [task_cancel](task_cancel.qnt) | `pending_errors` stacking, idempotent `requestCancel` vs `cancel`, parked wake-on-cancel, nested shields, `std.Io` protection/vtable, `AutoCancel` priority and `delivered` retraction | Pending errors, delivered, user_canceled, auto_canceled, shields, blocked |
| [task_group](task_group.qnt) | Up to three genuinely parked children, child errors through `Wrapper.start`, drain, cancel, waiter cancellation (`errdefer` + shield), late `setFailFast`, multi-batch reuse | Active, completed, errored, stopped, fail-fast, failed, canceled, closed |

The concurrency probes record state between suspension points on one
cooperative executor. Apalache checks every modeled execution up to the
configured depth. These checks exclude arbitrary weak-memory orderings,
scheduling fairness, crashes and filesystem durability.

## Stateful fuzzing (`model-fuzz`)

[fuzz.zig](fuzz.zig) provides a structure-aware stateful fuzzer that decodes
byte streams into randomized/adversarial operation sequences across 8 live ZIO
targets (`channel`, `broadcast`, `rwlock`, `semaphore`, `completion_queue`,
`group`, `task_cancel`, and multi-executor `rwlock_mt`), checking reference
oracles and `SafeAllocator` leak freedom on every session.

```sh
# Deterministic seeded campaign (fast cross-platform stress test)
zig build fuzz -Dfuzz-iters=1000 -Dfuzz-steps=64 -Dfuzz-seed=0x210

# Reproduce a single failing session
zig build fuzz -Dfuzz-target=channel -Dfuzz-seed=0x1234 -Dfuzz-iters=1 -Dfuzz-steps=64

# Build standalone binary for AFL++ (--stdin or --file @@)
zig build model-fuzz
afl-fuzz -i corpus -o findings -- zig-out/bin/model-fuzz --stdin
```

## Replaying a failure

The recorder saves the full run to `zig-out/models/traces.log`. To replay it
with [Quint's trace validation](https://quint.sh/docs/model-based-testing#trace-validation-in-one-paragraph),
run `zig build models -Dtrace=zig-out/models/traces.log`. Replay mode skips
simulation and Apalache exploration to keep failure iteration fast.

To isolate one scenario, copy its `TRACE` header and the following `STEP`
lines into a separate file. Each step gives the action, observed result
and integer snapshot. This example sends and receives the value 1.

```sh
mkdir -p zig-out/models
cat > zig-out/models/example.log <<'EOF'
TRACE channel example
STEP trySend Sent 0 1 0 0 0 0
STEP tryReceive Received 1 0 0 0 0 0
EOF
zig build models -Dtrace=zig-out/models/example.log
```

The driver generates `trace_exampleTest` in `zig-out/models/observed_channel.qnt`.
To rerun just that test, use the command below and check that Quint reports
`1 passing`. Quint can exit successfully when the filter matches no tests.

```sh
quint test zig-out/models/observed_channel.qnt --backend=typescript --match=trace_exampleTest
```

To see a mismatch, change `Received 1 0 0 0 0 0` to `Received 2 0 0 0 0 0` in
`example.log` and rerun `zig build models -Dtrace=zig-out/models/example.log`.

## Adding a model

For a new model, define `init`, deterministic zero-argument actions (no
`nondet`/`oneOf`), a flat `action step = any { ... }` listing their names,
`result` (string), `snapshot` (list of integers) and `allInvariants`. Add
witness tests ending in `Test`. Register the corresponding Zig probe in
[traces.zig](traces.zig), source mutations in `cases` and spec-invariant
mutations in `spec_cases` in [mutations.zig](mutations.zig). A fresh recording
must exercise every listed action. Saved logs can cover a subset.
