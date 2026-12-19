// Structured-concurrency Task Group with up to three concurrently parked
// children, real child error returns (Wrapper.start), late setFailFast(),
// reusable batches after drain or cancel, and waiter cancellation
// (Group.wait() errdefer group.cancel() + beginShield()/endShield()).
module task_group {
  var g: {
    active: int,
    completed: int,
    errored: int,
    stopped: int,
    fast: bool,
    failed: bool,
    canceled: bool,
    closed: bool,
    wait_canceled: int,
    reply: str,
    lastAction: str,
    prevFailed: bool,
    prevCanceled: bool,
    prevClosed: bool,
    prevFast: bool,
  }

  val result = g.reply
  pure def bit(b: bool): int = if (b) 1 else 0
  val snapshot = [
    g.active, g.completed, g.errored, g.stopped,
    bit(g.fast), bit(g.failed), bit(g.canceled), bit(g.closed),
  ]

  action init = g' = {
    active: 0,
    completed: 0,
    errored: 0,
    stopped: 0,
    fast: false,
    failed: false,
    canceled: false,
    closed: false,
    wait_canceled: 0,
    reply: "Init",
    lastAction: "init",
    prevFailed: false,
    prevCanceled: false,
    prevClosed: false,
    prevFast: false,
  }

  // Group.setFailFast(): may be enabled at any time (even after a prior failure
  // or cancellation), immediately closing the group if failed or canceled.
  action failFast = all {
    not(g.fast),
    g' = {
      ...g,
      fast: true,
      closed: g.closed or g.failed or g.canceled,
      reply: "Ok",
      lastAction: "failFast",
      prevFast: g.fast,
      prevFailed: g.failed,
      prevCanceled: g.canceled,
      prevClosed: g.closed,
    },
  }

  // Spawn a gated child that actually starts and parks on the batch gate,
  // or observe error.Closed when the group is already closed.
  action spawn = all {
    g.closed or g.active < 3,
    if (g.closed)
      g' = {
        ...g,
        reply: "Closed",
        lastAction: "spawn",
        prevFast: g.fast,
        prevFailed: g.failed,
        prevCanceled: g.canceled,
        prevClosed: g.closed,
      }
    else
      g' = {
        ...g,
        active: g.active + 1,
        reply: "Spawned",
        lastAction: "spawn",
        prevFast: g.fast,
        prevFailed: g.failed,
        prevCanceled: g.canceled,
        prevClosed: g.closed,
      },
  }

  // Spawn a child that returns a non-cancel error through Group.spawnInto's
  // Wrapper.start, setting failed (and closed if fail-fast) before unregistering.
  action spawnFailing = all {
    g.closed or g.active < 3,
    if (g.closed)
      g' = {
        ...g,
        reply: "Closed",
        lastAction: "spawnFailing",
        prevFast: g.fast,
        prevFailed: g.failed,
        prevCanceled: g.canceled,
        prevClosed: g.closed,
      }
    else
      g' = {
        ...g,
        errored: g.errored + 1,
        failed: true,
        closed: g.closed or g.fast,
        reply: "Failed",
        lastAction: "spawnFailing",
        prevFast: g.fast,
        prevFailed: g.failed,
        prevCanceled: g.canceled,
        prevClosed: g.closed,
      },
  }

  // Open the gate and call Group.wait(): all parked children wake and complete,
  // leaving the group reusable (wait never closes the group).
  action drain = g' = {
    ...g,
    completed: g.completed + g.active,
    active: 0,
    reply: "Drained",
    lastAction: "drain",
    prevFast: g.fast,
    prevFailed: g.failed,
    prevCanceled: g.canceled,
    prevClosed: g.closed,
  }

  // Group.cancel(): marks canceled (and closes if fail-fast), cancels and wakes
  // all parked children, waits for active == 0, and clears the task-queue flag
  // so non-fail-fast groups stay reusable.
  action cancel = g' = {
    ...g,
    stopped: g.stopped + g.active,
    active: 0,
    canceled: true,
    closed: g.closed or g.fast,
    reply: "Canceled",
    lastAction: "cancel",
    prevFast: g.fast,
    prevFailed: g.failed,
    prevCanceled: g.canceled,
    prevClosed: g.closed,
  }

  // Cancel a waiter task blocked in Group.wait() while children are parked:
  // exercises Group.wait()'s errdefer group.cancel() and beginShield()/endShield().
  action waitCanceled = all {
    g.active > 0,
    g' = {
      ...g,
      stopped: g.stopped + g.active,
      active: 0,
      canceled: true,
      closed: g.closed or g.fast,
      wait_canceled: g.wait_canceled + 1,
      reply: "WaitCanceled",
      lastAction: "waitCanceled",
      prevFast: g.fast,
      prevFailed: g.failed,
      prevCanceled: g.canceled,
      prevClosed: g.closed,
    },
  }

  action step = any { failFast, spawn, spawnFailing, drain, cancel, waitCanceled }

  val allInvariants = all {
    // Concurrent active bound and counter non-negativity.
    0 <= g.active and g.active <= 3,
    g.completed >= 0 and g.errored >= 0 and g.stopped >= 0 and g.wait_canceled >= 0,
    // Exact fail-fast closure law across all call orders (including late setFailFast).
    g.closed == (g.fast and (g.failed or g.canceled)),
    // Monotonicity: group flags never clear once set.
    (g.fast or not(g.prevFast)) and
    (g.failed or not(g.prevFailed)) and
    (g.canceled or not(g.prevCanceled)) and
    (g.closed or not(g.prevClosed)),
    // Error and cancellation attribution.
    (g.errored > 0) implies g.failed,
    (g.stopped > 0 or g.wait_canceled > 0) implies g.canceled,
    // Structured-concurrency guarantees on drain, cancel, and wait cancellation.
    (g.lastAction == "drain" or g.lastAction == "cancel" or g.lastAction == "waitCanceled") implies (g.active == 0),
    (g.lastAction == "waitCanceled") implies (g.canceled and g.active == 0),
    (g.reply == "Closed") implies g.closed,
    (g.reply == "Failed") implies (g.failed and (g.closed == g.fast)),
  }

  // Witness 1: Late failFast after a child error immediately closes the group.
  run lateFailFastTest = init.expect(allInvariants)
    .then(spawnFailing).expect(result == "Failed" and snapshot == [0, 0, 1, 0, 0, 1, 0, 0] and allInvariants)
    .then(spawn).expect(result == "Spawned" and snapshot == [1, 0, 1, 0, 0, 1, 0, 0] and allInvariants)
    .then(failFast).expect(result == "Ok" and snapshot == [1, 0, 1, 0, 1, 1, 0, 1] and allInvariants)
    .then(spawn).expect(result == "Closed" and snapshot == [1, 0, 1, 0, 1, 1, 0, 1] and allInvariants)
    .then(drain).expect(result == "Drained" and snapshot == [0, 1, 1, 0, 1, 1, 0, 1] and allInvariants)
    .then(spawnFailing).expect(result == "Closed" and snapshot == [0, 1, 1, 0, 1, 1, 0, 1] and allInvariants)

  // Witness 2: Canceling a waiter blocked in Group.wait() stops all parked children,
  // and a late failFast after cancellation immediately closes the group.
  run waitCanceledTest = init.expect(allInvariants)
    .then(spawn).expect(result == "Spawned" and g.active == 1 and allInvariants)
    .then(spawn).expect(result == "Spawned" and g.active == 2 and allInvariants)
    .then(waitCanceled).expect(result == "WaitCanceled" and snapshot == [0, 0, 0, 2, 0, 0, 1, 0] and allInvariants)
    .then(failFast).expect(result == "Ok" and snapshot == [0, 0, 0, 2, 1, 0, 1, 1] and allInvariants)
    .then(spawn).expect(result == "Closed" and snapshot == [0, 0, 0, 2, 1, 0, 1, 1] and allInvariants)

  // Witness 3: Fail-fast survives a clean drained batch, then closes on a child error
  // in batch 2 while still allowing drain of the surviving active child.
  run failFastMultiBatchTest = init.expect(allInvariants)
    .then(failFast).expect(result == "Ok" and snapshot == [0, 0, 0, 0, 1, 0, 0, 0] and allInvariants)
    .then(spawn).expect(result == "Spawned" and snapshot == [1, 0, 0, 0, 1, 0, 0, 0] and allInvariants)
    .then(drain).expect(result == "Drained" and snapshot == [0, 1, 0, 0, 1, 0, 0, 0] and allInvariants)
    .then(spawn).expect(result == "Spawned" and snapshot == [1, 1, 0, 0, 1, 0, 0, 0] and allInvariants)
    .then(spawnFailing).expect(result == "Failed" and snapshot == [1, 1, 1, 0, 1, 1, 0, 1] and allInvariants)
    .then(spawn).expect(result == "Closed" and snapshot == [1, 1, 1, 0, 1, 1, 0, 1] and allInvariants)
    .then(drain).expect(result == "Drained" and snapshot == [0, 2, 1, 0, 1, 1, 0, 1] and allInvariants)
}
