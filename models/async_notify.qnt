// One ev.Async, deferred callbacks, manual re-add, pre-cancel, busy wake window,
// and loop deinit while armed.
module async_notify {
  // phase: 0 = .new, 1 = .armed (.running & !disarmed), 2 = .queued (.completed), 3 = .dead
  var h: {
    phase: int,
    pre_canceled: bool,
    latched: bool,
    busy: bool,
    wake_async: bool,
    queued_canceled: bool,
    deinited: bool,
    added: int,
    fired: int,
    stopped: int,
    disarmed_on_deinit: int,
    edges: int,
    outcome: str,
  }

  action init = h' = {
    phase: 0,
    pre_canceled: false,
    latched: false,
    busy: false,
    wake_async: false,
    queued_canceled: false,
    deinited: false,
    added: 0,
    fired: 0,
    stopped: 0,
    disarmed_on_deinit: 0,
    edges: 0,
    outcome: "None",
  }

  val result = h.outcome
  pure def bit(b: bool): int = if (b) 1 else 0
  val snapshot = [h.phase, bit(h.latched), bit(h.busy), bit(h.wake_async), h.fired, h.stopped]

  // Submit handle: honors pre-cancel only from .new (leaving latched intact),
  // immediately queues a latched notification, otherwise arms on the loop.
  action add = all {
    not(h.phase == 1 or h.phase == 2 or h.deinited),
    if (h.phase == 0 and h.pre_canceled)
      h' = {
        ...h,
        phase: 2,
        pre_canceled: false,
        queued_canceled: true,
        added: h.added + 1,
        outcome: "None",
      }
    else if (h.latched)
      h' = {
        ...h,
        phase: 2,
        pre_canceled: false,
        latched: false,
        queued_canceled: false,
        added: h.added + 1,
        outcome: "None",
      }
    else
      h' = {
        ...h,
        phase: 1,
        pre_canceled: false,
        queued_canceled: false,
        added: h.added + 1,
        outcome: "None",
      },
  }

  // Atomic notify: always safe (even while busy or after deinit). Only a rising
  // edge on an armed handle wakes the loop; a second notify while busy is a no-op.
  action notify = h' = {
    ...h,
    latched: true,
    wake_async: h.wake_async or (h.phase == 1 and not(h.latched)),
    edges: h.edges + bit(not(h.latched)),
    outcome: "None",
  }

  // Notifier paused mid-wake: CAS latched notified|busy on an armed handle and
  // requested wake_async, before releasing busy.
  action notifyBegin = all {
    not(h.busy),
    h.phase == 1,
    not(h.latched),
    h' = {
      ...h,
      latched: true,
      busy: true,
      wake_async: true,
      edges: h.edges + 1,
      outcome: "None",
    },
  }

  // Paused notifier finishes its waker syscall and clears busy.
  action notifyEnd = all {
    h.busy,
    h' = { ...h, busy: false, wake_async: true, outcome: "None" },
  }

  // Cancellation: latches pre_canceled on .new, disarms .armed (waiting out busy
  // and preserving latched), and is a no-op on .queued or .dead.
  action cancel = all {
    not(h.deinited),
    not(h.phase == 1 and h.busy),
    if (h.phase == 0)
      h' = { ...h, pre_canceled: true, outcome: "None" }
    else if (h.phase == 1)
      h' = { ...h, phase: 2, queued_canceled: true, outcome: "None" }
    else
      h' = { ...h, outcome: "None" },
  }

  // Loop poll: consumes wake_async, dispatches queued completion, fires an armed
  // notified handle, or re-arms wake_async via retryAsyncHandles when busy.
  action poll = all {
    not(h.deinited),
    if (h.phase == 2)
      h' = {
        ...h,
        phase: 3,
        queued_canceled: false,
        wake_async: false,
        stopped: h.stopped + bit(h.queued_canceled),
        fired: h.fired + bit(not(h.queued_canceled)),
        outcome: if (h.queued_canceled) "Canceled" else "Fired",
      }
    else if (h.phase == 1 and h.latched and not(h.busy))
      h' = {
        ...h,
        phase: 3,
        latched: false,
        wake_async: false,
        fired: h.fired + 1,
        outcome: "Fired",
      }
    else if (h.phase == 1 and h.latched and h.busy)
      h' = { ...h, wake_async: true, outcome: "Retry" }
    else
      h' = { ...h, wake_async: false, outcome: "None" },
  }

  // Loop teardown: waits out busy and disarms any still-armed handle so later
  // notifications only latch locally without touching the dead loop.
  action deinitLoop = all {
    not(h.deinited),
    not(h.busy),
    h.phase != 2,
    h' = {
      ...h,
      phase: if (h.phase == 1) 3 else h.phase,
      deinited: true,
      wake_async: false,
      disarmed_on_deinit: h.disarmed_on_deinit + bit(h.phase == 1),
      outcome: "Deinited",
    },
  }

  action step = any { add, notify, notifyBegin, notifyEnd, cancel, poll, deinitLoop }

  val allInvariants = all {
    0 <= h.phase and h.phase <= 3,
    h.queued_canceled implies h.phase == 2,
    h.pre_canceled implies h.phase == 0,
    // Busy safety: only an armed, notified handle on a live loop can be busy.
    h.busy implies (h.phase == 1 and h.latched and not(h.deinited)),
    // No stale-loop wake after disarm/deinit.
    h.deinited implies (h.phase != 1 and not(h.busy) and not(h.wake_async)),
    // Wake consistency (no lost wakeup for an armed, notified handle).
    (h.phase == 1 and h.latched) implies h.wake_async,
    (h.phase == 0 or h.phase == 3) implies not(h.wake_async),
    // Exact-once completion conservation.
    h.added == h.fired + h.stopped + h.disarmed_on_deinit + bit(h.phase == 1) + bit(h.phase == 2),
    // Coalesced rising-edge conservation.
    h.edges == h.fired + bit(h.latched) + bit(h.phase == 2 and not(h.queued_canceled)),
  }

  run cancelBeforeAddTest = init.expect(allInvariants)
    .then(notify).then(cancel).expect(h.pre_canceled and h.latched and allInvariants)
    .then(add).expect(h.phase == 2 and h.queued_canceled and h.latched and allInvariants)
    .then(poll).expect(result == "Canceled" and h.phase == 3 and h.latched and allInvariants)
    .then(add).expect(h.phase == 2 and not(h.queued_canceled) and not(h.latched) and allInvariants)
    .then(poll).expect(result == "Fired" and snapshot == [3, 0, 0, 0, 1, 1] and allInvariants)

  run busyRetryTest = init.expect(allInvariants)
    .then(add).then(notifyBegin).expect(h.busy and h.latched and h.wake_async and allInvariants)
    .then(notify).expect(h.busy and h.latched and h.wake_async and allInvariants)
    .then(poll).expect(result == "Retry" and h.busy and h.wake_async and allInvariants)
    .then(notifyEnd).expect(not(h.busy) and h.latched and h.wake_async and allInvariants)
    .then(poll).expect(result == "Fired" and snapshot == [3, 0, 0, 0, 1, 0] and allInvariants)

  run rearmAndDeinitTest = init.expect(allInvariants)
    .then(add).then(cancel).expect(h.phase == 2 and h.queued_canceled and allInvariants)
    .then(poll).expect(result == "Canceled" and h.phase == 3 and allInvariants)
    .then(add).expect(h.phase == 1 and allInvariants)
    .then(notify).expect(h.latched and h.wake_async and allInvariants)
    .then(poll).expect(result == "Fired" and h.phase == 3 and allInvariants)
    .then(add).expect(h.phase == 1 and allInvariants)
    .then(deinitLoop).expect(result == "Deinited" and h.phase == 3 and not(h.wake_async) and allInvariants)
    .then(notify).expect(result == "None" and h.latched and not(h.wake_async) and allInvariants)
}
