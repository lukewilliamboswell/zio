// Single-task cancellation state machine modeling ZIO's CanceledStatus:
// pending_errors counter, net delivered counter, idempotent requestCancel vs
// non-idempotent AnyTask.cancel, nested beginShield/endShield orthogonal to
// std.Io cancel protection, parked-task wake-on-cancel, and AutoCancel
// (firing, user-cancel priority, delivered-counter retraction on clear, and
// recancel restoring retraction eligibility).
module task_cancel {
  var t: {
    user_canceled: bool,
    auto_canceled: int,
    auto_armed: bool,
    auto_triggered: bool,
    auto_fired_canceled: bool,
    auto_fired_delivered: int,
    pending_errors: int,
    delivered: int,
    shields: int,
    blocked: bool,
    parked: bool,
    woken: bool,
    reply: str,
    lastAction: str,
    prevShields: int,
    prevBlocked: bool,
    prevUserCanceled: bool,
    prevPendingErrors: int,
    prevDelivered: int,
  }

  pure def bit(b: bool): int = if (b) 1 else 0
  val shielded = t.shields > 0 or t.blocked
  val result = t.reply
  val snapshot = [
    t.pending_errors,
    t.delivered,
    bit(t.user_canceled),
    t.auto_canceled,
    t.shields,
    bit(t.blocked),
  ]

  action init = t' = {
    user_canceled: false,
    auto_canceled: 0,
    auto_armed: false,
    auto_triggered: false,
    auto_fired_canceled: false,
    auto_fired_delivered: 0,
    pending_errors: 0,
    delivered: 0,
    shields: 0,
    blocked: false,
    parked: false,
    woken: false,
    reply: "Init",
    lastAction: "init",
    prevShields: 0,
    prevBlocked: false,
    prevUserCanceled: false,
    prevPendingErrors: 0,
    prevDelivered: 0,
  }

  // Idempotent CancelHandle.requestCancel(): first call sets user_canceled,
  // queues one pending error, and wakes a parked task; later calls are no-ops.
  action request = all {
    t.user_canceled or t.pending_errors < 4,
    if (not(t.user_canceled))
      t' = {
        ...t,
        user_canceled: true,
        pending_errors: t.pending_errors + 1,
        woken: if (t.parked) true else t.woken,
        reply: "Ok",
        lastAction: "request",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      }
    else
      t' = {
        ...t,
        reply: "Ok",
        lastAction: "request",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      },
  }

  // Non-idempotent AnyTask.cancel(): always sets user_canceled, queues a
  // pending error even if already user-canceled, and wakes a parked task.
  action cancelTask = all {
    t.pending_errors < 4,
    t' = {
      ...t,
      user_canceled: true,
      pending_errors: t.pending_errors + 1,
      woken: if (t.parked) true else t.woken,
      reply: "Ok",
      lastAction: "cancelTask",
      prevShields: t.shields,
      prevBlocked: t.blocked,
      prevUserCanceled: t.user_canceled,
      prevPendingErrors: t.pending_errors,
      prevDelivered: t.delivered,
    },
  }

  // std.Io.checkCancel(): consumes one pending error and increments delivered
  // iff unshielded and pending_errors > 0.
  action check = all {
    not(t.parked),
    if (not(shielded) and t.pending_errors > 0)
      t' = {
        ...t,
        pending_errors: t.pending_errors - 1,
        delivered: t.delivered + 1,
        reply: "Canceled",
        lastAction: "check",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      }
    else
      t' = {
        ...t,
        reply: "Clear",
        lastAction: "check",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      },
  }

  // std.Io.recancel(): puts back a delivered cancellation error, incrementing
  // pending_errors and decrementing delivered (restoring AutoCancel retraction
  // eligibility when delivered returns to auto_fired_delivered).
  action rearm = all {
    not(t.parked),
    t.user_canceled or t.auto_canceled > 0,
    t.delivered > 0,
    t.pending_errors < 4,
    t' = {
      ...t,
      pending_errors: t.pending_errors + 1,
      delivered: t.delivered - 1,
      reply: "Ok",
      lastAction: "rearm",
      prevShields: t.shields,
      prevBlocked: t.blocked,
      prevUserCanceled: t.user_canceled,
      prevPendingErrors: t.pending_errors,
      prevDelivered: t.delivered,
    },
  }

  // zio.beginShield(): increments counted shield nesting depth.
  action enter = all {
    not(t.parked),
    t.shields < 2,
    t' = {
      ...t,
      shields: t.shields + 1,
      reply: "Ok",
      lastAction: "enter",
      prevShields: t.shields,
      prevBlocked: t.blocked,
      prevUserCanceled: t.user_canceled,
      prevPendingErrors: t.pending_errors,
      prevDelivered: t.delivered,
    },
  }

  // zio.endShield(): decrements counted shield nesting depth.
  action leave = all {
    not(t.parked),
    t.shields > 0,
    t' = {
      ...t,
      shields: t.shields - 1,
      reply: "Ok",
      lastAction: "leave",
      prevShields: t.shields,
      prevBlocked: t.blocked,
      prevUserCanceled: t.user_canceled,
      prevPendingErrors: t.pending_errors,
      prevDelivered: t.delivered,
    },
  }

  // std.Io.swapCancelProtection(.blocked): sets protected mode and returns
  // the previous mode, orthogonal to counted beginShield/endShield.
  action block = all {
    not(t.parked),
    t' = {
      ...t,
      blocked: true,
      reply: if (t.blocked) "Blocked" else "Unblocked",
      lastAction: "block",
      prevShields: t.shields,
      prevBlocked: t.blocked,
      prevUserCanceled: t.user_canceled,
      prevPendingErrors: t.pending_errors,
      prevDelivered: t.delivered,
    },
  }

  // std.Io.swapCancelProtection(.unblocked): clears protected mode and returns
  // the previous mode, orthogonal to counted beginShield/endShield.
  action unblock = all {
    not(t.parked),
    t' = {
      ...t,
      blocked: false,
      reply: if (t.blocked) "Blocked" else "Unblocked",
      lastAction: "unblock",
      prevShields: t.shields,
      prevBlocked: t.blocked,
      prevUserCanceled: t.user_canceled,
      prevPendingErrors: t.pending_errors,
      prevDelivered: t.delivered,
    },
  }

  // Task enters a cancelable wait: pre-park checkCancel() fails immediately if
  // unshielded with pending errors; otherwise parks in .waiting.
  action park = all {
    not(t.parked),
    if (not(shielded) and t.pending_errors > 0)
      t' = {
        ...t,
        pending_errors: t.pending_errors - 1,
        delivered: t.delivered + 1,
        parked: false,
        woken: false,
        reply: "Canceled",
        lastAction: "park",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      }
    else
      t' = {
        ...t,
        parked: true,
        woken: false,
        reply: "Parked",
        lastAction: "park",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      },
  }

  // A woken parked task resumes: post-park checkCancel() returns Canceled if
  // unshielded with pending errors, or Resumed if shielded (wait completes).
  action resumeParked = all {
    t.parked,
    t.woken,
    if (not(shielded) and t.pending_errors > 0)
      t' = {
        ...t,
        pending_errors: t.pending_errors - 1,
        delivered: t.delivered + 1,
        parked: false,
        woken: false,
        reply: "Canceled",
        lastAction: "resumeParked",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      }
    else
      t' = {
        ...t,
        parked: false,
        woken: false,
        reply: "Resumed",
        lastAction: "resumeParked",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      },
  }

  // AutoCancel timer fires (autoCancelCallback): always queues one pending
  // error and wakes a parked task; if shadowed by prior user_canceled, leaves
  // auto_canceled unchanged and clears triggered/fired.canceled, else records
  // delivered snapshot and increments auto_canceled.
  action autoFire = all {
    not(t.auto_armed),
    not(t.auto_triggered),
    t.auto_canceled == 0,
    t.pending_errors < 4,
    if (t.user_canceled)
      t' = {
        ...t,
        auto_armed: true,
        auto_triggered: false,
        auto_fired_canceled: false,
        auto_fired_delivered: t.delivered,
        pending_errors: t.pending_errors + 1,
        woken: if (t.parked) true else t.woken,
        reply: "Fired",
        lastAction: "autoFire",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      }
    else
      t' = {
        ...t,
        auto_armed: true,
        auto_triggered: true,
        auto_fired_canceled: true,
        auto_fired_delivered: t.delivered,
        auto_canceled: t.auto_canceled + 1,
        pending_errors: t.pending_errors + 1,
        woken: if (t.parked) true else t.woken,
        reply: "Fired",
        lastAction: "autoFire",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      },
  }

  // AutoCancel.check(error.Canceled): claims the auto-cancel as Timeout iff
  // triggered, not user-canceled, and auto_canceled > 0; user cancel wins.
  action autoCheck = all {
    not(t.parked),
    t.auto_armed or t.auto_triggered,
    if (t.auto_triggered and not(t.user_canceled) and t.auto_canceled > 0)
      t' = {
        ...t,
        auto_canceled: t.auto_canceled - 1,
        auto_triggered: false,
        reply: "Timeout",
        lastAction: "autoCheck",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      }
    else
      t' = {
        ...t,
        reply: "Canceled",
        lastAction: "autoCheck",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      },
  }

  // AutoCancel.clear(): settles the guard and calls retractAutoCancel when
  // fired.canceled and triggered remain set; retracts iff !user_canceled,
  // delivered == auto_fired_delivered, auto_canceled > 0, and pending_errors > 0.
  action autoClear = all {
    not(t.parked),
    t.auto_armed,
    if (
      t.auto_fired_canceled
      and t.auto_triggered
      and not(t.user_canceled)
      and t.delivered == t.auto_fired_delivered
      and t.auto_canceled > 0
      and t.pending_errors > 0
    )
      t' = {
        ...t,
        auto_armed: false,
        auto_fired_canceled: false,
        auto_triggered: false,
        auto_canceled: t.auto_canceled - 1,
        pending_errors: t.pending_errors - 1,
        reply: "Retracted",
        lastAction: "autoClear",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      }
    else
      t' = {
        ...t,
        auto_armed: false,
        auto_fired_canceled: false,
        reply: "Kept",
        lastAction: "autoClear",
        prevShields: t.shields,
        prevBlocked: t.blocked,
        prevUserCanceled: t.user_canceled,
        prevPendingErrors: t.pending_errors,
        prevDelivered: t.delivered,
      },
  }

  action step = any {
    request,
    cancelTask,
    check,
    rearm,
    enter,
    leave,
    block,
    unblock,
    park,
    resumeParked,
    autoFire,
    autoCheck,
    autoClear,
  }

  val allInvariants = all {
    // Bounds and structural consistency
    t.shields >= 0 and t.shields <= 2,
    t.pending_errors >= 0 and t.pending_errors <= 4,
    t.auto_canceled >= 0 and t.auto_canceled <= 1,
    t.delivered >= 0,
    not(t.parked) implies not(t.woken),
    t.auto_fired_canceled implies t.auto_armed,
    t.auto_triggered == (t.auto_canceled == 1),

    // Orthogonality of counted shields and std.Io cancel protection
    (t.lastAction == "block" or t.lastAction == "unblock") implies (t.shields == t.prevShields),
    (t.lastAction == "enter" or t.lastAction == "leave") implies (t.blocked == t.prevBlocked),

    // swapCancelProtection returns the previous protection mode
    (t.lastAction == "block" or t.lastAction == "unblock")
      implies (t.reply == (if (t.prevBlocked) "Blocked" else "Unblocked")),
    (t.lastAction == "block") implies t.blocked,
    (t.lastAction == "unblock") implies not(t.blocked),

    // User-cancel monotonicity, idempotence vs stacking, and AutoCancel priority
    t.user_canceled or not(t.prevUserCanceled),
    (t.lastAction == "request" and t.prevUserCanceled)
      implies (t.pending_errors == t.prevPendingErrors),
    (t.lastAction == "request" and not(t.prevUserCanceled))
      implies (t.user_canceled and t.pending_errors == t.prevPendingErrors + 1),
    (t.lastAction == "cancelTask")
      implies (t.user_canceled and t.pending_errors == t.prevPendingErrors + 1),
    (t.lastAction == "autoCheck" and t.user_canceled) implies (t.reply == "Canceled"),

    // Wake-on-cancel safety and park/resume postconditions
    (t.parked and not(t.woken) and (
      (t.lastAction == "request" and not(t.prevUserCanceled))
      or t.lastAction == "cancelTask"
      or t.lastAction == "autoFire"
    )) implies false,
    (t.lastAction == "park" and t.reply == "Parked")
      implies (t.parked and (t.pending_errors == 0 or shielded)),
    (t.lastAction == "park" and t.reply == "Canceled")
      implies (
        not(t.parked)
        and not(shielded)
        and t.pending_errors == t.prevPendingErrors - 1
        and t.delivered == t.prevDelivered + 1
      ),
    (t.lastAction == "resumeParked") implies not(t.parked),
    (t.lastAction == "resumeParked" and t.reply == "Canceled")
      implies (
        not(shielded)
        and t.pending_errors == t.prevPendingErrors - 1
        and t.delivered == t.prevDelivered + 1
      ),
    (t.lastAction == "resumeParked" and t.reply == "Resumed")
      implies (t.pending_errors == 0 or shielded),

    // Shield, checkCancel, and recancel postconditions
    (t.lastAction == "check" and t.reply == "Canceled")
      implies (
        not(shielded)
        and t.pending_errors == t.prevPendingErrors - 1
        and t.delivered == t.prevDelivered + 1
      ),
    (t.lastAction == "check" and t.reply == "Clear")
      implies (
        (t.pending_errors == 0 or shielded)
        and t.pending_errors == t.prevPendingErrors
        and t.delivered == t.prevDelivered
      ),
    (t.lastAction == "rearm")
      implies (
        (t.user_canceled or t.auto_canceled > 0)
        and t.pending_errors == t.prevPendingErrors + 1
        and t.delivered == t.prevDelivered - 1
      ),

    // AutoCancel retraction soundness
    (t.lastAction == "autoClear" and t.reply == "Retracted")
      implies (
        not(t.user_canceled)
        and t.delivered == t.auto_fired_delivered
        and t.pending_errors == t.prevPendingErrors - 1
        and t.auto_canceled == 0
      ),
    (t.lastAction == "autoClear" and t.reply == "Kept")
      implies (t.pending_errors == t.prevPendingErrors),
    (t.lastAction == "autoClear" and t.user_canceled) implies (t.reply == "Kept"),
  }

  run autocancelRetractAndRecancelTest = init.expect(allInvariants)
    .then(autoFire).expect(result == "Fired" and t.pending_errors == 1 and t.auto_canceled == 1 and allInvariants)
    .then(check).expect(result == "Canceled" and t.pending_errors == 0 and t.delivered == 1 and allInvariants)
    .then(rearm).expect(result == "Ok" and t.pending_errors == 1 and t.delivered == 0 and allInvariants)
    .then(autoClear).expect(result == "Retracted" and t.pending_errors == 0 and t.auto_canceled == 0 and allInvariants)
    .then(check).expect(result == "Clear" and snapshot == [0, 0, 0, 0, 0, 0] and allInvariants)

  run userCancelBeatsAutoCancelTest = init.expect(allInvariants)
    .then(autoFire).expect(result == "Fired" and t.auto_canceled == 1 and allInvariants)
    .then(request).expect(result == "Ok" and t.user_canceled and t.pending_errors == 2 and allInvariants)
    .then(autoCheck).expect(result == "Canceled" and t.auto_canceled == 1 and allInvariants)
    .then(autoClear).expect(result == "Kept" and t.pending_errors == 2 and allInvariants)
    .then(check).expect(result == "Canceled" and t.pending_errors == 1 and allInvariants)
    .then(check).expect(result == "Canceled" and t.pending_errors == 0 and t.delivered == 2 and allInvariants)

  run parkedWakeAndShieldTest = init.expect(allInvariants)
    .then(park).expect(result == "Parked" and t.parked and allInvariants)
    .then(request).expect(result == "Ok" and t.woken and allInvariants)
    .then(resumeParked).expect(result == "Canceled" and not(t.parked) and t.delivered == 1 and allInvariants)
    .then(enter).expect(t.shields == 1 and allInvariants)
    .then(block).expect(result == "Unblocked" and t.blocked and allInvariants)
    .then(cancelTask).expect(t.pending_errors == 1 and allInvariants)
    .then(unblock).expect(result == "Blocked" and not(t.blocked) and t.shields == 1 and allInvariants)
    .then(park).expect(result == "Parked" and t.parked and allInvariants)
    .then(cancelTask).expect(t.pending_errors == 2 and t.woken and allInvariants)
    .then(resumeParked).expect(result == "Resumed" and t.pending_errors == 2 and allInvariants)
    .then(leave).expect(t.shields == 0 and allInvariants)
    .then(park).expect(result == "Canceled" and not(t.parked) and t.pending_errors == 1 and t.delivered == 2 and allInvariants)
}
