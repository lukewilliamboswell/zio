// Single-driver CompletionQueue with two named reusable operations (op0, op1),
// exact FIFO pending/ready queues, single-op cancel, non-blocking next(),
// parked blocking wait() with finish/close/interrupt wakeups, canceled wait()
// (closeAndKeepResults), timed take (waitTimeout), and cancelAll(.keep/.discard).
// Excludes parked select claims.
module completion_queue {
  // Compact 5-state FIFO queue encoding for 2 distinct ops {0, 1}:
  // 0 = [], 1 = [0], 2 = [1], 3 = [0, 1], 4 = [1, 0].
  var q: {
    op0: int,
    op1: int,
    pq: int,
    rq: int,
    closed: bool,
    interrupted: bool,
    driver_wait: int,
    last_id: int,
    submitted: int,
    delivered: int,
    dropped: int,
    reply: str,
    lastAction: str,
    prevClosed: bool,
    prevDrained: bool,
    prevInterrupted: bool,
  }

  pure def bit(b: bool): int = if (b) 1 else 0

  pure def qLen(x: int): int =
    if (x == 0) 0 else if (x <= 2) 1 else 2

  pure def qHead(x: int): int =
    if (x == 1 or x == 3) 0 else if (x == 2 or x == 4) 1 else -1

  pure def qHas0(x: int): bool =
    x == 1 or x == 3 or x == 4

  pure def qHas1(x: int): bool =
    x == 2 or x == 3 or x == 4

  pure def qPush0(x: int): int =
    if (x == 0) 1 else 4

  pure def qPush1(x: int): int =
    if (x == 0) 2 else 3

  pure def qPop(x: int): int =
    if (x == 3) 2 else if (x == 4) 1 else 0

  pure def qRemove0(x: int): int =
    if (x == 1) 0 else if (x == 3 or x == 4) 2 else x

  pure def qRemove1(x: int): int =
    if (x == 2) 0 else if (x == 3 or x == 4) 1 else x

  pure def qConcat(r: int, p: int): int =
    if (p == 0) r else if (r == 0) p else if (r == 1 and p == 2) 3 else 4

  val result = q.reply
  val pendingCount = bit(q.op0 == 1) + bit(q.op1 == 1)
  val readyCount = qLen(q.rq)
  val drained = q.closed and pendingCount == 0 and readyCount == 0
  val snapshot = [
    q.last_id,
    pendingCount,
    readyCount,
    bit(q.closed),
    bit(drained),
    q.driver_wait,
    bit(q.interrupted),
  ]

  action init = q' = {
    op0: 0,
    op1: 0,
    pq: 0,
    rq: 0,
    closed: false,
    interrupted: false,
    driver_wait: 0,
    last_id: -1,
    submitted: 0,
    delivered: 0,
    dropped: 0,
    reply: "Init",
    lastAction: "init",
    prevClosed: false,
    prevDrained: false,
    prevInterrupted: false,
  }

  // Thread-safe submit of op0; a bare submit does not wake a parked wait().
  action submit0 = all {
    q.op0 == 0,
    if (q.closed)
      q' = {
        ...q,
        last_id: -1,
        reply: "Rejected",
        lastAction: "submit0",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    else
      q' = {
        ...q,
        op0: 1,
        pq: qPush0(q.pq),
        submitted: q.submitted + 1,
        last_id: -1,
        reply: "Ok",
        lastAction: "submit0",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      },
  }

  // Thread-safe submit of op1; a bare submit does not wake a parked wait().
  action submit1 = all {
    q.op1 == 0,
    if (q.closed)
      q' = {
        ...q,
        last_id: -1,
        reply: "Rejected",
        lastAction: "submit1",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    else
      q' = {
        ...q,
        op1: 1,
        pq: qPush1(q.pq),
        submitted: q.submitted + 1,
        last_id: -1,
        reply: "Ok",
        lastAction: "submit1",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      },
  }

  // ownerCallback completes pending op0, appending to ready and waking a parked wait().
  action finish0 = all {
    q.op0 == 1,
    q' = {
      ...q,
      op0: 2,
      pq: qRemove0(q.pq),
      rq: qPush0(q.rq),
      driver_wait: if (q.driver_wait == 1) 2 else q.driver_wait,
      last_id: -1,
      reply: "Ok",
      lastAction: "finish0",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    },
  }

  // ownerCallback completes pending op1, appending to ready and waking a parked wait().
  action finish1 = all {
    q.op1 == 1,
    q' = {
      ...q,
      op1: 2,
      pq: qRemove1(q.pq),
      rq: qPush1(q.rq),
      driver_wait: if (q.driver_wait == 1) 2 else q.driver_wait,
      last_id: -1,
      reply: "Ok",
      lastAction: "finish1",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    },
  }

  // Single-op cq.cancel(&op0): unlinks from completed if ready, or cancels on the
  // loop and unlinks from completed once finished; op0 becomes idle/reusable again.
  action cancel0 = all {
    q.driver_wait == 0,
    q.op0 == 1 or q.op0 == 2,
    q' = {
      ...q,
      op0: 0,
      pq: qRemove0(q.pq),
      rq: qRemove0(q.rq),
      dropped: q.dropped + 1,
      last_id: -1,
      reply: "Ok",
      lastAction: "cancel0",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    },
  }

  // Non-blocking cq.next(): pops head of ready without consuming interrupt or returning Closed.
  action pollNext = all {
    q.driver_wait == 0,
    if (readyCount > 0) {
      val id = qHead(q.rq)
      q' = {
        ...q,
        op0: if (id == 0) 0 else q.op0,
        op1: if (id == 1) 0 else q.op1,
        rq: qPop(q.rq),
        delivered: q.delivered + 1,
        last_id: id,
        reply: "Completion",
        lastAction: "pollNext",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    } else
      q' = {
        ...q,
        last_id: -1,
        reply: "None",
        lastAction: "pollNext",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      },
  }

  // Blocking cq.wait() parks when takeLocked() returns .empty.
  action parkWait = all {
    q.driver_wait == 0,
    readyCount == 0,
    not(q.interrupted),
    not(q.closed and pendingCount == 0),
    q' = {
      ...q,
      driver_wait: 1,
      last_id: -1,
      reply: "Parked",
      lastAction: "parkWait",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    },
  }

  // Resumes a woken cq.wait() using exact takeLocked() priority:
  // (1) completed, (2) closed and pending empty, (3) interrupted, (4) re-park.
  action resumeWait = all {
    q.driver_wait == 2,
    if (readyCount > 0) {
      val id = qHead(q.rq)
      q' = {
        ...q,
        op0: if (id == 0) 0 else q.op0,
        op1: if (id == 1) 0 else q.op1,
        rq: qPop(q.rq),
        delivered: q.delivered + 1,
        driver_wait: 0,
        last_id: id,
        reply: "Completion",
        lastAction: "resumeWait",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    } else if (q.closed and pendingCount == 0)
      q' = {
        ...q,
        driver_wait: 0,
        last_id: -1,
        reply: "Closed",
        lastAction: "resumeWait",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    else if (q.interrupted)
      q' = {
        ...q,
        interrupted: false,
        driver_wait: 0,
        last_id: -1,
        reply: "Interrupted",
        lastAction: "resumeWait",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    else
      q' = {
        ...q,
        driver_wait: 1,
        last_id: -1,
        reply: "Parked",
        lastAction: "resumeWait",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      },
  }

  // Cancels a parked cq.wait(): executes closeAndKeepResults(), closing the queue
  // and canceling all pending operations in FIFO order while keeping their results.
  action cancelWait = all {
    q.driver_wait == 1,
    q' = {
      ...q,
      op0: if (q.op0 == 1) 2 else q.op0,
      op1: if (q.op1 == 1) 2 else q.op1,
      pq: 0,
      rq: qConcat(q.rq, q.pq),
      closed: true,
      driver_wait: 0,
      last_id: -1,
      reply: "Canceled",
      lastAction: "cancelWait",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    },
  }

  // Timed cq.waitTimeout() using exact takeLocked() priority:
  // (1) completed, (2) closed and pending empty, (3) interrupted, (4) timeout.
  action take = all {
    q.driver_wait == 0,
    if (readyCount > 0) {
      val id = qHead(q.rq)
      q' = {
        ...q,
        op0: if (id == 0) 0 else q.op0,
        op1: if (id == 1) 0 else q.op1,
        rq: qPop(q.rq),
        delivered: q.delivered + 1,
        last_id: id,
        reply: "Completion",
        lastAction: "take",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    } else if (q.closed and pendingCount == 0)
      q' = {
        ...q,
        last_id: -1,
        reply: "Closed",
        lastAction: "take",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    else if (q.interrupted)
      q' = {
        ...q,
        interrupted: false,
        last_id: -1,
        reply: "Interrupted",
        lastAction: "take",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      }
    else
      q' = {
        ...q,
        last_id: -1,
        reply: "Timeout",
        lastAction: "take",
        prevClosed: q.closed,
        prevDrained: drained,
        prevInterrupted: q.interrupted,
      },
  }

  // cq.close(): marks closed and wakes a parked wait() ONLY when pending is empty.
  action close = all {
    not(q.closed),
    q' = {
      ...q,
      closed: true,
      driver_wait: if (q.driver_wait == 1 and pendingCount == 0) 2 else q.driver_wait,
      last_id: -1,
      reply: "Ok",
      lastAction: "close",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    },
  }

  // cq.interrupt(): coalesces if already interrupted; ignored once closed with no pending ops.
  action interrupt = {
    val active = not(q.interrupted) and not(q.closed and pendingCount == 0)
    q' = {
      ...q,
      interrupted: if (active) true else q.interrupted,
      driver_wait: if (active and q.driver_wait == 1) 2 else q.driver_wait,
      last_id: -1,
      reply: "Ok",
      lastAction: "interrupt",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    }
  }

  // cq.cancelAll(.keep): cancels pending ops into ready in FIFO order; does not close queue.
  action keep = all {
    q.driver_wait == 0,
    q' = {
      ...q,
      op0: if (q.op0 == 1) 2 else q.op0,
      op1: if (q.op1 == 1) 2 else q.op1,
      pq: 0,
      rq: qConcat(q.rq, q.pq),
      last_id: -1,
      reply: "Ok",
      lastAction: "keep",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    },
  }

  // cq.cancelAll(.discard): cancels pending ops and drops all pending and ready results;
  // ops become idle/reusable again and queue stays open if it was open.
  action discard = all {
    q.driver_wait == 0,
    q' = {
      ...q,
      op0: 0,
      op1: 0,
      pq: 0,
      rq: 0,
      dropped: q.dropped + pendingCount + readyCount,
      last_id: -1,
      reply: "Ok",
      lastAction: "discard",
      prevClosed: q.closed,
      prevDrained: drained,
      prevInterrupted: q.interrupted,
    },
  }

  action step = any {
    submit0,
    submit1,
    finish0,
    finish1,
    cancel0,
    pollNext,
    parkWait,
    resumeWait,
    cancelWait,
    take,
    close,
    interrupt,
    keep,
    discard,
  }

  val allInvariants = all {
    // State bounds and queue encoding bounds
    0 <= q.op0 and q.op0 <= 2,
    0 <= q.op1 and q.op1 <= 2,
    0 <= q.driver_wait and q.driver_wait <= 2,
    0 <= q.pq and q.pq <= 4,
    0 <= q.rq and q.rq <= 4,
    // Exact-once and disjoint membership
    qLen(q.pq) == pendingCount,
    (q.op0 == 1) == qHas0(q.pq),
    (q.op1 == 1) == qHas1(q.pq),
    (q.op0 == 2) == qHas0(q.rq),
    (q.op1 == 2) == qHas1(q.rq),
    not(qHas0(q.pq) and qHas0(q.rq)),
    not(qHas1(q.pq) and qHas1(q.rq)),
    // Conservation
    q.submitted == pendingCount + readyCount + q.delivered + q.dropped,
    // Monotonicity / permanence
    q.closed or not(q.prevClosed),
    drained or not(q.prevDrained),
    // Completion identity
    (result == "Completion") implies (q.last_id == 0 or q.last_id == 1),
    (result != "Completion") implies (q.last_id == -1),
    // next() never consumes interrupt or reports Closed/Interrupted
    (q.lastAction == "pollNext") implies (
      q.interrupted == q.prevInterrupted and result != "Closed" and result != "Interrupted"
    ),
    // Priority and drain invariants
    (result == "Interrupted" or result == "Timeout") implies (
      readyCount == 0 and not(drained) and not(q.interrupted)
    ),
    (result == "Closed") implies (q.closed and pendingCount == 0 and readyCount == 0),
    (result == "Rejected") implies q.closed,
    (q.lastAction == "cancelWait") implies (q.closed and pendingCount == 0),
    // No lost wakeups while driver is parked in wait()
    (q.driver_wait == 1) implies (
      readyCount == 0 and not(q.interrupted) and not(q.closed and pendingCount == 0)
    ),
  }

  run fifoAndResubmitTest = init.expect(allInvariants)
    .then(submit0).expect(result == "Ok" and snapshot == [-1, 1, 0, 0, 0, 0, 0] and allInvariants)
    .then(submit1).expect(result == "Ok" and snapshot == [-1, 2, 0, 0, 0, 0, 0] and allInvariants)
    .then(finish1).expect(result == "Ok" and q.rq == 2 and allInvariants)
    .then(finish0).expect(result == "Ok" and q.rq == 4 and snapshot == [-1, 0, 2, 0, 0, 0, 0] and allInvariants)
    .then(take).expect(result == "Completion" and q.last_id == 1 and q.rq == 1 and allInvariants)
    .then(take).expect(result == "Completion" and q.last_id == 0 and q.rq == 0 and allInvariants)
    .then(submit0).expect(result == "Ok" and q.op0 == 1 and allInvariants)
    .then(finish0).expect(result == "Ok" and q.rq == 1 and allInvariants)
    .then(pollNext).expect(result == "Completion" and q.last_id == 0 and snapshot == [0, 0, 0, 0, 0, 0, 0] and allInvariants)

  run parkedWaitAndCancelWaitTest = init.expect(allInvariants)
    .then(submit0).expect(result == "Ok" and allInvariants)
    .then(parkWait).expect(result == "Parked" and snapshot == [-1, 1, 0, 0, 0, 1, 0] and allInvariants)
    .then(finish0).expect(result == "Ok" and snapshot == [-1, 0, 1, 0, 0, 2, 0] and allInvariants)
    .then(resumeWait).expect(result == "Completion" and q.last_id == 0 and snapshot == [0, 0, 0, 0, 0, 0, 0] and allInvariants)
    .then(submit0).expect(result == "Ok" and allInvariants)
    .then(parkWait).expect(result == "Parked" and snapshot == [-1, 1, 0, 0, 0, 1, 0] and allInvariants)
    .then(interrupt).expect(result == "Ok" and snapshot == [-1, 1, 0, 0, 0, 2, 1] and allInvariants)
    .then(resumeWait).expect(result == "Interrupted" and snapshot == [-1, 1, 0, 0, 0, 0, 0] and allInvariants)
    .then(parkWait).expect(result == "Parked" and snapshot == [-1, 1, 0, 0, 0, 1, 0] and allInvariants)
    .then(cancelWait).expect(result == "Canceled" and q.closed and q.rq == 1 and snapshot == [-1, 0, 1, 1, 0, 0, 0] and allInvariants)
    .then(take).expect(result == "Completion" and q.last_id == 0 and drained and allInvariants)
    .then(take).expect(result == "Closed" and snapshot == [-1, 0, 0, 1, 1, 0, 0] and allInvariants)

  run singleCancelCloseAndDrainedInterruptTest = init.expect(allInvariants)
    .then(submit0).then(submit1).expect(q.pq == 3 and allInvariants)
    .then(cancel0).expect(result == "Ok" and q.op0 == 0 and q.pq == 2 and allInvariants)
    .then(submit0).expect(result == "Ok" and q.pq == 4 and allInvariants)
    .then(finish1).then(finish0).expect(q.rq == 4 and allInvariants)
    .then(cancel0).expect(result == "Ok" and q.op0 == 0 and q.rq == 2 and allInvariants)
    .then(take).expect(result == "Completion" and q.last_id == 1 and q.rq == 0 and allInvariants)
    .then(parkWait).expect(result == "Parked" and snapshot == [-1, 0, 0, 0, 0, 1, 0] and allInvariants)
    .then(close).expect(result == "Ok" and snapshot == [-1, 0, 0, 1, 1, 2, 0] and allInvariants)
    .then(resumeWait).expect(result == "Closed" and snapshot == [-1, 0, 0, 1, 1, 0, 0] and allInvariants)
    .then(interrupt).expect(result == "Ok" and not(q.interrupted) and snapshot == [-1, 0, 0, 1, 1, 0, 0] and allInvariants)
    .then(submit0).expect(result == "Rejected" and snapshot == [-1, 0, 0, 1, 1, 0, 0] and allInvariants)
}
