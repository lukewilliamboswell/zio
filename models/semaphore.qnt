// Counting Semaphore with up to three waiters, FIFO queue identity, barging,
// while (permits == 0) re-parking, head/tail cancellation, permit cascades,
// and Condition + Semaphore double-signaling on cancel-after-signal.
module semaphore {
  var s: {
    permits: int,
    q0: int,
    q1: int,
    q2: int,
    q_len: int,
    sig0: int,
    sig1: int,
    sig2: int,
    sig_len: int,
    posted: int,
    acquired: int,
    reply: str,
    lastAction: str,
  }

  val result = s.reply
  val waiting = s.q_len + s.sig_len
  val snapshot = [s.permits, s.q_len, s.sig_len, s.acquired]

  pure def contains3(a0: int, a1: int, a2: int, len: int, x: int): bool =
    (len >= 1 and a0 == x) or (len >= 2 and a1 == x) or (len == 3 and a2 == x)

  pure def allocId(
    q0: int, q1: int, q2: int,
    sig0: int, sig1: int, sig2: int
  ): int =
    if (q0 != 1 and q1 != 1 and q2 != 1 and sig0 != 1 and sig1 != 1 and sig2 != 1) 1
    else if (q0 != 2 and q1 != 2 and q2 != 2 and sig0 != 2 and sig1 != 2 and sig2 != 2) 2
    else 3

  pure def distinct3(a0: int, a1: int, a2: int, len: int): bool =
    if (len <= 1) true
    else if (len == 2) a0 != a1
    else a0 != a1 and a0 != a2 and a1 != a2

  pure def disjoint3(
    a0: int, a1: int, a2: int, a_len: int,
    b0: int, b1: int, b2: int, b_len: int
  ): bool =
    ((a_len < 1) or not(contains3(b0, b1, b2, b_len, a0)))
      and ((a_len < 2) or not(contains3(b0, b1, b2, b_len, a1)))
      and ((a_len < 3) or not(contains3(b0, b1, b2, b_len, a2)))

  action init = s' = {
    permits: 0,
    q0: 0,
    q1: 0,
    q2: 0,
    q_len: 0,
    sig0: 0,
    sig1: 0,
    sig2: 0,
    sig_len: 0,
    posted: 0,
    acquired: 0,
    reply: "Init",
    lastAction: "init",
  }

  // A caller enters wait()/waitTimeout(.none) with no permits and parks on the tail.
  action park = all {
    s.permits == 0,
    waiting < 3,
    {
      val id = allocId(s.q0, s.q1, s.q2, s.sig0, s.sig1, s.sig2)
      s' = {
        ...s,
        q0: if (s.q_len == 0) id else s.q0,
        q1: if (s.q_len == 1) id else s.q1,
        q2: if (s.q_len == 2) id else s.q2,
        q_len: s.q_len + 1,
        reply: "Parked",
        lastAction: "park",
      }
    },
  }

  // Semaphore.post increments permits and wakes the head of cond.wait_queue.
  action post = all {
    s.permits < 3,
    {
      val move = s.q_len > 0
      s' = {
        ...s,
        permits: s.permits + 1,
        posted: s.posted + 1,
        q0: if (move) s.q1 else s.q0,
        q1: if (move) s.q2 else s.q1,
        q2: if (move) 0 else s.q2,
        q_len: if (move) s.q_len - 1 else s.q_len,
        sig0: if (move and s.sig_len == 0) s.q0 else s.sig0,
        sig1: if (move and s.sig_len == 1) s.q0 else s.sig1,
        sig2: if (move and s.sig_len == 2) s.q0 else s.sig2,
        sig_len: if (move) s.sig_len + 1 else s.sig_len,
        reply: "Posted",
        lastAction: "post",
      }
    },
  }

  // A new caller steals an available permit even while signaled waiters are pending,
  // and cascades a signal if permits remain positive (Semaphore.zig:88-90).
  action barge = all {
    s.permits > 0,
    {
      val p = s.permits - 1
      val move = p > 0 and s.q_len > 0
      s' = {
        ...s,
        permits: p,
        acquired: s.acquired + 1,
        q0: if (move) s.q1 else s.q0,
        q1: if (move) s.q2 else s.q1,
        q2: if (move) 0 else s.q2,
        q_len: if (move) s.q_len - 1 else s.q_len,
        sig0: if (move and s.sig_len == 0) s.q0 else s.sig0,
        sig1: if (move and s.sig_len == 1) s.q0 else s.sig1,
        sig2: if (move and s.sig_len == 2) s.q0 else s.sig2,
        sig_len: if (move) s.sig_len + 1 else s.sig_len,
        reply: "Acquired",
        lastAction: "barge",
      }
    },
  }

  // The oldest signaled waiter resumes: acquires if permits > 0 (cascading if
  // permits remain > 0), or re-parks onto the tail via while (self.permits == 0).
  action resume = all {
    s.sig_len > 0,
    if (s.permits > 0) {
      val p = s.permits - 1
      val rs_len = s.sig_len - 1
      val move = p > 0 and s.q_len > 0
      s' = {
        ...s,
        permits: p,
        acquired: s.acquired + 1,
        q0: if (move) s.q1 else s.q0,
        q1: if (move) s.q2 else s.q1,
        q2: if (move) 0 else s.q2,
        q_len: if (move) s.q_len - 1 else s.q_len,
        sig0: if (move and rs_len == 0) s.q0 else s.sig1,
        sig1: if (move and rs_len == 1) s.q0 else s.sig2,
        sig2: if (move and rs_len == 2) s.q0 else 0,
        sig_len: if (move) s.sig_len else rs_len,
        reply: "Acquired",
        lastAction: "resume",
      }
    } else
      s' = {
        ...s,
        q0: if (s.q_len == 0) s.sig0 else s.q0,
        q1: if (s.q_len == 1) s.sig0 else s.q1,
        q2: if (s.q_len == 2) s.sig0 else s.q2,
        q_len: s.q_len + 1,
        sig0: s.sig1,
        sig1: s.sig2,
        sig2: 0,
        sig_len: s.sig_len - 1,
        reply: "Reparked",
        lastAction: "resume",
      },
  }

  // The oldest signaled waiter is canceled before consuming its wake:
  // Condition.wait (!was_in_queue) transfers one wake from queue, and
  // Semaphore.wait signals one more if permits > 0.
  action cancelSignaled = all {
    s.sig_len > 0,
    {
      val rs_len = s.sig_len - 1
      val k = if (s.q_len == 0) 0 else if (s.permits > 0 and s.q_len >= 2) 2 else 1
      s' = {
        ...s,
        q0: if (k == 0) s.q0 else if (k == 1) s.q1 else s.q2,
        q1: if (k == 0) s.q1 else if (k == 1) s.q2 else 0,
        q2: if (k == 0) s.q2 else 0,
        q_len: s.q_len - k,
        sig0: if (k >= 1 and rs_len == 0) s.q0 else s.sig1,
        sig1: if (k >= 1 and rs_len == 1) s.q0 else if (k == 2 and rs_len == 0) s.q1 else s.sig2,
        sig2: if (k >= 1 and rs_len == 2) s.q0 else if (k == 2 and rs_len == 1) s.q1 else 0,
        sig_len: rs_len + k,
        reply: "Canceled",
        lastAction: "cancelSignaled",
      }
    },
  }

  // Cancel the tail waiter in cond.wait_queue (exercises WaitQueue.remove tail update).
  action cancelTail = all {
    s.q_len > 0,
    {
      val rq0 = if (s.q_len <= 1) 0 else s.q0
      val rq1 = if (s.q_len <= 2) 0 else s.q1
      val move = s.permits > 0 and s.q_len > 1
      s' = {
        ...s,
        q0: if (move) rq1 else rq0,
        q1: if (move) 0 else rq1,
        q2: 0,
        q_len: if (move) s.q_len - 2 else s.q_len - 1,
        sig0: if (move and s.sig_len == 0) s.q0 else s.sig0,
        sig1: if (move and s.sig_len == 1) s.q0 else s.sig1,
        sig2: if (move and s.sig_len == 2) s.q0 else s.sig2,
        sig_len: if (move) s.sig_len + 1 else s.sig_len,
        reply: "Canceled",
        lastAction: "cancelTail",
      }
    },
  }

  // Cancel the head waiter in cond.wait_queue (exercises WaitQueue.remove head transfer).
  action cancelHead = all {
    s.q_len > 0,
    {
      val move = s.permits > 0 and s.q_len > 1
      s' = {
        ...s,
        q0: if (move) s.q2 else s.q1,
        q1: if (move) 0 else s.q2,
        q2: 0,
        q_len: if (move) s.q_len - 2 else s.q_len - 1,
        sig0: if (move and s.sig_len == 0) s.q1 else s.sig0,
        sig1: if (move and s.sig_len == 1) s.q1 else s.sig1,
        sig2: if (move and s.sig_len == 2) s.q1 else s.sig2,
        sig_len: if (move) s.sig_len + 1 else s.sig_len,
        reply: "Canceled",
        lastAction: "cancelHead",
      }
    },
  }

  // Semaphore.waitTimeout with a finite deadline: acquires immediately (with cascade)
  // if permits > 0, or times out cleanly when permits == 0.
  action timed =
    if (s.permits == 0)
      s' = { ...s, reply: "Timeout", lastAction: "timed" }
    else {
      val p = s.permits - 1
      val move = p > 0 and s.q_len > 0
      s' = {
        ...s,
        permits: p,
        acquired: s.acquired + 1,
        q0: if (move) s.q1 else s.q0,
        q1: if (move) s.q2 else s.q1,
        q2: if (move) 0 else s.q2,
        q_len: if (move) s.q_len - 1 else s.q_len,
        sig0: if (move and s.sig_len == 0) s.q0 else s.sig0,
        sig1: if (move and s.sig_len == 1) s.q0 else s.sig1,
        sig2: if (move and s.sig_len == 2) s.q0 else s.sig2,
        sig_len: if (move) s.sig_len + 1 else s.sig_len,
        reply: "Acquired",
        lastAction: "timed",
      }
    }

  action step = any {
    park,
    post,
    barge,
    resume,
    cancelSignaled,
    cancelTail,
    cancelHead,
    timed,
  }

  val allInvariants = all {
    0 <= s.permits and s.permits <= 3,
    0 <= s.q_len and 0 <= s.sig_len and waiting <= 3,
    0 <= s.q0 and s.q0 <= 3 and 0 <= s.q1 and s.q1 <= 3 and 0 <= s.q2 and s.q2 <= 3,
    0 <= s.sig0 and s.sig0 <= 3 and 0 <= s.sig1 and s.sig1 <= 3 and 0 <= s.sig2 and s.sig2 <= 3,
    (s.q_len < 3) implies (s.q2 == 0),
    (s.q_len < 2) implies (s.q1 == 0),
    (s.q_len == 0) implies (s.q0 == 0),
    (s.sig_len < 3) implies (s.sig2 == 0),
    (s.sig_len < 2) implies (s.sig1 == 0),
    (s.sig_len == 0) implies (s.sig0 == 0),
    s.posted == s.acquired + s.permits,
    (s.q_len > 0 and s.permits > 0) implies (s.sig_len > 0),
    distinct3(s.q0, s.q1, s.q2, s.q_len)
      and distinct3(s.sig0, s.sig1, s.sig2, s.sig_len)
      and disjoint3(s.q0, s.q1, s.q2, s.q_len, s.sig0, s.sig1, s.sig2, s.sig_len),
    (s.lastAction == "park" and s.reply == "Parked") implies (s.permits == 0 and s.q_len > 0),
    (s.lastAction == "resume" and s.reply == "Reparked") implies (s.permits == 0 and s.q_len > 0),
    (s.lastAction == "barge" and s.reply == "Acquired") implies (s.acquired > 0),
    (s.lastAction == "timed" and s.reply == "Timeout") implies (s.permits == 0),
  }

  run bargeAndReparkTest = init.expect(allInvariants)
    .then(park).expect(result == "Parked" and snapshot == [0, 1, 0, 0] and allInvariants)
    .then(post).expect(result == "Posted" and snapshot == [1, 0, 1, 0] and allInvariants)
    .then(barge).expect(result == "Acquired" and snapshot == [0, 0, 1, 1] and allInvariants)
    .then(resume).expect(result == "Reparked" and s.q_len == 1 and s.q0 == 1 and snapshot == [0, 1, 0, 1] and allInvariants)
    .then(post).expect(result == "Posted" and snapshot == [1, 0, 1, 1] and allInvariants)
    .then(resume).expect(result == "Acquired" and snapshot == [0, 0, 0, 2] and allInvariants)
    .then(timed).expect(result == "Timeout" and snapshot == [0, 0, 0, 2] and allInvariants)

  run tailCancelAndCascadeTest = init.expect(allInvariants)
    .then(park).then(park).then(park).expect(s.q_len == 3 and s.q0 == 1 and s.q1 == 2 and s.q2 == 3 and allInvariants)
    .then(cancelTail).expect(result == "Canceled" and s.q_len == 2 and s.q0 == 1 and s.q1 == 2 and snapshot == [0, 2, 0, 0] and allInvariants)
    .then(park).expect(result == "Parked" and s.q_len == 3 and s.q0 == 1 and s.q1 == 2 and s.q2 == 3 and snapshot == [0, 3, 0, 0] and allInvariants)
    .then(cancelHead).expect(result == "Canceled" and s.q_len == 2 and s.q0 == 2 and s.q1 == 3 and snapshot == [0, 2, 0, 0] and allInvariants)
    .then(park).expect(result == "Parked" and s.q_len == 3 and s.q0 == 2 and s.q1 == 3 and s.q2 == 1 and snapshot == [0, 3, 0, 0] and allInvariants)
    .then(post).expect(s.q_len == 2 and s.q0 == 3 and s.q1 == 1 and s.sig_len == 1 and s.sig0 == 2 and allInvariants)
    .then(post).expect(s.q_len == 1 and s.q0 == 1 and s.sig_len == 2 and s.sig0 == 2 and s.sig1 == 3 and allInvariants)
    .then(barge).expect(result == "Acquired" and s.q_len == 0 and s.sig_len == 3 and s.sig0 == 2 and s.sig1 == 3 and s.sig2 == 1 and snapshot == [1, 0, 3, 1] and allInvariants)
    .then(resume).expect(result == "Acquired" and s.sig_len == 2 and s.sig0 == 3 and s.sig1 == 1 and snapshot == [0, 0, 2, 2] and allInvariants)
    .then(resume).expect(result == "Reparked" and s.q_len == 1 and s.q0 == 3 and s.sig_len == 1 and s.sig0 == 1 and allInvariants)
    .then(resume).expect(result == "Reparked" and s.q_len == 2 and s.q0 == 3 and s.q1 == 1 and s.sig_len == 0 and allInvariants)
    .then(post).then(resume).expect(result == "Acquired" and s.q_len == 1 and s.q0 == 1 and snapshot == [0, 1, 0, 3] and allInvariants)
    .then(post).then(resume).expect(result == "Acquired" and snapshot == [0, 0, 0, 4] and allInvariants)

  run cancelAfterSignalThreeWaitersTest = init.expect(allInvariants)
    .then(park).then(park).then(park).expect(s.q_len == 3 and s.q0 == 1 and s.q1 == 2 and s.q2 == 3 and allInvariants)
    .then(post).expect(s.q_len == 2 and s.q0 == 2 and s.q1 == 3 and s.sig_len == 1 and s.sig0 == 1 and snapshot == [1, 2, 1, 0] and allInvariants)
    .then(cancelSignaled).expect(result == "Canceled" and s.q_len == 0 and s.sig_len == 2 and s.sig0 == 2 and s.sig1 == 3 and snapshot == [1, 0, 2, 0] and allInvariants)
    .then(resume).expect(result == "Acquired" and s.sig_len == 1 and s.sig0 == 3 and snapshot == [0, 0, 1, 1] and allInvariants)
    .then(resume).expect(result == "Reparked" and s.q_len == 1 and s.q0 == 3 and s.sig_len == 0 and snapshot == [0, 1, 0, 1] and allInvariants)
    .then(post).expect(s.sig_len == 1 and s.sig0 == 3 and snapshot == [1, 0, 1, 1] and allInvariants)
    .then(resume).expect(result == "Acquired" and snapshot == [0, 0, 0, 2] and allInvariants)
}
