// Two independent consumers (A uses tryReceive and blocking receive; B uses
// tryReceive, subscribe, and AsyncReceive/select) over a capacity-3 ring buffer
// with wait_queue broadcast (popAll), cancellation, lag, and close-with-drain.
module broadcast_channel {
  // a_parked / b_parked:
  //   0 = idle
  //   1 = parked in wait_queue
  //   2 = popped and signaled by send/close, awaiting resume
  var ch: {
    sent: int,
    write_idx: int,
    slot0: int,
    slot1: int,
    slot2: int,
    closed: bool,
    a: int,
    b: int,
    a_parked: int,
    b_parked: int,
    value: int,
    reply: str,
    lastAction: str,
    prevA: int,
    prevB: int,
    prevSent: int,
    prevClosed: bool,
    prevBParked: int,
  }

  pure def bit(flag: bool): int = if (flag) 1 else 0

  pure def readIdx(w: int, unread: int): int =
    if (w >= unread) w - unread else 3 - (unread - w)

  pure def slotAt(s0: int, s1: int, s2: int, idx: int): int =
    if (idx == 0) s0 else if (idx == 1) s1 else s2

  val result = ch.reply
  val snapshot = [ch.value, ch.sent, ch.a, ch.b, bit(ch.closed), ch.a_parked, ch.b_parked]

  action init = ch' = {
    sent: 0,
    write_idx: 0,
    slot0: 0,
    slot1: 0,
    slot2: 0,
    closed: false,
    a: 0,
    b: 0,
    a_parked: 0,
    b_parked: 0,
    value: 0,
    reply: "Init",
    lastAction: "init",
    prevA: 0,
    prevB: 0,
    prevSent: 0,
    prevClosed: false,
    prevBParked: 0,
  }

  action send =
    if (ch.closed)
      ch' = {
        ...ch,
        value: 0,
        reply: "Closed",
        lastAction: "send",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else {
      val nextVal = ch.sent + 1
      ch' = {
        ...ch,
        sent: nextVal,
        write_idx: if (ch.write_idx == 2) 0 else ch.write_idx + 1,
        slot0: if (ch.write_idx == 0) nextVal else ch.slot0,
        slot1: if (ch.write_idx == 1) nextVal else ch.slot1,
        slot2: if (ch.write_idx == 2) nextVal else ch.slot2,
        a_parked: if (ch.a_parked == 1) 2 else ch.a_parked,
        b_parked: if (ch.b_parked == 1) 2 else ch.b_parked,
        value: 0,
        reply: "Sent",
        lastAction: "send",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    }

  action tryReceiveA = all {
    ch.a_parked == 0,
    val unread = ch.sent - ch.a
    if (unread > 3)
      ch' = {
        ...ch,
        a: ch.sent - 3,
        value: 0,
        reply: "Lagged",
        lastAction: "tryReceiveA",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else if (unread == 0)
      ch' = {
        ...ch,
        value: 0,
        reply: if (ch.closed) "Closed" else "WouldBlock",
        lastAction: "tryReceiveA",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else
      ch' = {
        ...ch,
        a: ch.a + 1,
        value: slotAt(ch.slot0, ch.slot1, ch.slot2, readIdx(ch.write_idx, unread)),
        reply: "Received",
        lastAction: "tryReceiveA",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      },
  }

  action tryReceiveB = all {
    ch.b_parked == 0,
    val unread = ch.sent - ch.b
    if (unread > 3)
      ch' = {
        ...ch,
        b: ch.sent - 3,
        value: 0,
        reply: "Lagged",
        lastAction: "tryReceiveB",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else if (unread == 0)
      ch' = {
        ...ch,
        value: 0,
        reply: if (ch.closed) "Closed" else "WouldBlock",
        lastAction: "tryReceiveB",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else
      ch' = {
        ...ch,
        b: ch.b + 1,
        value: slotAt(ch.slot0, ch.slot1, ch.slot2, readIdx(ch.write_idx, unread)),
        reply: "Received",
        lastAction: "tryReceiveB",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      },
  }

  action parkReceiveA = all {
    ch.a_parked == 0,
    ch.a == ch.sent,
    not(ch.closed),
    ch' = {
      ...ch,
      a_parked: 1,
      value: 0,
      reply: "Parked",
      lastAction: "parkReceiveA",
      prevA: ch.a,
      prevB: ch.b,
      prevSent: ch.sent,
      prevClosed: ch.closed,
      prevBParked: ch.b_parked,
    },
  }

  action resumeReceiveA = all {
    ch.a_parked == 2,
    val unread = ch.sent - ch.a
    if (unread > 3)
      ch' = {
        ...ch,
        a: ch.sent - 3,
        a_parked: 0,
        value: 0,
        reply: "Lagged",
        lastAction: "resumeReceiveA",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else if (unread > 0)
      ch' = {
        ...ch,
        a: ch.a + 1,
        a_parked: 0,
        value: slotAt(ch.slot0, ch.slot1, ch.slot2, readIdx(ch.write_idx, unread)),
        reply: "Received",
        lastAction: "resumeReceiveA",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else if (ch.closed)
      ch' = {
        ...ch,
        a_parked: 0,
        value: 0,
        reply: "Closed",
        lastAction: "resumeReceiveA",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else
      ch' = {
        ...ch,
        a_parked: 1,
        value: 0,
        reply: "Parked",
        lastAction: "resumeReceiveA",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      },
  }

  action cancelReceiveA = all {
    ch.a_parked == 1 or ch.a_parked == 2,
    ch' = {
      ...ch,
      a_parked: 0,
      value: 0,
      reply: "Canceled",
      lastAction: "cancelReceiveA",
      prevA: ch.a,
      prevB: ch.b,
      prevSent: ch.sent,
      prevClosed: ch.closed,
      prevBParked: ch.b_parked,
    },
  }

  action parkSelectB = all {
    ch.b_parked == 0,
    ch.b == ch.sent,
    not(ch.closed),
    ch' = {
      ...ch,
      b_parked: 1,
      value: 0,
      reply: "Parked",
      lastAction: "parkSelectB",
      prevA: ch.a,
      prevB: ch.b,
      prevSent: ch.sent,
      prevClosed: ch.closed,
      prevBParked: ch.b_parked,
    },
  }

  action resumeSelectB = all {
    ch.b_parked == 2,
    val unread = ch.sent - ch.b
    if (unread > 3)
      ch' = {
        ...ch,
        b: ch.sent - 3,
        b_parked: 0,
        value: 0,
        reply: "Lagged",
        lastAction: "resumeSelectB",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else if (unread > 0)
      ch' = {
        ...ch,
        b: ch.b + 1,
        b_parked: 0,
        value: slotAt(ch.slot0, ch.slot1, ch.slot2, readIdx(ch.write_idx, unread)),
        reply: "Received",
        lastAction: "resumeSelectB",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else if (ch.closed)
      ch' = {
        ...ch,
        b_parked: 0,
        value: 0,
        reply: "Closed",
        lastAction: "resumeSelectB",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      }
    else
      ch' = {
        ...ch,
        b_parked: 0,
        value: 0,
        reply: "Unreachable",
        lastAction: "resumeSelectB",
        prevA: ch.a,
        prevB: ch.b,
        prevSent: ch.sent,
        prevClosed: ch.closed,
        prevBParked: ch.b_parked,
      },
  }

  action cancelSelectB = all {
    ch.b_parked == 1,
    ch' = {
      ...ch,
      b_parked: 0,
      value: 0,
      reply: "Canceled",
      lastAction: "cancelSelectB",
      prevA: ch.a,
      prevB: ch.b,
      prevSent: ch.sent,
      prevClosed: ch.closed,
      prevBParked: ch.b_parked,
    },
  }

  action subscribeB = all {
    ch.b_parked == 0,
    ch' = {
      ...ch,
      b: ch.sent,
      value: 0,
      reply: "Subscribed",
      lastAction: "subscribeB",
      prevA: ch.a,
      prevB: ch.b,
      prevSent: ch.sent,
      prevClosed: ch.closed,
      prevBParked: ch.b_parked,
    },
  }

  action close = all {
    not(ch.closed),
    ch' = {
      ...ch,
      closed: true,
      a_parked: if (ch.a_parked == 1) 2 else ch.a_parked,
      b_parked: if (ch.b_parked == 1) 2 else ch.b_parked,
      value: 0,
      reply: "Closed",
      lastAction: "close",
      prevA: ch.a,
      prevB: ch.b,
      prevSent: ch.sent,
      prevClosed: ch.closed,
      prevBParked: ch.b_parked,
    },
  }

  action step = any {
    send,
    tryReceiveA,
    tryReceiveB,
    parkReceiveA,
    resumeReceiveA,
    cancelReceiveA,
    parkSelectB,
    resumeSelectB,
    cancelSelectB,
    subscribeB,
    close,
  }

  val allInvariants = all {
    // Structural bounds.
    0 <= ch.a and ch.a <= ch.sent,
    0 <= ch.b and ch.b <= ch.sent,
    0 <= ch.write_idx and ch.write_idx < 3,
    0 <= ch.a_parked and ch.a_parked <= 2,
    0 <= ch.b_parked and ch.b_parked <= 2,

    // Drain-before-close: receivers only observe Closed once caught up.
    ((ch.lastAction == "tryReceiveA" or ch.lastAction == "resumeReceiveA") and ch.reply == "Closed") implies (ch.closed and ch.a == ch.sent),
    ((ch.lastAction == "tryReceiveB" or ch.lastAction == "resumeSelectB") and ch.reply == "Closed") implies (ch.closed and ch.b == ch.sent),
    (ch.lastAction == "send" and ch.reply == "Closed") implies (ch.closed and ch.sent == ch.prevSent),
    (ch.reply == "Closed") implies ch.closed,

    // Lag positioning and WouldBlock.
    ((ch.lastAction == "tryReceiveA" or ch.lastAction == "resumeReceiveA") and ch.reply == "Lagged") implies (ch.a == ch.sent - 3 and ch.a > ch.prevA),
    ((ch.lastAction == "tryReceiveB" or ch.lastAction == "resumeSelectB") and ch.reply == "Lagged") implies (ch.b == ch.sent - 3 and ch.b > ch.prevB),
    (ch.lastAction == "tryReceiveA" and ch.reply == "WouldBlock") implies (not(ch.closed) and ch.a == ch.sent),
    (ch.lastAction == "tryReceiveB" and ch.reply == "WouldBlock") implies (not(ch.closed) and ch.b == ch.sent),

    // Exact FIFO ring-buffer value correspondence.
    ((ch.lastAction == "tryReceiveA" or ch.lastAction == "resumeReceiveA") and ch.reply == "Received") implies (ch.value == ch.a and ch.value > 0 and ch.a == ch.prevA + 1),
    ((ch.lastAction == "tryReceiveB" or ch.lastAction == "resumeSelectB") and ch.reply == "Received") implies (ch.value == ch.b and ch.value > 0 and ch.b == ch.prevB + 1),
    (ch.reply != "Received") implies (ch.value == 0),

    // No spurious wake into select()/receive() (guards cancel cleanup).
    (ch.a_parked == 2) implies (ch.sent > ch.a or ch.closed),
    (ch.b_parked == 2) implies (ch.sent > ch.b or ch.closed),
    (ch.lastAction == "cancelReceiveA") implies (ch.b_parked == ch.prevBParked),
    ch.reply != "Unreachable",

    // Consumer isolation and monotonicity.
    ch.closed or not(ch.prevClosed),
    ch.sent >= ch.prevSent,
    (ch.lastAction == "tryReceiveA" or ch.lastAction == "resumeReceiveA") implies (ch.b == ch.prevB),
    (ch.lastAction == "tryReceiveB" or ch.lastAction == "resumeSelectB") implies (ch.a == ch.prevA),
    (ch.lastAction == "subscribeB") implies (ch.b == ch.sent and ch.a == ch.prevA),

    // Broadcast wake completeness: parked waiters cannot miss a send or close.
    (ch.a_parked == 1) implies (ch.a == ch.sent and not(ch.closed)),
    (ch.b_parked == 1) implies (ch.b == ch.sent and not(ch.closed)),
  }

  run lagAfterCloseCap3Test = init.expect(allInvariants)
    .then(tryReceiveA).expect(result == "WouldBlock" and snapshot == [0, 0, 0, 0, 0, 0, 0] and allInvariants)
    .then(send).then(send).then(send).then(send).expect(ch.sent == 4 and ch.write_idx == 1 and allInvariants)
    .then(close).expect(result == "Closed" and ch.closed and allInvariants)
    .then(send).expect(result == "Closed" and ch.sent == 4 and allInvariants)
    .then(tryReceiveA).expect(result == "Lagged" and snapshot == [0, 4, 1, 0, 1, 0, 0] and allInvariants)
    .then(tryReceiveA).expect(result == "Received" and ch.value == 2 and allInvariants)
    .then(tryReceiveA).expect(result == "Received" and ch.value == 3 and allInvariants)
    .then(tryReceiveA).expect(result == "Received" and ch.value == 4 and allInvariants)
    .then(tryReceiveA).expect(result == "Closed" and snapshot == [0, 4, 4, 0, 1, 0, 0] and allInvariants)

  run broadcastWakeBothTest = init.expect(allInvariants)
    .then(parkReceiveA).expect(result == "Parked" and ch.a_parked == 1 and allInvariants)
    .then(parkSelectB).expect(result == "Parked" and snapshot == [0, 0, 0, 0, 0, 1, 1] and allInvariants)
    .then(send).expect(result == "Sent" and snapshot == [0, 1, 0, 0, 0, 2, 2] and allInvariants)
    .then(resumeReceiveA).expect(result == "Received" and snapshot == [1, 1, 1, 0, 0, 0, 2] and allInvariants)
    .then(resumeSelectB).expect(result == "Received" and snapshot == [1, 1, 1, 1, 0, 0, 0] and allInvariants)
    .then(parkReceiveA).then(parkSelectB).expect(snapshot == [0, 1, 1, 1, 0, 1, 1] and allInvariants)
    .then(close).expect(result == "Closed" and snapshot == [0, 1, 1, 1, 1, 2, 2] and allInvariants)
    .then(resumeReceiveA).expect(result == "Closed" and snapshot == [0, 1, 1, 1, 1, 0, 2] and allInvariants)
    .then(resumeSelectB).expect(result == "Closed" and snapshot == [0, 1, 1, 1, 1, 0, 0] and allInvariants)

  run cancelReceiveNoSpuriousSelectWakeTest = init.expect(allInvariants)
    .then(parkReceiveA).expect(result == "Parked" and ch.a_parked == 1 and allInvariants)
    .then(send).expect(result == "Sent" and snapshot == [0, 1, 0, 0, 0, 2, 0] and allInvariants)
    .then(subscribeB).expect(result == "Subscribed" and snapshot == [0, 1, 0, 1, 0, 2, 0] and allInvariants)
    .then(parkSelectB).expect(result == "Parked" and snapshot == [0, 1, 0, 1, 0, 2, 1] and allInvariants)
    .then(cancelReceiveA).expect(result == "Canceled" and snapshot == [0, 1, 0, 1, 0, 0, 1] and allInvariants)
    .then(cancelSelectB).expect(result == "Canceled" and snapshot == [0, 1, 0, 1, 0, 0, 0] and allInvariants)
    .then(tryReceiveA).expect(result == "Received" and snapshot == [1, 1, 1, 1, 0, 0, 0] and allInvariants)
}
