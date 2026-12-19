// Capacity-three bounded FIFO Channel with blocking parked senders/receivers,
// direct handoff (handoffOrder), admitSender, cancellation with recancel(),
// graceful/immediate close waking waiters, and open drain-and-reuse.
// Accepted sends are numbered from 1 so the FIFO oracle is independent of the ring buffer.
module channel {
  val CAP = 3

  var ch: {
    s0: int,
    s1: int,
    s2: int,
    count: int,
    closed: bool,
    sent: int,
    received: int,
    dropped: int,
    value: int,
    parked_senders: int,
    admitted_senders: int,
    sender_sent: bool,
    parked_receivers: int,
    woken_receivers: int,
    handoff_val: int,
    reply: str,
    lastAction: str,
  }

  val result = ch.reply
  val count = ch.count
  pure def bit(b: bool): int = if (b) 1 else 0
  val snapshot = [
    ch.value,
    count,
    bit(ch.closed),
    ch.parked_senders,
    ch.parked_receivers,
    bit(ch.handoff_val > 0 or ch.sender_sent),
  ]

  action init = ch' = {
    s0: 0,
    s1: 0,
    s2: 0,
    count: 0,
    closed: false,
    sent: 0,
    received: 0,
    dropped: 0,
    value: 0,
    parked_senders: 0,
    admitted_senders: 0,
    sender_sent: false,
    parked_receivers: 0,
    woken_receivers: 0,
    handoff_val: 0,
    reply: "Init",
    lastAction: "init",
  }

  // Non-blocking trySend: closed fails; direct handoff occurs only when buffer is
  // empty and a receiver is parked (handoffOrder); otherwise buffers up to CAP.
  action trySend =
    if (ch.closed)
      ch' = {
        ...ch,
        value: 0,
        reply: "Closed",
        lastAction: "trySend",
      }
    else if (count == 0 and ch.parked_receivers > 0)
      ch' = {
        ...ch,
        sent: ch.sent + 1,
        value: 0,
        parked_receivers: ch.parked_receivers - 1,
        woken_receivers: ch.woken_receivers + 1,
        handoff_val: ch.sent + 1,
        reply: "Sent",
        lastAction: "trySend",
      }
    else if (count < CAP) {
      val nextVal = ch.sent + 1
      ch' = {
        ...ch,
        s0: if (count == 0) nextVal else ch.s0,
        s1: if (count == 1) nextVal else ch.s1,
        s2: if (count == 2) nextVal else ch.s2,
        count: count + 1,
        sent: nextVal,
        value: 0,
        reply: "Sent",
        lastAction: "trySend",
      }
    }
    else
      ch' = {
        ...ch,
        value: 0,
        reply: "WouldBlock",
        lastAction: "trySend",
      }

  // Non-blocking tryReceive: pops head of buffer and, if open with a parked sender,
  // immediately admits the sender's item into the freed slot (admitSender).
  // Waits for an already-handed-off receiver to observe its value before popping
  // a newer buffered item, keeping observation order aligned with FIFO handoff order.
  action tryReceive = all {
    not(ch.handoff_val > 0 and count > 0),
    if (count > 0 and not(ch.closed) and ch.parked_senders > 0) {
      val nextVal = ch.sent + 1
      ch' = {
        ...ch,
        s0: if (count == 1) nextVal else ch.s1,
        s1: if (count == 1) 0 else if (count == 2) nextVal else ch.s2,
        s2: if (count == 3) nextVal else 0,
        sent: nextVal,
        received: ch.received + 1,
        value: ch.s0,
        parked_senders: ch.parked_senders - 1,
        admitted_senders: ch.admitted_senders + 1,
        sender_sent: true,
        reply: "Received",
        lastAction: "tryReceive",
      }
    } else if (count > 0)
      ch' = {
        ...ch,
        s0: ch.s1,
        s1: ch.s2,
        s2: 0,
        count: count - 1,
        received: ch.received + 1,
        value: ch.s0,
        reply: "Received",
        lastAction: "tryReceive",
      }
    else if (ch.closed)
      ch' = {
        ...ch,
        value: 0,
        reply: "Closed",
        lastAction: "tryReceive",
      }
    else
      ch' = {
        ...ch,
        value: 0,
        reply: "WouldBlock",
        lastAction: "tryReceive",
      },
  }

  // Blocking send when open and full: parks one sender in sender_queue.
  action parkSender = all {
    not(ch.closed),
    count == CAP,
    ch.parked_senders == 0,
    ch.admitted_senders == 0,
    ch' = {
      ...ch,
      parked_senders: 1,
      value: 0,
      reply: "Parked",
      lastAction: "parkSender",
    },
  }

  // Resumes an admitted or close-woken blocking sender.
  action resumeSender = all {
    ch.admitted_senders == 1,
    ch' = {
      ...ch,
      admitted_senders: 0,
      sender_sent: false,
      value: 0,
      reply: if (ch.sender_sent) "Sent" else "Closed",
      lastAction: "resumeSender",
    },
  }

  // Cancels a blocking sender: cleanly removed if still parked, or completes the
  // transfer and re-arms cancellation (recancel) if already admitted before cancel.
  action cancelSender = all {
    ch.parked_senders == 1 or (ch.admitted_senders == 1 and ch.sender_sent),
    if (ch.parked_senders == 1)
      ch' = {
        ...ch,
        parked_senders: 0,
        value: 0,
        reply: "Canceled",
        lastAction: "cancelSender",
      }
    else
      ch' = {
        ...ch,
        admitted_senders: 0,
        sender_sent: false,
        value: 0,
        reply: "SentRecanceled",
        lastAction: "cancelSender",
      },
  }

  // Blocking receive when open and empty: parks one receiver in receiver_queue.
  action parkReceiver = all {
    not(ch.closed),
    count == 0,
    ch.parked_receivers == 0,
    ch.woken_receivers == 0,
    ch' = {
      ...ch,
      parked_receivers: 1,
      value: 0,
      reply: "Parked",
      lastAction: "parkReceiver",
    },
  }

  // Resumes a direct-handoff or close-woken blocking receiver.
  action resumeReceiver = all {
    ch.woken_receivers == 1,
    if (ch.handoff_val > 0)
      ch' = {
        ...ch,
        received: ch.received + 1,
        value: ch.handoff_val,
        handoff_val: 0,
        woken_receivers: 0,
        reply: "Received",
        lastAction: "resumeReceiver",
      }
    else
      ch' = {
        ...ch,
        woken_receivers: 0,
        value: 0,
        reply: "Closed",
        lastAction: "resumeReceiver",
      },
  }

  // Cancels a blocking receiver: cleanly removed if still parked, or delivers the
  // direct-handoff item and re-arms cancellation (recancel) if claimed before cancel.
  action cancelReceiver = all {
    ch.parked_receivers == 1 or (ch.woken_receivers == 1 and ch.handoff_val > 0),
    if (ch.parked_receivers == 1)
      ch' = {
        ...ch,
        parked_receivers: 0,
        value: 0,
        reply: "Canceled",
        lastAction: "cancelReceiver",
      }
    else
      ch' = {
        ...ch,
        received: ch.received + 1,
        value: ch.handoff_val,
        handoff_val: 0,
        woken_receivers: 0,
        reply: "ReceivedRecanceled",
        lastAction: "cancelReceiver",
      },
  }

  // Graceful close: marks closed, preserves buffered items, wakes parked waiters
  // without overwriting already-claimed transfers.
  action graceful = all {
    not(ch.closed),
    ch' = {
      ...ch,
      closed: true,
      parked_senders: 0,
      admitted_senders: ch.admitted_senders + ch.parked_senders,
      parked_receivers: 0,
      woken_receivers: ch.woken_receivers + ch.parked_receivers,
      value: 0,
      reply: "Ok",
      lastAction: "graceful",
    },
  }

  // Immediate close: marks closed, discards buffered items, wakes parked waiters
  // without overwriting already-claimed transfers.
  action immediate = all {
    not(ch.closed) or count > 0,
    ch' = {
      ...ch,
      closed: true,
      dropped: ch.dropped + count,
      s0: 0,
      s1: 0,
      s2: 0,
      count: 0,
      parked_senders: 0,
      admitted_senders: ch.admitted_senders + ch.parked_senders,
      parked_receivers: 0,
      woken_receivers: ch.woken_receivers + ch.parked_receivers,
      value: 0,
      reply: "Ok",
      lastAction: "immediate",
    },
  }

  action step = any {
    trySend,
    tryReceive,
    parkSender,
    resumeSender,
    cancelSender,
    parkReceiver,
    resumeReceiver,
    cancelReceiver,
    graceful,
    immediate,
  }

  val allInvariants = all {
    // Buffer and waiter bounds
    0 <= count and count <= CAP,
    (count < 3) implies (ch.s2 == 0),
    (count < 2) implies (ch.s1 == 0),
    (count == 0) implies (ch.s0 == 0),
    0 <= ch.parked_senders and ch.parked_senders <= 1,
    0 <= ch.admitted_senders and ch.admitted_senders <= 1,
    ch.parked_senders + ch.admitted_senders <= 1,
    0 <= ch.parked_receivers and ch.parked_receivers <= 1,
    0 <= ch.woken_receivers and ch.woken_receivers <= 1,
    ch.parked_receivers + ch.woken_receivers <= 1,
    ch.sender_sent implies (ch.admitted_senders == 1),
    (ch.admitted_senders == 1 and not(ch.sender_sent)) implies ch.closed,
    (ch.handoff_val > 0) implies (ch.woken_receivers == 1 and ch.handoff_val == ch.received + 1),
    (ch.woken_receivers == 1 and ch.handoff_val == 0) implies ch.closed,
    ch.handoff_val >= 0,
    (ch.dropped > 0) implies (ch.closed and count == 0),
    // Exact item conservation across buffer, in-flight handoff, received, and dropped
    ch.sent == count + ch.received + ch.dropped + bit(ch.handoff_val > 0),
    // Strict FIFO correspondence
    (result == "Received" or result == "ReceivedRecanceled") implies (ch.value == ch.received and ch.value > 0),
    (result != "Received" and result != "ReceivedRecanceled") implies (ch.value == 0),
    if (ch.dropped == 0 and count > 0)
      (ch.s0 == ch.received + 1 + bit(ch.handoff_val > 0))
    else
      true,
    // Handoff and queue discipline (handoffOrder)
    (count > 0) implies (ch.parked_receivers == 0),
    (count < CAP) implies (ch.parked_senders == 0),
    ch.closed implies (ch.parked_senders == 0 and ch.parked_receivers == 0),
    // Action-specific postconditions
    (ch.lastAction == "tryReceive" and result == "Closed") implies (ch.closed and count == 0),
    (ch.lastAction == "tryReceive" and result == "WouldBlock") implies (not(ch.closed) and count == 0),
    (ch.lastAction == "trySend" and result == "WouldBlock") implies (not(ch.closed) and count == CAP),
    (ch.lastAction == "trySend" and result == "Closed") implies ch.closed,
  }

  run openDrainAndReuseTest = init.expect(allInvariants)
    .then(trySend).then(trySend).then(trySend)
    .expect(result == "Sent" and snapshot == [0, 3, 0, 0, 0, 0] and allInvariants)
    .then(trySend).expect(result == "WouldBlock" and snapshot == [0, 3, 0, 0, 0, 0] and allInvariants)
    .then(tryReceive).expect(result == "Received" and ch.value == 1 and allInvariants)
    .then(tryReceive).expect(result == "Received" and ch.value == 2 and allInvariants)
    .then(tryReceive).expect(result == "Received" and ch.value == 3 and snapshot == [3, 0, 0, 0, 0, 0] and allInvariants)
    .then(tryReceive).expect(result == "WouldBlock" and snapshot == [0, 0, 0, 0, 0, 0] and allInvariants)
    .then(trySend).then(trySend)
    .expect(result == "Sent" and snapshot == [0, 2, 0, 0, 0, 0] and allInvariants)
    .then(tryReceive).expect(result == "Received" and ch.value == 4 and allInvariants)
    .then(tryReceive).expect(result == "Received" and ch.value == 5 and snapshot == [5, 0, 0, 0, 0, 0] and allInvariants)

  run parkedSenderAdmitRecancelAndDrainTest = init.expect(allInvariants)
    .then(trySend).then(trySend).then(trySend)
    .then(parkSender).expect(result == "Parked" and snapshot == [0, 3, 0, 1, 0, 0] and allInvariants)
    .then(tryReceive).expect(result == "Received" and snapshot == [1, 3, 0, 0, 0, 1] and allInvariants)
    .then(cancelSender).expect(result == "SentRecanceled" and snapshot == [0, 3, 0, 0, 0, 0] and allInvariants)
    .then(parkSender).expect(result == "Parked" and snapshot == [0, 3, 0, 1, 0, 0] and allInvariants)
    .then(graceful).expect(result == "Ok" and snapshot == [0, 3, 1, 0, 0, 0] and allInvariants)
    .then(resumeSender).expect(result == "Closed" and snapshot == [0, 3, 1, 0, 0, 0] and allInvariants)
    .then(tryReceive).expect(result == "Received" and ch.value == 2 and allInvariants)
    .then(tryReceive).expect(result == "Received" and ch.value == 3 and allInvariants)
    .then(tryReceive).expect(result == "Received" and ch.value == 4 and allInvariants)
    .then(tryReceive).expect(result == "Closed" and snapshot == [0, 0, 1, 0, 0, 0] and allInvariants)

  run parkedReceiverHandoffRecancelAndDiscardTest = init.expect(allInvariants)
    .then(parkReceiver).expect(result == "Parked" and snapshot == [0, 0, 0, 0, 1, 0] and allInvariants)
    .then(trySend).expect(result == "Sent" and snapshot == [0, 0, 0, 0, 0, 1] and allInvariants)
    .then(resumeReceiver).expect(result == "Received" and snapshot == [1, 0, 0, 0, 0, 0] and allInvariants)
    .then(parkReceiver).expect(result == "Parked" and snapshot == [0, 0, 0, 0, 1, 0] and allInvariants)
    .then(trySend).expect(result == "Sent" and snapshot == [0, 0, 0, 0, 0, 1] and allInvariants)
    .then(cancelReceiver).expect(result == "ReceivedRecanceled" and snapshot == [2, 0, 0, 0, 0, 0] and allInvariants)
    .then(trySend).then(trySend)
    .expect(result == "Sent" and snapshot == [0, 2, 0, 0, 0, 0] and allInvariants)
    .then(immediate).expect(result == "Ok" and ch.dropped == 2 and snapshot == [0, 0, 1, 0, 0, 0] and allInvariants)
    .then(tryReceive).expect(result == "Closed" and snapshot == [0, 0, 1, 0, 0, 0] and allInvariants)
}
