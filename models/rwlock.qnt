// RwLock with up to two active readers, one blocked reader on the mutex,
// one active/draining writer, and one queued second writer on the mutex.
// A writer acquires mutex and sets is_writing before waiting on the semaphore.
// The final reader posts a permit that either resumeWriter or cancelWriter drains.
module rwlock {
  var rw: {
    readers: int,
    blocked_readers: int,
    writing: bool,
    writer_phase: int,
    queued_writers: int,
    mutex_held: bool,
    permits: int,
    reply: str,
    lastAction: str,
  }

  val result = rw.reply
  pure def bit(b: bool): int = if (b) 1 else 0
  val snapshot = [rw.readers, rw.queued_writers, bit(rw.writing), rw.permits, rw.blocked_readers]

  action init = rw' = {
    readers: 0,
    blocked_readers: 0,
    writing: false,
    writer_phase: 0,
    queued_writers: 0,
    mutex_held: false,
    permits: 0,
    reply: "Init",
    lastAction: "init",
  }

  action tryRead = all {
    rw.mutex_held or rw.queued_writers == 0,
    rw.readers < 2 or rw.writing or rw.queued_writers > 0,
    if (rw.writing or rw.queued_writers > 0)
      rw' = { ...rw, reply: "Busy", lastAction: "tryRead" }
    else
      rw' = { ...rw, readers: rw.readers + 1, reply: "Acquired", lastAction: "tryRead" },
  }

  action lockShared = all {
    rw.mutex_held or rw.queued_writers == 0,
    if (rw.writing or rw.queued_writers > 0) all {
      rw.blocked_readers == 0,
      rw' = { ...rw, blocked_readers: 1, reply: "Parked", lastAction: "lockShared" },
    } else all {
      rw.readers < 2,
      rw' = { ...rw, readers: rw.readers + 1, reply: "Acquired", lastAction: "lockShared" },
    },
  }

  action cancelReader = all {
    rw.blocked_readers == 1,
    rw' = { ...rw, blocked_readers: 0, reply: "Canceled", lastAction: "cancelReader" },
  }

  action resumeReader = all {
    rw.blocked_readers == 1,
    not(rw.mutex_held),
    rw.queued_writers == 0,
    rw.readers < 2,
    rw' = {
      ...rw,
      blocked_readers: 0,
      readers: rw.readers + 1,
      reply: "Acquired",
      lastAction: "resumeReader",
    },
  }

  action releaseReader = all {
    rw.readers > 0,
    val wake = if (rw.readers == 1 and rw.writer_phase == 1) 1 else 0
    rw' = {
      ...rw,
      readers: rw.readers - 1,
      permits: rw.permits + wake,
      reply: "Released",
      lastAction: "releaseReader",
    },
  }

  action tryWrite = all {
    rw.mutex_held or rw.queued_writers == 0,
    if (rw.mutex_held or rw.readers > 0)
      rw' = { ...rw, reply: "Busy", lastAction: "tryWrite" }
    else
      rw' = {
        ...rw,
        writer_phase: 2,
        writing: true,
        mutex_held: true,
        reply: "Acquired",
        lastAction: "tryWrite",
      },
  }

  action lockWrite = all {
    rw.writer_phase == 0,
    rw.queued_writers == 0,
    if (rw.readers == 0)
      rw' = {
        ...rw,
        writer_phase: 2,
        writing: true,
        mutex_held: true,
        reply: "Acquired",
        lastAction: "lockWrite",
      }
    else
      rw' = {
        ...rw,
        writer_phase: 1,
        writing: true,
        mutex_held: true,
        reply: "Parked",
        lastAction: "lockWrite",
      },
  }

  action parkSecondWriter = all {
    rw.mutex_held,
    rw.queued_writers == 0,
    rw' = { ...rw, queued_writers: 1, reply: "Parked", lastAction: "parkSecondWriter" },
  }

  action cancelSecondWriter = all {
    rw.queued_writers == 1,
    rw' = { ...rw, queued_writers: 0, reply: "Canceled", lastAction: "cancelSecondWriter" },
  }

  action resumeSecondWriter = all {
    rw.queued_writers == 1,
    not(rw.mutex_held),
    if (rw.readers == 0)
      rw' = {
        ...rw,
        queued_writers: 0,
        writer_phase: 2,
        writing: true,
        mutex_held: true,
        reply: "Acquired",
        lastAction: "resumeSecondWriter",
      }
    else
      rw' = {
        ...rw,
        queued_writers: 0,
        writer_phase: 1,
        writing: true,
        mutex_held: true,
        reply: "Parked",
        lastAction: "resumeSecondWriter",
      },
  }

  action resumeWriter = all {
    rw.writer_phase == 1,
    rw.permits > 0,
    rw' = {
      ...rw,
      permits: rw.permits - 1,
      writer_phase: 2,
      reply: "Acquired",
      lastAction: "resumeWriter",
    },
  }

  action cancelWriter = all {
    rw.writer_phase == 1,
    val drain = if (rw.readers == 0) 1 else 0
    rw' = {
      ...rw,
      writer_phase: 0,
      writing: false,
      mutex_held: false,
      permits: rw.permits - drain,
      reply: "Canceled",
      lastAction: "cancelWriter",
    },
  }

  action releaseWriter = all {
    rw.writer_phase == 2,
    rw' = {
      ...rw,
      writer_phase: 0,
      writing: false,
      mutex_held: false,
      reply: "Released",
      lastAction: "releaseWriter",
    },
  }

  action step = any {
    tryRead,
    lockShared,
    cancelReader,
    resumeReader,
    releaseReader,
    tryWrite,
    lockWrite,
    parkSecondWriter,
    cancelSecondWriter,
    resumeSecondWriter,
    resumeWriter,
    cancelWriter,
    releaseWriter,
  }

  val allInvariants = all {
    0 <= rw.readers and rw.readers <= 2,
    0 <= rw.queued_writers and rw.queued_writers <= 1,
    0 <= rw.blocked_readers and rw.blocked_readers <= 1,
    0 <= rw.permits and rw.permits <= 1,
    0 <= rw.writer_phase and rw.writer_phase <= 2,
    (rw.writer_phase == 2) implies (rw.readers == 0),
    rw.mutex_held == (rw.writer_phase != 0),
    rw.writing == (rw.writer_phase != 0),
    rw.permits == (if (rw.writer_phase == 1 and rw.readers == 0) 1 else 0),
    (rw.lastAction == "tryRead" and rw.reply == "Acquired") implies (not(rw.writing) and rw.queued_writers == 0),
    (rw.lastAction == "lockShared" and rw.reply == "Acquired") implies (not(rw.writing) and rw.queued_writers == 0),
    (rw.reply == "Canceled" and rw.lastAction == "cancelWriter") implies (not(rw.writing) and not(rw.mutex_held) and rw.permits == 0),
    (rw.reply == "Canceled" and rw.lastAction == "cancelSecondWriter") implies (rw.queued_writers == 0),
  }

  run cancelAfterReleaseReuseTest = init.expect(allInvariants)
    .then(tryRead).expect(rw.readers == 1 and allInvariants)
    .then(lockWrite).expect(result == "Parked" and rw.writer_phase == 1 and allInvariants)
    .then(releaseReader).expect(rw.permits == 1 and allInvariants)
    .then(cancelWriter).expect(result == "Canceled" and rw.permits == 0 and allInvariants)
    .then(tryRead).expect(result == "Acquired" and rw.readers == 1 and allInvariants)
    .then(lockWrite).expect(result == "Parked" and rw.writer_phase == 1 and rw.permits == 0 and allInvariants)
    .then(tryRead).expect(result == "Busy" and allInvariants)
    .then(releaseReader).expect(rw.permits == 1 and allInvariants)
    .then(resumeWriter).expect(result == "Acquired" and rw.writer_phase == 2 and allInvariants)
    .then(releaseWriter).expect(result == "Released" and rw.writer_phase == 0 and allInvariants)

  run secondWriterCancelTest = init.expect(allInvariants)
    .then(tryRead).expect(rw.readers == 1 and allInvariants)
    .then(lockWrite).expect(result == "Parked" and rw.writer_phase == 1 and allInvariants)
    .then(parkSecondWriter).expect(result == "Parked" and rw.queued_writers == 1 and allInvariants)
    .then(tryRead).expect(result == "Busy" and allInvariants)
    .then(cancelSecondWriter).expect(result == "Canceled" and rw.queued_writers == 0 and allInvariants)
    .then(releaseReader).expect(rw.permits == 1 and allInvariants)
    .then(resumeWriter).expect(result == "Acquired" and rw.writer_phase == 2 and allInvariants)
    .then(releaseWriter).expect(result == "Released" and rw.writer_phase == 0 and allInvariants)
    .then(tryRead).expect(result == "Acquired" and rw.readers == 1 and allInvariants)
    .then(releaseReader).expect(result == "Released" and rw.readers == 0 and allInvariants)

  run blockingReaderTest = init.expect(allInvariants)
    .then(lockWrite).expect(result == "Acquired" and rw.writer_phase == 2 and allInvariants)
    .then(lockShared).expect(result == "Parked" and rw.blocked_readers == 1 and allInvariants)
    .then(cancelReader).expect(result == "Canceled" and rw.blocked_readers == 0 and allInvariants)
    .then(lockShared).expect(result == "Parked" and rw.blocked_readers == 1 and allInvariants)
    .then(releaseWriter).expect(result == "Released" and rw.writer_phase == 0 and allInvariants)
    .then(resumeReader).expect(result == "Acquired" and rw.readers == 1 and rw.blocked_readers == 0 and allInvariants)
    .then(releaseReader).expect(result == "Released" and rw.readers == 0 and allInvariants)

  run writerHandoffTest = init.expect(allInvariants)
    .then(lockWrite).expect(result == "Acquired" and rw.writer_phase == 2 and allInvariants)
    .then(parkSecondWriter).expect(result == "Parked" and rw.queued_writers == 1 and allInvariants)
    .then(releaseWriter).expect(result == "Released" and rw.writer_phase == 0 and rw.queued_writers == 1 and allInvariants)
    .then(resumeSecondWriter).expect(result == "Acquired" and rw.writer_phase == 2 and rw.queued_writers == 0 and allInvariants)
    .then(releaseWriter).expect(result == "Released" and rw.writer_phase == 0 and allInvariants)
    .then(lockShared).expect(result == "Acquired" and rw.readers == 1 and allInvariants)
    .then(lockWrite).expect(result == "Parked" and rw.writer_phase == 1 and allInvariants)
    .then(parkSecondWriter).expect(result == "Parked" and rw.queued_writers == 1 and allInvariants)
    .then(cancelWriter).expect(result == "Canceled" and rw.writer_phase == 0 and rw.queued_writers == 1 and allInvariants)
    .then(resumeSecondWriter).expect(result == "Parked" and rw.writer_phase == 1 and rw.queued_writers == 0 and allInvariants)
    .then(releaseReader).expect(rw.permits == 1 and allInvariants)
    .then(resumeWriter).expect(result == "Acquired" and rw.writer_phase == 2 and allInvariants)
    .then(releaseWriter).expect(result == "Released" and rw.writer_phase == 0 and allInvariants)
}
