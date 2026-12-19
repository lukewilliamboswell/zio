// One writer and one destination (`sub/dest`), staged either directly in the
// target directory (`stage`) or via a parent directory that opens and owns a
// subdirectory descriptor (`stageSub`). Destination state is absent (0), old
// file (1), new committed file (2), or a blocking directory (3). External
// actors may seed or remove the destination even while a temp file is staged,
// and the writer task may be canceled before `dispose`.
module atomic_file {
  var f: {
    dest: int,
    staged: bool,
    file_open: bool,
    owned_dir: bool,
    active: bool,
    canceled: bool,
    committed: bool,
    reply: str,
    lastAction: str,
    prevDest: int,
  }

  action init = f' = {
    dest: 0,
    staged: false,
    file_open: false,
    owned_dir: false,
    active: false,
    canceled: false,
    committed: false,
    reply: "Ok",
    lastAction: "init",
    prevDest: 0,
  }

  pure def bit(b: bool): int = if (b) 1 else 0
  val result = f.reply
  val snapshot = [f.dest, bit(f.staged), bit(f.file_open), bit(f.owned_dir), bit(f.canceled)]

  // External actor creates an old file at dest (allowed even while staged to
  // model the TOCTOU race between createAtomicFile and link).
  action seed = all {
    f.dest == 0,
    f' = { ...f, dest: 1, prevDest: f.dest, reply: "Ok", lastAction: "seed" },
  }

  // External actor creates a directory at dest, causing replace to fail with IsDir.
  action seedDir = all {
    f.dest == 0,
    f' = { ...f, dest: 3, prevDest: f.dest, reply: "Ok", lastAction: "seedDir" },
  }

  // External actor removes an existing file or directory at dest (not while the
  // current transaction holds a live committed state before dispose).
  action unseed = all {
    f.dest != 0, not(f.committed),
    f' = { ...f, dest: 0, prevDest: f.dest, reply: "Ok", lastAction: "unseed" },
  }

  // Stage a temp file directly in the target directory (borrowed dir FD).
  action stage = all {
    not(f.active), not(f.canceled),
    f' = {
      ...f,
      active: true, staged: true, file_open: true, owned_dir: false, committed: false,
      prevDest: f.dest, reply: "Ok", lastAction: "stage",
    },
  }

  // Stage a temp file via "sub/dest", opening an owned parent dir FD.
  action stageSub = all {
    not(f.active), not(f.canceled),
    f' = {
      ...f,
      active: true, staged: true, file_open: true, owned_dir: true, committed: false,
      prevDest: f.dest, reply: "Ok", lastAction: "stageSub",
    },
  }

  // Always closes the open temp file before attempting renamePreserve.
  // Restricted to dest != 3 because rename-preserve onto a directory differs
  // across OSes/filesystems (EEXIST vs EISDIR); replace models the IsDir path.
  action link = all {
    f.active, f.staged, not(f.canceled), f.dest != 3,
    if (f.dest == 0)
      f' = {
        ...f,
        dest: 2, staged: false, file_open: false, committed: true,
        prevDest: f.dest, reply: "Ok", lastAction: "link",
      }
    else
      f' = {
        ...f,
        file_open: false,
        prevDest: f.dest, reply: "PathAlreadyExists", lastAction: "link",
      },
  }

  // Always closes the open temp file before attempting rename. Fails with IsDir
  // when dest is a directory, leaving the temp file staged for dispose cleanup.
  action replace = all {
    f.active, f.staged, not(f.canceled),
    if (f.dest == 3)
      f' = {
        ...f,
        file_open: false,
        prevDest: f.dest, reply: "IsDir", lastAction: "replace",
      }
    else
      f' = {
        ...f,
        dest: 2, staged: false, file_open: false, committed: true,
        prevDest: f.dest, reply: "Ok", lastAction: "replace",
      },
  }

  // Deliver a pending cancellation to the writer task.
  action cancelTask = all {
    not(f.canceled),
    f' = { ...f, canceled: true, prevDest: f.dest, reply: "Ok", lastAction: "cancelTask" },
  }

  // Uncancelable cleanup (AtomicFile.deinit): closes file FD, removes temp file
  // via deleteFileUncancelable, closes owned parent dir FD, preserves dest and
  // pending cancellation.
  action dispose = all {
    f.active,
    f' = {
      ...f,
      staged: false, file_open: false, owned_dir: false, active: false, committed: false,
      prevDest: f.dest, reply: "Ok", lastAction: "dispose",
    },
  }

  // Consume pending cancellation once no AtomicFile handle is active.
  action clearCancel = all {
    f.canceled, not(f.active),
    f' = { ...f, canceled: false, prevDest: f.dest, reply: "Ok", lastAction: "clearCancel" },
  }

  action step = any {
    seed, seedDir, unseed, stage, stageSub, link, replace, cancelTask, dispose, clearCancel,
  }

  val allInvariants = all {
    0 <= f.dest and f.dest <= 3,
    not(f.active) implies (not(f.staged) and not(f.file_open) and not(f.owned_dir) and not(f.committed)),
    f.committed implies (f.active and not(f.staged) and not(f.file_open) and f.dest == 2),
    f.file_open implies (f.active and f.staged),
    f.owned_dir implies f.active,
    (f.lastAction == "dispose") implies (f.dest == f.prevDest and not(f.staged) and not(f.file_open) and not(f.owned_dir)),
    (f.reply == "PathAlreadyExists") implies (f.staged and not(f.file_open) and f.dest == f.prevDest and f.dest != 0),
    (f.reply == "IsDir") implies (f.staged and not(f.file_open) and f.dest == 3),
  }

  run toctouRaceTest = init
    .then(stage).expect(snapshot == [0, 1, 1, 0, 0] and allInvariants)
    .then(seed).expect(snapshot == [1, 1, 1, 0, 0] and allInvariants)
    .then(link).expect(result == "PathAlreadyExists" and snapshot == [1, 1, 0, 0, 0] and allInvariants)
    .then(unseed).expect(snapshot == [0, 1, 0, 0, 0] and allInvariants)
    .then(link).expect(result == "Ok" and snapshot == [2, 0, 0, 0, 0] and allInvariants)
    .then(dispose).expect(snapshot == [2, 0, 0, 0, 0] and allInvariants)

  run failedReplaceCanceledDisposeTest = init
    .then(seedDir).expect(snapshot == [3, 0, 0, 0, 0] and allInvariants)
    .then(stageSub).expect(snapshot == [3, 1, 1, 1, 0] and allInvariants)
    .then(replace).expect(result == "IsDir" and snapshot == [3, 1, 0, 1, 0] and allInvariants)
    .then(cancelTask).expect(snapshot == [3, 1, 0, 1, 1] and allInvariants)
    .then(dispose).expect(snapshot == [3, 0, 0, 0, 1] and allInvariants)
    .then(clearCancel).expect(snapshot == [3, 0, 0, 0, 0] and allInvariants)

  run directReplaceReuseTest = init
    .then(seed).expect(snapshot == [1, 0, 0, 0, 0] and allInvariants)
    .then(stage).expect(snapshot == [1, 1, 1, 0, 0] and allInvariants)
    .then(replace).expect(result == "Ok" and snapshot == [2, 0, 0, 0, 0] and allInvariants)
    .then(dispose).expect(snapshot == [2, 0, 0, 0, 0] and allInvariants)
    .then(unseed).expect(snapshot == [0, 0, 0, 0, 0] and allInvariants)
    .then(stageSub).expect(snapshot == [0, 1, 1, 1, 0] and allInvariants)
    .then(link).expect(result == "Ok" and snapshot == [2, 0, 0, 1, 0] and allInvariants)
    .then(dispose).expect(snapshot == [2, 0, 0, 0, 0] and allInvariants)
}
