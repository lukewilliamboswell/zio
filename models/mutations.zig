const Mutation = struct {
    model: []const u8,
    fault: []const u8,
    path: []const u8,
    before: []const u8,
    after: []const u8,
};

pub const cases = [_]Mutation{
    // async_notify
    .{
        .model = "async_notify",
        .fault = "carry cancellation into the next add",
        .path = "src/ev/loop.zig",
        .before = "const canceled_before_add = old.phase == .new and old.cancel_requested;",
        .after = "const canceled_before_add = old.cancel_requested;",
    },
    .{
        .model = "async_notify",
        .fault = "drop a latched notification on cancel",
        .path = "src/ev/loop.zig",
        .before = "async_handle.pending.fetchOr(.{ .disarmed = true }, .acq_rel)",
        .after = "async_handle.pending.swap(.{ .disarmed = true }, .acq_rel)",
    },
    .{
        .model = "async_notify",
        .fault = "skip retry wake when async notifier is busy",
        .path = "src/ev/loop.zig",
        .before = "if (retry) self.retryAsyncHandles();",
        .after = "if (false and retry) self.retryAsyncHandles();",
    },
    .{
        .model = "async_notify",
        .fault = "skip disarming armed async handles on loop deinit",
        .path = "src/ev/loop.zig",
        .before = "disarmAsync(completion.cast(Async));",
        .after = "if (false) disarmAsync(completion.cast(Async));",
    },

    // atomic_file
    .{
        .model = "atomic_file",
        .fault = "skip temp file cleanup when task is canceled",
        .path = "src/fs.zig",
        .before = "dir.deleteFileUncancelable(sub_path) catch |err| {",
        .after = "dir.deleteFile(sub_path) catch |err| {",
    },
    .{
        .model = "atomic_file",
        .fault = "leave staging file open across replace",
        .path = "src/fs.zig",
        .before = "    pub fn replace(self: *AtomicFile) ReplaceError!void {\n        if (self.file_open) {",
        .after = "    pub fn replace(self: *AtomicFile) ReplaceError!void {\n        if (false) {",
    },
    .{
        .model = "atomic_file",
        .fault = "drop owned parent directory flag for subdirectory atomic file",
        .path = "src/fs.zig",
        .before = "return atomicFileInit(std.Io.Dir.path.basename(dest_path), parent, true, options);",
        .after = "return atomicFileInit(std.Io.Dir.path.basename(dest_path), parent, false, options);",
    },

    // broadcast_channel
    .{
        .model = "broadcast_channel",
        .fault = "skip retained messages after lag",
        .path = "src/sync/broadcast_channel.zig",
        .before = "consumer.read_pos = self.write_pos -% self.capacity;\n            return error.Lagged;",
        .after = "consumer.read_pos = self.write_pos;\n            return error.Lagged;",
    },
    .{
        .model = "broadcast_channel",
        .fault = "replay history to new subscribers",
        .path = "src/sync/broadcast_channel.zig",
        .before = "return .{ .read_pos = self.write_pos };",
        .after = "return .{ .read_pos = 0 };",
    },
    .{
        .model = "broadcast_channel",
        .fault = "wake only one waiter on send",
        .path = "src/sync/broadcast_channel.zig",
        .before = "        if (self.write_idx == self.capacity) self.write_idx = 0;\n\n        var waiters = self.wait_queue.popAll();\n        self.mutex.unlock();\n\n        while (waiters.pop()) |node| {\n            Waiter.fromNode(node).signal();\n        }",
        .after = "        if (self.write_idx == self.capacity) self.write_idx = 0;\n\n        const waiter_node = self.wait_queue.pop();\n        self.mutex.unlock();\n\n        if (waiter_node) |node| {\n            Waiter.fromNode(node).signal();\n        }",
    },

    // channel
    .{
        .model = "channel",
        .fault = "read newest buffered value first",
        .path = "src/sync/channel.zig",
        .before = "self.elemPtr(self.head)[0..self.elem_size]",
        .after = "self.elemPtr((self.head + self.count - 1) % self.capacity)[0..self.elem_size]",
    },
    .{
        .model = "channel",
        .fault = "discard buffered items on graceful close",
        .path = "src/sync/channel.zig",
        .before = "if (mode == .immediate) {",
        .after = "if (mode == .graceful) {",
    },
    .{
        .model = "channel",
        .fault = "drop admitSender on tryReceive",
        .path = "src/sync/channel.zig",
        .before = "    fn tryReceive(self: *Self, elem_ptr: [*]u8) !void {\n        self.mutex.lockUncancelable();\n\n        if (self.count > 0) {\n            self.takeItem(elem_ptr);\n            const admitted = self.admitSender();",
        .after = "    fn tryReceive(self: *Self, elem_ptr: [*]u8) !void {\n        self.mutex.lockUncancelable();\n\n        if (self.count > 0) {\n            self.takeItem(elem_ptr);\n            const admitted: ?*WaitNode = null;",
    },
    .{
        .model = "channel",
        .fault = "drop recancel on claimed-then-canceled receive",
        .path = "src/sync/channel.zig",
        .before = "                waiter.wait(1, .no_cancel);\n                if (waiter.directTask()) |t| t.recancel();\n                return recv.getResult(&ctx);",
        .after = "                waiter.wait(1, .no_cancel);\n                return recv.getResult(&ctx);",
    },

    // completion_queue
    .{
        .model = "completion_queue",
        .fault = "never consume an interrupt",
        .path = "src/completion_queue.zig",
        .before = "self.interrupted = false;",
        .after = "self.interrupted = true;",
    },
    .{
        .model = "completion_queue",
        .fault = "discard results instead of keeping them on canceled wait",
        .path = "src/completion_queue.zig",
        .before = "self.cancelAll(.keep);",
        .after = "self.cancelAll(.discard);",
    },
    .{
        .model = "completion_queue",
        .fault = "leave already-completed op in queue on single-op cancel",
        .path = "src/completion_queue.zig",
        .before = "if (unlink(&self.completed, &c.group)) {",
        .after = "if (contains(&self.completed, &c.group)) {",
    },

    // rwlock
    .{
        .model = "rwlock",
        .fault = "leave a stale wake after writer cancellation",
        .path = "src/sync/RwLock.zig",
        .before = "if (prev & reader_mask == 0) {",
        .after = "if (prev & (reader_mask | is_writing) == 0) {",
    },
    .{
        .model = "rwlock",
        .fault = "leak writer count when second writer cancels on mutex",
        .path = "src/sync/RwLock.zig",
        .before = "_ = @atomicRmw(usize, &self.state, .Sub, writer, .seq_cst);",
        .after = "_ = @atomicRmw(usize, &self.state, .Add, 0, .seq_cst);",
    },
    .{
        .model = "rwlock",
        .fault = "wake draining writer before last reader releases",
        .path = "src/sync/RwLock.zig",
        .before = "if ((state & reader_mask == reader) and (state & is_writing != 0)) {",
        .after = "if ((state & reader_mask != 0) and (state & is_writing != 0)) {",
    },

    // semaphore
    .{
        .model = "semaphore",
        .fault = "report timeout as cancellation",
        .path = "src/sync/Semaphore.zig",
        .before = "error.Timeout => return error.Timeout,",
        .after = "error.Timeout => return error.Canceled,",
    },
    .{
        .model = "semaphore",
        .fault = "drop cancel-path signal in Semaphore.wait",
        .path = "src/sync/Semaphore.zig",
        .before = "        self.cond.wait(&self.mutex) catch {\n            // Wake another waiter to handle any race with permit availability\n            if (self.permits > 0) {\n                self.cond.signal();\n            }\n            return error.Canceled;\n        };",
        .after = "        self.cond.wait(&self.mutex) catch {\n            return error.Canceled;\n        };",
    },
    .{
        .model = "semaphore",
        .fault = "drop acquire-path permit cascade in Semaphore.wait",
        .path = "src/sync/Semaphore.zig",
        .before = "            return error.Canceled;\n        };\n    }\n\n    self.permits -= 1;\n    if (self.permits > 0) {\n        self.cond.signal();\n    }",
        .after = "            return error.Canceled;\n        };\n    }\n\n    self.permits -= 1;",
    },

    // task_cancel
    .{
        .model = "task_cancel",
        .fault = "ignore std.Io cancellation protection",
        .path = "src/task.zig",
        .before = "return @as(u8, @bitCast(self)) != 0;",
        .after = "return self.count != 0;",
    },
    .{
        .model = "task_cancel",
        .fault = "drop delivered decrement in recancel",
        .path = "src/task.zig",
        .before = "            status.pending_errors += 1;\n            status.delivered -%= 1;",
        .after = "            status.pending_errors += 1;",
    },
    .{
        .model = "task_cancel",
        .fault = "skip user-cancel priority in checkAutoCancel",
        .path = "src/task.zig",
        .before = "            // User cancellation has priority\n            if (status.user_canceled) return false;\n\n            // Check if there's an auto-cancel to consume",
        .after = "            // Check if there's an auto-cancel to consume",
    },
    .{
        .model = "task_cancel",
        .fault = "skip waking parked task in autoCancelCallback",
        .path = "src/autocancel.zig",
        .before = "    if (task) |t| t.wake();",
        .after = "    if (false) if (task) |t| t.wake();",
    },

    // task_group
    .{
        .model = "task_group",
        .fault = "reject reuse after cancellation",
        .path = "src/group.zig",
        .before = "if (group.isClosed()) return error.Closed;",
        .after = "if (group.isClosed() or group.isCanceled()) return error.Closed;",
    },
    .{
        .model = "task_group",
        .fault = "forget to close already failed or canceled group on late setFailFast",
        .path = "src/group.zig",
        .before = "            var new_state = state | fail_fast_bit;\n            if (state & (failed_bit | canceled_bit) != 0) new_state |= closed_bit;",
        .after = "            const new_state = state | fail_fast_bit;",
    },
    .{
        .model = "task_group",
        .fault = "drop errdefer group.cancel in Group.wait",
        .path = "src/group.zig",
        .before = "    pub fn wait(group: *Group) Cancelable!void {\n        errdefer group.cancel();",
        .after = "    pub fn wait(group: *Group) Cancelable!void {",
    },
};

pub const SpecMutation = struct {
    model: []const u8,
    fault: []const u8,
    before: []const u8,
    after: []const u8,
};

pub const spec_cases = [_]SpecMutation{
    // async_notify
    .{
        .model = "async_notify",
        .fault = "drop fired count on armed poll",
        .before = "        fired: h.fired + 1,\n        outcome: \"Fired\",",
        .after = "        fired: h.fired,\n        outcome: \"Fired\",",
    },
    .{
        .model = "async_notify",
        .fault = "skip waking loop when notifying an armed handle",
        .before = "    wake_async: h.wake_async or (h.phase == 1 and not(h.latched)),",
        .after = "    wake_async: h.wake_async,",
    },
    .{
        .model = "async_notify",
        .fault = "leave handle armed on loop deinit",
        .before = "      phase: if (h.phase == 1) 3 else h.phase,",
        .after = "      phase: h.phase,",
    },

    // atomic_file
    .{
        .model = "atomic_file",
        .fault = "leave staged file behind after replace",
        .before = "        dest: 2, staged: false, file_open: false, committed: true,\n        prevDest: f.dest, reply: \"Ok\", lastAction: \"replace\",",
        .after = "        dest: 2, staged: true, file_open: false, committed: true,\n        prevDest: f.dest, reply: \"Ok\", lastAction: \"replace\",",
    },
    .{
        .model = "atomic_file",
        .fault = "leave staging file open after link",
        .before = "        dest: 2, staged: false, file_open: false, committed: true,\n        prevDest: f.dest, reply: \"Ok\", lastAction: \"link\",",
        .after = "        dest: 2, staged: false, file_open: true, committed: true,\n        prevDest: f.dest, reply: \"Ok\", lastAction: \"link\",",
    },
    .{
        .model = "atomic_file",
        .fault = "leak owned directory handle on dispose",
        .before = "      staged: false, file_open: false, owned_dir: false, active: false, committed: false,",
        .after = "      staged: false, file_open: false, active: false, committed: false,",
    },

    // broadcast_channel
    .{
        .model = "broadcast_channel",
        .fault = "return zero value on tryReceiveA",
        .before = "        a: ch.a + 1,\n        value: slotAt(ch.slot0, ch.slot1, ch.slot2, readIdx(ch.write_idx, unread)),",
        .after = "        a: ch.a + 1,\n        value: 0,",
    },
    .{
        .model = "broadcast_channel",
        .fault = "wake only consumer A on send",
        .before = "        a_parked: if (ch.a_parked == 1) 2 else ch.a_parked,\n        b_parked: if (ch.b_parked == 1) 2 else ch.b_parked,\n        value: 0,\n        reply: \"Sent\",",
        .after = "        a_parked: if (ch.a_parked == 1) 2 else ch.a_parked,\n        b_parked: ch.b_parked,\n        value: 0,\n        reply: \"Sent\",",
    },
    .{
        .model = "broadcast_channel",
        .fault = "forget to wake parked waiters on close",
        .before = "      a_parked: if (ch.a_parked == 1) 2 else ch.a_parked,\n      b_parked: if (ch.b_parked == 1) 2 else ch.b_parked,\n      value: 0,\n      reply: \"Closed\",",
        .after = "      a_parked: ch.a_parked,\n      b_parked: ch.b_parked,\n      value: 0,\n      reply: \"Closed\",",
    },

    // channel
    .{
        .model = "channel",
        .fault = "skip received count on tryReceive",
        .before = "        count: count - 1,\n        received: ch.received + 1,\n        value: ch.s0,",
        .after = "        count: count - 1,\n        received: ch.received,\n        value: ch.s0,",
    },
    .{
        .model = "channel",
        .fault = "forget to wake parked receivers on graceful close",
        .before = "      parked_receivers: 0,\n      woken_receivers: ch.woken_receivers + ch.parked_receivers,\n      value: 0,\n      reply: \"Ok\",\n      lastAction: \"graceful\",",
        .after = "      parked_receivers: ch.parked_receivers,\n      woken_receivers: ch.woken_receivers,\n      value: 0,\n      reply: \"Ok\",\n      lastAction: \"graceful\",",
    },
    .{
        .model = "channel",
        .fault = "forget to count dropped items on immediate close",
        .before = "      dropped: ch.dropped + count,\n      s0: 0,",
        .after = "      dropped: ch.dropped,\n      s0: 0,",
    },

    // completion_queue
    .{
        .model = "completion_queue",
        .fault = "forget to remove op0 from pending on finish0",
        .before = "      op0: 2,\n      pq: qRemove0(q.pq),\n      rq: qPush0(q.rq),",
        .after = "      op0: 2,\n      pq: q.pq,\n      rq: qPush0(q.rq),",
    },
    .{
        .model = "completion_queue",
        .fault = "never consume interrupt in take",
        .before = "    else if (q.interrupted)\n      q' = {\n        ...q,\n        interrupted: false,\n        last_id: -1,\n        reply: \"Interrupted\",",
        .after = "    else if (q.interrupted)\n      q' = {\n        ...q,\n        last_id: -1,\n        reply: \"Interrupted\",",
    },
    .{
        .model = "completion_queue",
        .fault = "skip waking parked wait on finish0",
        .before = "      driver_wait: if (q.driver_wait == 1) 2 else q.driver_wait,\n      last_id: -1,\n      reply: \"Ok\",\n      lastAction: \"finish0\",",
        .after = "      driver_wait: q.driver_wait,\n      last_id: -1,\n      reply: \"Ok\",\n      lastAction: \"finish0\",",
    },

    // rwlock
    .{
        .model = "rwlock",
        .fault = "allow tryRead to acquire while writer holds lock",
        .before = "    if (rw.writing or rw.queued_writers > 0)\n      rw' = { ...rw, reply: \"Busy\", lastAction: \"tryRead\" }",
        .after = "    if (false)\n      rw' = { ...rw, reply: \"Busy\", lastAction: \"tryRead\" }",
    },
    .{
        .model = "rwlock",
        .fault = "allow tryWrite while readers hold shared lock",
        .before = "    if (rw.mutex_held or rw.readers > 0)\n      rw' = { ...rw, reply: \"Busy\", lastAction: \"tryWrite\" }",
        .after = "    if (rw.mutex_held)\n      rw' = { ...rw, reply: \"Busy\", lastAction: \"tryWrite\" }",
    },
    .{
        .model = "rwlock",
        .fault = "forget to post semaphore permit when last reader releases",
        .before = "    val wake = if (rw.readers == 1 and rw.writer_phase == 1) 1 else 0",
        .after = "    val wake = 0",
    },

    // semaphore
    .{
        .model = "semaphore",
        .fault = "skip acquired count on resume",
        .before = "        permits: p,\n        acquired: s.acquired + 1,\n        q0: if (move) s.q1 else s.q0,\n        q1: if (move) s.q2 else s.q1,\n        q2: if (move) 0 else s.q2,\n        q_len: if (move) s.q_len - 1 else s.q_len,\n        sig0: if (move and rs_len == 0) s.q0 else s.sig1,\n        sig1: if (move and rs_len == 1) s.q0 else s.sig2,\n        sig2: if (move and rs_len == 2) s.q0 else 0,\n        sig_len: if (move) s.sig_len else rs_len,\n        reply: \"Acquired\",\n        lastAction: \"resume\",",
        .after = "        permits: p,\n        acquired: s.acquired,\n        q0: if (move) s.q1 else s.q0,\n        q1: if (move) s.q2 else s.q1,\n        q2: if (move) 0 else s.q2,\n        q_len: if (move) s.q_len - 1 else s.q_len,\n        sig0: if (move and rs_len == 0) s.q0 else s.sig1,\n        sig1: if (move and rs_len == 1) s.q0 else s.sig2,\n        sig2: if (move and rs_len == 2) s.q0 else 0,\n        sig_len: if (move) s.sig_len else rs_len,\n        reply: \"Acquired\",\n        lastAction: \"resume\",",
    },
    .{
        .model = "semaphore",
        .fault = "forget to signal queued waiter on post",
        .before = "      val move = s.q_len > 0\n      s' = {\n        ...s,\n        permits: s.permits + 1,",
        .after = "      val move = false\n      s' = {\n        ...s,\n        permits: s.permits + 1,",
    },

    // task_cancel
    .{
        .model = "task_cancel",
        .fault = "skip delivered count on check cancel delivery",
        .before = "        pending_errors: t.pending_errors - 1,\n        delivered: t.delivered + 1,\n        reply: \"Canceled\",\n        lastAction: \"check\",",
        .after = "        pending_errors: t.pending_errors - 1,\n        delivered: t.delivered,\n        reply: \"Canceled\",\n        lastAction: \"check\",",
    },
    .{
        .model = "task_cancel",
        .fault = "drop idempotence of request",
        .before = "    else\n      t' = {\n        ...t,\n        reply: \"Ok\",\n        lastAction: \"request\",",
        .after = "    else\n      t' = {\n        ...t,\n        pending_errors: t.pending_errors + 1,\n        reply: \"Ok\",\n        lastAction: \"request\",",
    },

    // task_group
    .{
        .model = "task_group",
        .fault = "leave active children nonzero after drain",
        .before = "    completed: g.completed + g.active,\n    active: 0,\n    reply: \"Drained\",",
        .after = "    completed: g.completed + g.active,\n    reply: \"Drained\",",
    },
    .{
        .model = "task_group",
        .fault = "forget to close already failed or canceled group on late failFast",
        .before = "      fast: true,\n      closed: g.closed or g.failed or g.canceled,",
        .after = "      fast: true,\n      closed: g.closed,",
    },
};
