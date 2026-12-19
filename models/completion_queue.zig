// SPDX-License-Identifier: MIT

const zio = @import("zio");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

const max_yields: usize = 500;

const Probe = struct {
    rec: *Recorder,
    cq: zio.CompletionQueue,
    events: [2]zio.ev.Async,
    driver_wait: i64 = 0,

    fn init(rec: *Recorder) Probe {
        return .{
            .rec = rec,
            .cq = zio.CompletionQueue.init(),
            .events = .{ .init(), .init() },
        };
    }

    fn deinit(self: *Probe) void {
        self.cq.cancelAll(.discard);
    }

    fn queueLen(queue: anytype) usize {
        var n: usize = 0;
        var node = queue.head;
        while (node) |cur| : (node = cur.next) {
            n += 1;
        }
        return n;
    }

    fn queueContains(queue: anytype, target: anytype) bool {
        var node = queue.head;
        while (node) |cur| : (node = cur.next) {
            if (cur == target) return true;
        }
        return false;
    }

    fn isCompleted(self: *Probe, idx: usize) bool {
        self.cq.mutex.lock();
        defer self.cq.mutex.unlock();
        return queueContains(&self.cq.completed, &self.events[idx].c.group);
    }

    fn completionId(self: *const Probe, c: *const zio.ev.Completion) i64 {
        if (c == &self.events[0].c) return 0;
        if (c == &self.events[1].c) return 1;
        return -2;
    }

    fn observe(self: *Probe, action: []const u8, result: []const u8, last_id: i64) void {
        self.cq.mutex.lock();
        const pending_count = queueLen(&self.cq.pending);
        const ready_count = queueLen(&self.cq.completed);
        const closed = self.cq.closed;
        const interrupted = self.cq.interrupted;
        self.cq.mutex.unlock();
        const drained = self.cq.isDrained();

        self.rec.step(action, result, &.{
            last_id,
            @intCast(pending_count),
            @intCast(ready_count),
            @intFromBool(closed),
            @intFromBool(drained),
            self.driver_wait,
            @intFromBool(interrupted),
        });
    }

    fn submit(self: *Probe, comptime idx: usize) !void {
        const action = if (idx == 0) "submit0" else "submit1";
        const result: []const u8 = blk: {
            self.cq.submit(&self.events[idx].c) catch |err| switch (err) {
                error.Closed => break :blk "Rejected",
                else => return err,
            };
            break :blk "Ok";
        };
        self.observe(action, result, -1);
    }

    fn finish(self: *Probe, comptime idx: usize) !void {
        const action = if (idx == 0) "finish0" else "finish1";
        const before_sig = self.cq.signal.load(.acquire);
        self.events[idx].notify();
        for (0..max_yields) |_| {
            if (self.isCompleted(idx)) {
                if (self.driver_wait == 1 and self.cq.signal.load(.acquire) != before_sig) {
                    self.driver_wait = 2;
                }
                self.observe(action, "Ok", -1);
                return;
            }
            try zio.yield();
        }
        self.observe(action, "TimedOut", -1);
    }

    fn cancel0(self: *Probe) void {
        self.cq.cancel(&self.events[0].c);
        self.observe("cancel0", "Ok", -1);
    }

    fn next(self: *Probe) void {
        if (self.cq.next()) |c| {
            self.observe("pollNext", "Completion", self.completionId(c));
        } else {
            self.observe("pollNext", "None", -1);
        }
    }

    fn take(self: *Probe) void {
        if (self.cq.waitTimeout(.fromMilliseconds(5))) |c| {
            self.observe("take", "Completion", self.completionId(c));
        } else |err| {
            self.observe("take", @errorName(err), -1);
        }
    }

    fn close(self: *Probe) void {
        const before_sig = self.cq.signal.load(.acquire);
        self.cq.close();
        if (self.driver_wait == 1 and self.cq.signal.load(.acquire) != before_sig) {
            self.driver_wait = 2;
        }
        self.observe("close", "Ok", -1);
    }

    fn interrupt(self: *Probe) void {
        const before_sig = self.cq.signal.load(.acquire);
        self.cq.interrupt();
        if (self.driver_wait == 1 and self.cq.signal.load(.acquire) != before_sig) {
            self.driver_wait = 2;
        }
        self.observe("interrupt", "Ok", -1);
    }

    fn keep(self: *Probe) void {
        self.cq.cancelAll(.keep);
        self.observe("keep", "Ok", -1);
    }

    fn discard(self: *Probe) void {
        self.cq.cancelAll(.discard);
        self.observe("discard", "Ok", -1);
    }
};

const WaitTask = struct {
    entered_wait: bool = false,
    park_recorded: bool = false,
    cancel_requested: bool = false,
    suppress_observe: bool = false,
    done: bool = false,
    unexpected_result: ?[]const u8 = null,
    unexpected_id: i64 = -1,

    fn run(self: *WaitTask, probe: *Probe) void {
        defer self.done = true;
        self.entered_wait = true;

        const c = probe.cq.wait() catch |err| {
            probe.driver_wait = 0;
            if (!self.park_recorded) {
                self.unexpected_result = @errorName(err);
                return;
            }
            if (!self.suppress_observe) {
                const action = if (self.cancel_requested) "cancelWait" else "resumeWait";
                probe.observe(action, @errorName(err), -1);
            }
            return;
        };

        const id = probe.completionId(c);
        probe.driver_wait = 0;
        if (!self.park_recorded) {
            self.unexpected_result = "Completion";
            self.unexpected_id = id;
            return;
        }
        if (!self.suppress_observe) {
            const action = if (self.cancel_requested) "cancelWait" else "resumeWait";
            probe.observe(action, "Completion", id);
        }
    }

    fn spawn(self: *WaitTask, probe: *Probe) !zio.JoinHandle(void) {
        return try zio.spawn(WaitTask.run, .{ self, probe });
    }

    fn waitParked(self: *WaitTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.done) {
                probe.driver_wait = 0;
                probe.observe("parkWait", self.unexpected_result orelse "Completion", self.unexpected_id);
                return false;
            }
            if (self.entered_wait) {
                self.park_recorded = true;
                probe.driver_wait = 1;
                probe.observe("parkWait", "Parked", -1);
                return true;
            }
            try zio.yield();
        }
        probe.observe("parkWait", "TimedOut", -1);
        return false;
    }

    fn waitDone(self: *WaitTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.done) return true;
            try zio.yield();
        }
        probe.observe("resumeWait", "TimedOut", -1);
        return false;
    }

    fn cancel(self: *WaitTask, handle: *zio.JoinHandle(void)) void {
        self.cancel_requested = true;
        handle.cancel();
    }

    fn abort(self: *WaitTask, handle: *zio.JoinHandle(void)) void {
        self.suppress_observe = true;
        handle.cancel();
    }
};

fn fifoAndResubmit(rec: *Recorder) !void {
    rec.trace("completion_queue", "fifo_and_resubmit");
    var probe: Probe = .init(rec);
    defer probe.deinit();

    try probe.submit(0);
    try probe.submit(1);
    try probe.finish(1);
    try probe.finish(0);
    probe.next(); // 1 (FIFO order)
    probe.take(); // 0
    try probe.submit(0); // re-submit op0
    try probe.finish(0);
    probe.take(); // 0
    probe.close();
    probe.take(); // Closed
    probe.interrupt(); // ignored when drained
    probe.take(); // Closed
    probe.next(); // None (next never reports Closed)
}

fn nextPreservesInterruptAndCoalesce(rec: *Recorder) !void {
    rec.trace("completion_queue", "next_preserves_interrupt_and_coalesce");
    var probe: Probe = .init(rec);
    defer probe.deinit();

    try probe.submit(0);
    probe.interrupt();
    probe.interrupt(); // coalesced
    probe.next(); // None, interrupt preserved
    try probe.finish(0);
    probe.take(); // 0 (completion beats interrupt)
    probe.take(); // Interrupted
    probe.take(); // Timeout
}

fn parkedWaitWakesAndCancelWait(rec: *Recorder) !void {
    rec.trace("completion_queue", "parked_wait_wakes_and_cancel_wait");
    var probe: Probe = .init(rec);
    defer probe.deinit();

    // Parked wait woken by finish0.
    try probe.submit(0);
    {
        var wt: WaitTask = .{};
        var handle = try wt.spawn(&probe);
        var done = false;
        defer if (!done) wt.abort(&handle);

        if (!try wt.waitParked(&probe)) return;
        try probe.finish(0);
        if (!try wt.waitDone(&probe)) return;
        handle.join();
        done = true;
    }

    // Parked wait woken by interrupt while op0 stays pending.
    try probe.submit(0);
    {
        var wt: WaitTask = .{};
        var handle = try wt.spawn(&probe);
        var done = false;
        defer if (!done) wt.abort(&handle);

        if (!try wt.waitParked(&probe)) return;
        probe.interrupt();
        if (!try wt.waitDone(&probe)) return;
        handle.join();
        done = true;
    }

    // Parked wait canceled: closeAndKeepResults() closes queue and keeps pending op0.
    {
        var wt: WaitTask = .{};
        var handle = try wt.spawn(&probe);
        var done = false;
        defer if (!done) wt.abort(&handle);

        if (!try wt.waitParked(&probe)) return;
        wt.cancel(&handle);
        done = true;
    }

    probe.take(); // 0 (kept by closeAndKeepResults)
    probe.take(); // Closed
}

fn parkedWaitCloseAndSingleCancel(rec: *Recorder) !void {
    rec.trace("completion_queue", "parked_wait_close_and_single_cancel");
    var probe: Probe = .init(rec);
    defer probe.deinit();

    try probe.submit(0);
    try probe.submit(1);
    probe.cancel0(); // cancel op0 while pending
    try probe.submit(0); // re-submit op0 after single-op cancel
    try probe.finish(1);
    try probe.finish(0);
    probe.cancel0(); // unlink op0 while ready (tail of [1, 0])
    probe.take(); // 1

    // Parked wait woken by close on empty queue.
    {
        var wt: WaitTask = .{};
        var handle = try wt.spawn(&probe);
        var done = false;
        defer if (!done) wt.abort(&handle);

        if (!try wt.waitParked(&probe)) return;
        probe.close();
        if (!try wt.waitDone(&probe)) return;
        handle.join();
        done = true;
    }

    try probe.submit(0); // Rejected after close
}

fn cancelAllKeepAndDiscard(rec: *Recorder) !void {
    rec.trace("completion_queue", "cancel_all_keep_and_discard");
    var probe: Probe = .init(rec);
    defer probe.deinit();

    try probe.submit(0);
    try probe.submit(1);
    probe.keep(); // open queue: moves pending [0, 1] into ready in FIFO order
    probe.take(); // 0
    probe.take(); // 1
    try probe.submit(0);
    try probe.submit(1);
    try probe.finish(0);
    probe.discard(); // open queue: drops both pending op1 and ready op0
    try probe.submit(0); // reuse after open discard
    try probe.finish(0);
    probe.close();
    probe.take(); // 0
    probe.take(); // Closed
}

fn closeWhilePendingAndPriority(rec: *Recorder) !void {
    rec.trace("completion_queue", "close_while_pending_and_priority");
    var probe: Probe = .init(rec);
    defer probe.deinit();

    try probe.submit(0);
    {
        var wt: WaitTask = .{};
        var handle = try wt.spawn(&probe);
        var done = false;
        defer if (!done) wt.abort(&handle);

        if (!try wt.waitParked(&probe)) return;
        probe.close(); // pending non-empty: stays parked
        probe.interrupt(); // closed with pending: accepted and wakes parked wait
        if (!try wt.waitDone(&probe)) return;
        handle.join();
        done = true;
    }

    probe.interrupt(); // still closed with pending op0
    try probe.finish(0);
    probe.take(); // 0 (completion beats Closed and Interrupted)
    probe.take(); // Closed (drained beats stale interrupt)
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        // Single cooperative executor keeps snapshots deterministic between yields.
        const rt = try zio.Runtime.init(gpa.allocator(), .{ .executors = .exact(1) });
        defer rt.deinit();

        try fifoAndResubmit(rec);
        try nextPreservesInterruptAndCoalesce(rec);
        try parkedWaitWakesAndCancelWait(rec);
        try parkedWaitCloseAndSingleCancel(rec);
        try cancelAllKeepAndDiscard(rec);
        try closeWhilePendingAndPriority(rec);
    }
    try recorder.checkLeaks(&gpa);
}
