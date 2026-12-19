// SPDX-License-Identifier: MIT

const std = @import("std");
const zio = @import("zio");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

const max_yields: usize = 1000;

const WaitQueue = @TypeOf((@as(zio.Semaphore, .{})).cond.wait_queue);
const WaitNodePtr = @typeInfo(@typeInfo(@TypeOf(WaitQueue.pop)).@"fn".return_type.?).optional.child;

const Probe = struct {
    rec: *Recorder,
    sem: zio.Semaphore = .{},
    active_waiters: usize = 0,
    acquired: usize = 0,
    last_queued: usize = 0,

    fn queuedWaiters(self: *const Probe) usize {
        const raw = self.sem.cond.wait_queue.head.load(.acquire);
        const ptr_val = raw & ~@as(usize, 0b11);
        if (ptr_val == 0) return 0;
        var count: usize = 0;
        var cur: ?WaitNodePtr = @as(WaitNodePtr, @ptrFromInt(ptr_val));
        while (cur) |node| : (cur = node.next) {
            count += 1;
            if (count > 16) break;
        }
        return count;
    }

    fn observe(self: *Probe, action: []const u8, result: []const u8) void {
        const locked = self.sem.mutex.tryLock();
        defer if (locked) self.sem.mutex.unlock();
        const permits: i64 = if (locked) @intCast(self.sem.permits) else -1;
        const queued = self.queuedWaiters();
        std.debug.assert(self.sem.cond.wait_queue.hasWaiters() == (queued > 0));
        self.last_queued = queued;
        const signaled: i64 = @as(i64, @intCast(self.active_waiters)) - @as(i64, @intCast(queued));
        self.rec.step(action, result, &.{
            permits,
            @intCast(queued),
            signaled,
            @intCast(self.acquired),
        });
    }

    fn post(self: *Probe) void {
        self.sem.post();
        self.observe("post", "Posted");
    }

    fn bargeUncancelable(self: *Probe) void {
        self.sem.waitUncancelable();
        self.acquired += 1;
        self.observe("barge", "Acquired");
    }

    fn bargeTimeoutNone(self: *Probe) void {
        const result = self.sem.waitTimeout(.none);
        if (result) |_| {
            self.acquired += 1;
            self.observe("barge", "Acquired");
        } else |err| {
            self.observe("barge", @errorName(err));
        }
    }

    fn timed(self: *Probe) void {
        const result = self.sem.waitTimeout(.{ .duration = .fromMilliseconds(1) });
        if (result) |_| {
            self.acquired += 1;
            self.observe("timed", "Acquired");
        } else |err| {
            self.observe("timed", @errorName(err));
        }
    }
};

const WaitMode = enum { wait, wait_timeout_none };

const Waiter = struct {
    mode: WaitMode = .wait,
    started: bool = false,
    done: bool = false,
    acquired: bool = false,
    park_recorded: bool = false,
    cancel_requested: bool = false,
    suppress_observe: bool = false,
    cancel_action: []const u8 = "cancelHead",

    fn run(self: *Waiter, probe: *Probe) void {
        self.started = true;
        const result = switch (self.mode) {
            .wait => probe.sem.wait(),
            .wait_timeout_none => probe.sem.waitTimeout(.none),
        };
        self.done = true;
        probe.active_waiters -= 1;
        if (result) |_| {
            self.acquired = true;
            probe.acquired += 1;
            if (self.park_recorded and !self.suppress_observe) {
                const action = if (self.cancel_requested) self.cancel_action else "resume";
                probe.observe(action, "Acquired");
            }
        } else |err| {
            if (self.park_recorded and !self.suppress_observe) {
                const action = if (self.cancel_requested) self.cancel_action else "resume";
                probe.observe(action, @errorName(err));
            }
        }
    }

    fn park(self: *Waiter, probe: *Probe) !zio.JoinHandle(void) {
        var handle = try zio.spawn(Waiter.run, .{ self, probe });
        errdefer self.abort(&handle);
        probe.active_waiters += 1;
        for (0..max_yields) |_| {
            if (self.started) break;
            try zio.yield();
        }
        if (!self.started) {
            probe.observe("park", "TimedOut");
            self.abort(&handle);
            return handle;
        }
        if (self.done) {
            handle.join();
            probe.observe("park", "Returned");
        } else {
            self.park_recorded = true;
            probe.observe("park", "Parked");
        }
        return handle;
    }

    fn cancel(self: *Waiter, handle: *zio.JoinHandle(void), action: []const u8) void {
        self.cancel_action = action;
        self.cancel_requested = true;
        handle.cancel();
    }

    fn waitFinished(self: *Waiter, probe: *Probe, handle: *zio.JoinHandle(void)) !bool {
        for (0..max_yields) |_| {
            if (self.done) {
                handle.join();
                return true;
            }
            try zio.yield();
        }
        probe.observe("resume", "TimedOut");
        self.abort(handle);
        return false;
    }

    fn observeRepark(self: *Waiter, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.done) return false;
            if (probe.queuedWaiters() > probe.last_queued) {
                probe.observe("resume", "Reparked");
                return true;
            }
            try zio.yield();
        }
        probe.observe("resume", "TimedOut");
        return false;
    }

    fn abort(self: *Waiter, handle: *zio.JoinHandle(void)) void {
        self.suppress_observe = true;
        handle.cancel();
    }
};

fn bargeAndRepark(rec: *Recorder) !void {
    rec.trace("semaphore", "barge_and_repark");
    var probe: Probe = .{ .rec = rec };
    var a: Waiter = .{};
    var a_handle = try a.park(&probe);
    defer a.abort(&a_handle);

    probe.post();
    probe.bargeUncancelable();
    if (!try a.observeRepark(&probe)) return;
    probe.post();
    if (!try a.waitFinished(&probe, &a_handle)) return;
    probe.timed();
}

fn threeWaitersTailCancelAndCascade(rec: *Recorder) !void {
    rec.trace("semaphore", "three_waiters_tail_cancel_and_cascade");
    var probe: Probe = .{ .rec = rec };
    var a: Waiter = .{};
    var b: Waiter = .{ .mode = .wait_timeout_none };
    var c: Waiter = .{};
    var d: Waiter = .{};
    var e: Waiter = .{};

    var a_handle = try a.park(&probe);
    defer a.abort(&a_handle);
    var b_handle = try b.park(&probe);
    defer b.abort(&b_handle);
    var c_handle = try c.park(&probe);
    defer c.abort(&c_handle);

    // Cancel tail waiter C (WaitQueue.remove tail-pointer update), then park D to verify tail integrity.
    c.cancel(&c_handle, "cancelTail");
    var d_handle = try d.park(&probe);
    defer d.abort(&d_handle);

    // Cancel head waiter A (WaitQueue.remove head tail-pointer transfer), then park E to verify transfer.
    a.cancel(&a_handle, "cancelHead");
    var e_handle = try e.park(&probe);
    defer e.abort(&e_handle);

    // Queue is [B, D, E]. Two posts wake B and D; B acquiring with permits=2->1 cascades E,
    // D takes the second permit, and E re-parks before acquiring on the third post.
    probe.post();
    probe.post();
    if (!try b.waitFinished(&probe, &b_handle)) return;
    if (!try d.waitFinished(&probe, &d_handle)) return;
    if (!try e.observeRepark(&probe)) return;
    probe.post();
    if (!try e.waitFinished(&probe, &e_handle)) return;
    probe.timed();
}

fn threeWaitersCancelAfterSignal(rec: *Recorder) !void {
    rec.trace("semaphore", "three_waiters_cancel_after_signal");
    var probe: Probe = .{ .rec = rec };
    var a: Waiter = .{};
    var b: Waiter = .{};
    var c: Waiter = .{};

    var a_handle = try a.park(&probe);
    defer a.abort(&a_handle);
    var b_handle = try b.park(&probe);
    defer b.abort(&b_handle);
    var c_handle = try c.park(&probe);
    defer c.abort(&c_handle);

    // Signal A, then cancel A: Condition.wait wakes B and Semaphore.wait (permits > 0) wakes C.
    // B acquires the single permit and C re-parks via while (self.permits == 0).
    probe.post();
    a.cancel(&a_handle, "cancelSignaled");
    if (!try b.waitFinished(&probe, &b_handle)) return;
    if (!try c.observeRepark(&probe)) return;
    probe.post();
    if (!try c.waitFinished(&probe, &c_handle)) return;
}

fn waitTimeoutNoneAndReuse(rec: *Recorder) !void {
    rec.trace("semaphore", "wait_timeout_none_and_reuse");
    var probe: Probe = .{ .rec = rec };
    var a: Waiter = .{ .mode = .wait_timeout_none };

    var a_handle = try a.park(&probe);
    defer a.abort(&a_handle);

    probe.post();
    a.cancel(&a_handle, "cancelSignaled");
    probe.post();
    probe.timed();
    probe.timed();
    probe.timed();
    probe.post();
    probe.bargeTimeoutNone();
    probe.timed();
}

fn bargeCascadeAndRepark(rec: *Recorder) !void {
    rec.trace("semaphore", "barge_cascade_and_repark");
    var probe: Probe = .{ .rec = rec };
    var a: Waiter = .{};
    var b: Waiter = .{};
    var c: Waiter = .{};

    var a_handle = try a.park(&probe);
    defer a.abort(&a_handle);
    var b_handle = try b.park(&probe);
    defer b.abort(&b_handle);
    var c_handle = try c.park(&probe);
    defer c.abort(&c_handle);

    // Two posts leave permits=2, queue=[C], signaled=[A, B].
    // Barging drops permits 2->1 and triggers Semaphore.wait's permit cascade, waking C.
    probe.post();
    probe.post();
    probe.bargeUncancelable();
    probe.post();
    if (!try a.waitFinished(&probe, &a_handle)) return;
    if (!try b.waitFinished(&probe, &b_handle)) return;
    if (!try c.observeRepark(&probe)) return;
    probe.post();
    if (!try c.waitFinished(&probe, &c_handle)) return;
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        // One cooperative executor keeps snapshots stable between suspension points.
        const rt = try zio.Runtime.init(gpa.allocator(), .{ .executors = .exact(1) });
        defer rt.deinit();

        try bargeAndRepark(rec);
        try threeWaitersTailCancelAndCascade(rec);
        try threeWaitersCancelAfterSignal(rec);
        try waitTimeoutNoneAndReuse(rec);
        try bargeCascadeAndRepark(rec);
    }
    try recorder.checkLeaks(&gpa);
}
