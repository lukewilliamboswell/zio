// SPDX-License-Identifier: MIT

const zio = @import("zio");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

const max_yields: usize = 500;

const Probe = struct {
    rec: *Recorder,
    ch: zio.Channel(u32),
    next: u32 = 1,
    sender_admitted: bool = false,
    receiver_handed_off: bool = false,

    fn init(rec: *Recorder, buffer: []u32) Probe {
        return .{
            .rec = rec,
            .ch = zio.Channel(u32).init(buffer),
        };
    }

    fn queueLen(queue: anytype) usize {
        var n: usize = 0;
        var node = queue.head;
        while (node) |cur| : (node = cur.next) {
            n += 1;
        }
        return n;
    }

    fn senderQueueLen(self: *Probe) usize {
        self.ch.impl.mutex.lockUncancelable();
        defer self.ch.impl.mutex.unlock();
        return queueLen(&self.ch.impl.sender_queue);
    }

    fn receiverQueueLen(self: *Probe) usize {
        self.ch.impl.mutex.lockUncancelable();
        defer self.ch.impl.mutex.unlock();
        return queueLen(&self.ch.impl.receiver_queue);
    }

    fn isClosed(self: *Probe) bool {
        self.ch.impl.mutex.lockUncancelable();
        defer self.ch.impl.mutex.unlock();
        return self.ch.impl.closed;
    }

    fn observe(self: *Probe, action: []const u8, result: []const u8, value: u32) void {
        self.ch.impl.mutex.lockUncancelable();
        const count = self.ch.impl.count;
        const closed = self.ch.impl.closed;
        const parked_senders = queueLen(&self.ch.impl.sender_queue);
        const parked_receivers = queueLen(&self.ch.impl.receiver_queue);
        self.ch.impl.mutex.unlock();

        self.rec.step(action, result, &.{
            @intCast(value),
            @intCast(count),
            @intFromBool(closed),
            @intCast(parked_senders),
            @intCast(parked_receivers),
            @intFromBool(self.receiver_handed_off or self.sender_admitted),
        });
    }

    fn trySend(self: *Probe) void {
        const had_receiver = self.receiverQueueLen() > 0;
        const was_closed = self.isClosed();
        const result: []const u8 = if (self.ch.trySend(self.next)) |_| blk: {
            self.next += 1;
            if (had_receiver and !was_closed and self.receiverQueueLen() == 0) {
                self.receiver_handed_off = true;
            }
            break :blk "Sent";
        } else |err| @errorName(err);
        self.observe("trySend", result, 0);
    }

    fn tryReceive(self: *Probe) void {
        const had_sender = self.senderQueueLen() > 0;
        const was_closed = self.isClosed();
        var value: u32 = 0;
        const result: []const u8 = if (self.ch.tryReceive()) |item| blk: {
            value = item;
            if (had_sender and !was_closed and self.senderQueueLen() == 0) {
                self.sender_admitted = true;
                self.next += 1;
            }
            break :blk "Received";
        } else |err| @errorName(err);
        self.observe("tryReceive", result, value);
    }

    fn closeGraceful(self: *Probe) void {
        self.ch.close(.graceful);
        self.observe("graceful", "Ok", 0);
    }

    fn closeImmediate(self: *Probe) void {
        self.ch.close(.immediate);
        self.observe("immediate", "Ok", 0);
    }
};

const SenderTask = struct {
    item: u32,
    park_recorded: bool = false,
    cancel_requested: bool = false,
    suppress_observe: bool = false,
    done: bool = false,
    unexpected_result: ?[]const u8 = null,

    fn run(self: *SenderTask, probe: *Probe) void {
        defer self.done = true;

        probe.ch.send(self.item) catch |err| {
            probe.sender_admitted = false;
            if (!self.park_recorded) {
                self.unexpected_result = @errorName(err);
                return;
            }
            if (!self.suppress_observe) {
                const action = if (self.cancel_requested) "cancelSender" else "resumeSender";
                probe.observe(action, @errorName(err), 0);
            }
            return;
        };

        probe.sender_admitted = false;
        if (!self.park_recorded) {
            self.unexpected_result = "Sent";
            return;
        }
        if (!self.suppress_observe) {
            if (self.cancel_requested) {
                const outcome: []const u8 = if (zio.checkCancel()) |_|
                    "MissingRecancel"
                else |_|
                    "SentRecanceled";
                probe.observe("cancelSender", outcome, 0);
            } else {
                probe.observe("resumeSender", "Sent", 0);
            }
        }
    }

    fn spawn(self: *SenderTask, probe: *Probe) !zio.JoinHandle(void) {
        return try zio.spawn(SenderTask.run, .{ self, probe });
    }

    fn waitParked(self: *SenderTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.done) {
                probe.observe("parkSender", self.unexpected_result orelse "Sent", 0);
                return false;
            }
            if (probe.senderQueueLen() > 0) {
                self.park_recorded = true;
                probe.observe("parkSender", "Parked", 0);
                return true;
            }
            try zio.yield();
        }
        probe.observe("parkSender", "TimedOut", 0);
        return false;
    }

    fn waitDone(self: *SenderTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.done) return true;
            try zio.yield();
        }
        probe.observe("resumeSender", "TimedOut", 0);
        return false;
    }

    fn cancel(self: *SenderTask, handle: *zio.JoinHandle(void)) void {
        self.cancel_requested = true;
        handle.cancel();
    }

    fn abort(self: *SenderTask, handle: *zio.JoinHandle(void)) void {
        self.suppress_observe = true;
        handle.cancel();
    }
};

const ReceiverTask = struct {
    park_recorded: bool = false,
    cancel_requested: bool = false,
    suppress_observe: bool = false,
    done: bool = false,
    unexpected_result: ?[]const u8 = null,
    received_value: u32 = 0,

    fn run(self: *ReceiverTask, probe: *Probe) void {
        defer self.done = true;

        const item = probe.ch.receive() catch |err| {
            probe.receiver_handed_off = false;
            if (!self.park_recorded) {
                self.unexpected_result = @errorName(err);
                return;
            }
            if (!self.suppress_observe) {
                const action = if (self.cancel_requested) "cancelReceiver" else "resumeReceiver";
                probe.observe(action, @errorName(err), 0);
            }
            return;
        };

        self.received_value = item;
        probe.receiver_handed_off = false;
        if (!self.park_recorded) {
            self.unexpected_result = "Received";
            return;
        }
        if (!self.suppress_observe) {
            if (self.cancel_requested) {
                const outcome: []const u8 = if (zio.checkCancel()) |_|
                    "MissingRecancel"
                else |_|
                    "ReceivedRecanceled";
                probe.observe("cancelReceiver", outcome, item);
            } else {
                probe.observe("resumeReceiver", "Received", item);
            }
        }
    }

    fn spawn(self: *ReceiverTask, probe: *Probe) !zio.JoinHandle(void) {
        return try zio.spawn(ReceiverTask.run, .{ self, probe });
    }

    fn waitParked(self: *ReceiverTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.done) {
                probe.observe("parkReceiver", self.unexpected_result orelse "Received", self.received_value);
                return false;
            }
            if (probe.receiverQueueLen() > 0) {
                self.park_recorded = true;
                probe.observe("parkReceiver", "Parked", 0);
                return true;
            }
            try zio.yield();
        }
        probe.observe("parkReceiver", "TimedOut", 0);
        return false;
    }

    fn waitDone(self: *ReceiverTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.done) return true;
            try zio.yield();
        }
        probe.observe("resumeReceiver", "TimedOut", 0);
        return false;
    }

    fn cancel(self: *ReceiverTask, handle: *zio.JoinHandle(void)) void {
        self.cancel_requested = true;
        handle.cancel();
    }

    fn abort(self: *ReceiverTask, handle: *zio.JoinHandle(void)) void {
        self.suppress_observe = true;
        handle.cancel();
    }
};

fn openWrapAndReuse(rec: *Recorder) void {
    rec.trace("channel", "open_wrap_and_reuse");
    var buffer: [3]u32 = undefined;
    var probe: Probe = .init(rec, &buffer);

    probe.tryReceive(); // WouldBlock at head == tail == 0
    probe.trySend(); // 1 -> head=0, tail=1
    probe.tryReceive(); // 1 -> open empty at non-zero head == tail == 1
    probe.trySend(); // 2 -> head=1, tail=2
    probe.trySend(); // 3 -> head=1, tail=0 (wraps)
    probe.trySend(); // 4 -> head=1, tail=1 (full cap 3)
    probe.trySend(); // WouldBlock
    probe.tryReceive(); // 2 -> head=2, tail=1
    probe.tryReceive(); // 3 -> head=0, tail=1 (wraps)
    probe.tryReceive(); // 4 -> open empty at non-zero head == tail == 1
    probe.tryReceive(); // WouldBlock
    probe.trySend(); // 5 -> reuse after empty
    probe.trySend(); // 6
    probe.closeGraceful();
    probe.trySend(); // Closed
    probe.tryReceive(); // 5
    probe.tryReceive(); // 6
    probe.tryReceive(); // Closed
}

fn senderAdmitAndCloseWake(rec: *Recorder) !void {
    rec.trace("channel", "sender_admit_and_close_wake");
    var buffer: [3]u32 = undefined;
    var probe: Probe = .init(rec, &buffer);

    probe.trySend(); // 1
    probe.trySend(); // 2
    probe.trySend(); // 3 (full)

    {
        var s1: SenderTask = .{ .item = probe.next };
        var s1_handle = try s1.spawn(&probe);
        var s1_done = false;
        defer if (!s1_done) s1.abort(&s1_handle);

        if (!try s1.waitParked(&probe)) return;
        probe.tryReceive(); // pops 1, admits s1 (4) into buffer
        if (!try s1.waitDone(&probe)) return;
        s1_handle.join();
        s1_done = true;
    }

    {
        var s2: SenderTask = .{ .item = probe.next };
        var s2_handle = try s2.spawn(&probe);
        var s2_done = false;
        defer if (!s2_done) s2.abort(&s2_handle);

        if (!try s2.waitParked(&probe)) return;
        probe.closeGraceful(); // wakes parked s2 with Closed
        if (!try s2.waitDone(&probe)) return;
        s2_handle.join();
        s2_done = true;
    }

    probe.tryReceive(); // 2 (graceful drain)
    probe.closeImmediate(); // escalate graceful -> immediate, discards [3, 4]
    probe.tryReceive(); // Closed
}

fn receiverHandoffAndCancelRecancel(rec: *Recorder) !void {
    rec.trace("channel", "receiver_handoff_and_cancel_recancel");
    var buffer: [3]u32 = undefined;
    var probe: Probe = .init(rec, &buffer);

    // Direct handoff to a parked receiver.
    {
        var r1: ReceiverTask = .{};
        var r1_handle = try r1.spawn(&probe);
        var r1_done = false;
        defer if (!r1_done) r1.abort(&r1_handle);

        if (!try r1.waitParked(&probe)) return;
        probe.trySend(); // direct handoff of 1
        if (!try r1.waitDone(&probe)) return;
        r1_handle.join();
        r1_done = true;
    }

    // Cancel a receiver while still parked in receiver_queue.
    {
        var r2: ReceiverTask = .{};
        var r2_handle = try r2.spawn(&probe);
        var r2_done = false;
        defer if (!r2_done) r2.abort(&r2_handle);

        if (!try r2.waitParked(&probe)) return;
        r2.cancel(&r2_handle);
        r2_done = true;
    }

    // Cancel a receiver after trySend already claimed it: verifies recancel().
    {
        var r3: ReceiverTask = .{};
        var r3_handle = try r3.spawn(&probe);
        var r3_done = false;
        defer if (!r3_done) r3.abort(&r3_handle);

        if (!try r3.waitParked(&probe)) return;
        probe.trySend(); // direct handoff of 2 (r3 claimed, not yet resumed)
        r3.cancel(&r3_handle);
        r3_done = true;
    }

    // Graceful close wakes a parked receiver with Closed.
    {
        var r4: ReceiverTask = .{};
        var r4_handle = try r4.spawn(&probe);
        var r4_done = false;
        defer if (!r4_done) r4.abort(&r4_handle);

        if (!try r4.waitParked(&probe)) return;
        probe.closeGraceful();
        if (!try r4.waitDone(&probe)) return;
        r4_handle.join();
        r4_done = true;
    }
}

fn senderCancelBeforeAndAfterAdmit(rec: *Recorder) !void {
    rec.trace("channel", "sender_cancel_before_and_after_admit");
    var buffer: [3]u32 = undefined;
    var probe: Probe = .init(rec, &buffer);

    probe.trySend(); // 1
    probe.trySend(); // 2
    probe.trySend(); // 3 (full)

    // Cancel a sender while still parked in sender_queue.
    {
        var s1: SenderTask = .{ .item = probe.next };
        var s1_handle = try s1.spawn(&probe);
        var s1_done = false;
        defer if (!s1_done) s1.abort(&s1_handle);

        if (!try s1.waitParked(&probe)) return;
        s1.cancel(&s1_handle);
        s1_done = true;
    }

    // Cancel a sender after tryReceive already admitted it: verifies recancel().
    {
        var s2: SenderTask = .{ .item = probe.next };
        var s2_handle = try s2.spawn(&probe);
        var s2_done = false;
        defer if (!s2_done) s2.abort(&s2_handle);

        if (!try s2.waitParked(&probe)) return;
        probe.tryReceive(); // pops 1, admits s2 (4) into buffer (not yet resumed)
        s2.cancel(&s2_handle);
        s2_done = true;
    }

    // Drain [2, 3, 4] to confirm s2's admitted item landed in FIFO order.
    probe.tryReceive(); // 2
    probe.tryReceive(); // 3
    probe.tryReceive(); // 4
    probe.trySend(); // 5
    probe.closeImmediate(); // discards 5 on open channel
    probe.tryReceive(); // Closed
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        // Single cooperative executor keeps snapshots deterministic between yields.
        const rt = try zio.Runtime.init(gpa.allocator(), .{ .executors = .exact(1) });
        defer rt.deinit();

        openWrapAndReuse(rec);
        try senderAdmitAndCloseWake(rec);
        try receiverHandoffAndCancelRecancel(rec);
        try senderCancelBeforeAndAfterAdmit(rec);
    }
    try recorder.checkLeaks(&gpa);
}
