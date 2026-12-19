// SPDX-License-Identifier: MIT

const zio = @import("zio");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

const Channel = zio.BroadcastChannel(u32);
const WaitNodePtr = @FieldType(@FieldType(@FieldType(Channel, "impl"), "wait_queue"), "head");

const max_yields: usize = 500;

const Probe = struct {
    rec: *Recorder,
    ch: Channel,
    a: Channel.Consumer,
    b: Channel.Consumer,
    next: u32 = 1,
    a_active: bool = false,
    b_active: bool = false,
    a_node: WaitNodePtr = null,
    b_node: WaitNodePtr = null,

    fn init(rec: *Recorder, scenario: []const u8, buffer: *[3]u32) Probe {
        var ch = Channel.init(buffer);
        const a = ch.subscribe();
        const b = ch.subscribe();
        rec.trace("broadcast_channel", scenario);
        return .{
            .rec = rec,
            .ch = ch,
            .a = a,
            .b = b,
        };
    }

    fn waitQueueLen(self: *Probe) usize {
        self.ch.impl.mutex.lockUncancelable();
        defer self.ch.impl.mutex.unlock();
        var count: usize = 0;
        var cur = self.ch.impl.wait_queue.head;
        while (cur) |node| : (cur = node.next) count += 1;
        return count;
    }

    fn waitQueueTail(self: *Probe) WaitNodePtr {
        self.ch.impl.mutex.lockUncancelable();
        defer self.ch.impl.mutex.unlock();
        return self.ch.impl.wait_queue.tail;
    }

    fn isQueued(self: *Probe, target: WaitNodePtr) bool {
        const needle = target orelse return false;
        var cur = self.ch.impl.wait_queue.head;
        while (cur) |node| : (cur = node.next) {
            if (node == needle) return true;
        }
        return false;
    }

    fn observe(self: *Probe, action: []const u8, result: []const u8, value: u32) void {
        self.ch.impl.mutex.lockUncancelable();
        const sent = self.ch.impl.write_pos;
        const a_pos = self.a.read_pos;
        const b_pos = self.b.read_pos;
        const closed = self.ch.impl.closed;
        const a_parked: i64 = if (!self.a_active) 0 else if (self.isQueued(self.a_node)) 1 else 2;
        const b_parked: i64 = if (!self.b_active) 0 else if (self.isQueued(self.b_node)) 1 else 2;
        self.ch.impl.mutex.unlock();
        self.rec.step(action, result, &.{
            value,
            @intCast(sent),
            @intCast(a_pos),
            @intCast(b_pos),
            @intFromBool(closed),
            a_parked,
            b_parked,
        });
    }

    fn send(self: *Probe) void {
        const result: []const u8 = if (self.ch.send(self.next)) |_| blk: {
            self.next += 1;
            break :blk "Sent";
        } else |err| @errorName(err);
        self.observe("send", result, 0);
    }

    fn tryReceive(self: *Probe, comptime is_a: bool) void {
        var value: u32 = 0;
        const consumer = if (is_a) &self.a else &self.b;
        const result: []const u8 = if (self.ch.tryReceive(consumer)) |item| blk: {
            value = item;
            break :blk "Received";
        } else |err| @errorName(err);
        self.observe(if (is_a) "tryReceiveA" else "tryReceiveB", result, value);
    }

    fn subscribeB(self: *Probe) void {
        self.b = self.ch.subscribe();
        self.observe("subscribeB", "Subscribed", 0);
    }

    fn close(self: *Probe) void {
        self.ch.close();
        self.observe("close", "Closed", 0);
    }
};

const ReceiveTask = struct {
    done: bool = false,
    park_recorded: bool = false,
    cancel_requested: bool = false,
    suppress_observe: bool = false,
    on_done_event: ?*zio.Event = null,
    early_result: []const u8 = "",
    early_value: u32 = 0,

    fn run(self: *ReceiveTask, probe: *Probe) void {
        defer {
            self.done = true;
            if (self.on_done_event) |ev| ev.set();
        }
        if (probe.ch.receive(&probe.a)) |val| {
            probe.a_active = false;
            probe.a_node = null;
            if (self.park_recorded) {
                if (!self.suppress_observe) {
                    const action = if (self.cancel_requested) "cancelReceiveA" else "resumeReceiveA";
                    probe.observe(action, "Received", val);
                }
            } else {
                self.early_result = "Received";
                self.early_value = val;
            }
        } else |err| {
            probe.a_active = false;
            probe.a_node = null;
            if (self.park_recorded) {
                if (!self.suppress_observe) {
                    const action = if (self.cancel_requested or err == error.Canceled) "cancelReceiveA" else "resumeReceiveA";
                    probe.observe(action, @errorName(err), 0);
                }
            } else {
                self.early_result = @errorName(err);
            }
        }
    }

    fn waitParked(self: *ReceiveTask, probe: *Probe, expected_len: usize) !bool {
        for (0..max_yields) |_| {
            if (self.done) {
                probe.observe("parkReceiveA", self.early_result, self.early_value);
                return false;
            }
            if (probe.waitQueueLen() == expected_len) {
                self.park_recorded = true;
                probe.a_active = true;
                probe.a_node = probe.waitQueueTail();
                probe.observe("parkReceiveA", "Parked", 0);
                return true;
            }
            try zio.yield();
        }
        probe.observe("parkReceiveA", "TimedOut", 0);
        return false;
    }
};

const SelectTask = struct {
    done: bool = false,
    park_recorded: bool = false,
    suppress_observe: bool = false,
    early_result: []const u8 = "",
    early_value: u32 = 0,

    fn run(self: *SelectTask, probe: *Probe) void {
        defer self.done = true;
        var recv = probe.ch.asyncReceive(&probe.b);
        const sel = zio.select(.{ .bc = &recv }) catch |err| {
            probe.b_active = false;
            probe.b_node = null;
            if (self.park_recorded) {
                if (!self.suppress_observe) {
                    probe.observe("cancelSelectB", @errorName(err), 0);
                }
            } else {
                self.early_result = @errorName(err);
            }
            return;
        };
        probe.b_active = false;
        probe.b_node = null;
        switch (sel) {
            .bc => |res| {
                if (res) |val| {
                    if (self.park_recorded) {
                        if (!self.suppress_observe) {
                            probe.observe("resumeSelectB", "Received", val);
                        }
                    } else {
                        self.early_result = "Received";
                        self.early_value = val;
                    }
                } else |err| {
                    if (self.park_recorded) {
                        if (!self.suppress_observe) {
                            probe.observe("resumeSelectB", @errorName(err), 0);
                        }
                    } else {
                        self.early_result = @errorName(err);
                    }
                }
            },
        }
    }

    fn waitParked(self: *SelectTask, probe: *Probe, expected_len: usize) !bool {
        for (0..max_yields) |_| {
            if (self.done) {
                probe.observe("parkSelectB", self.early_result, self.early_value);
                return false;
            }
            if (probe.waitQueueLen() == expected_len) {
                self.park_recorded = true;
                probe.b_active = true;
                probe.b_node = probe.waitQueueTail();
                probe.observe("parkSelectB", "Parked", 0);
                return true;
            }
            try zio.yield();
        }
        probe.observe("parkSelectB", "TimedOut", 0);
        return false;
    }
};

// Second arm of select() in cancel_receive_no_spurious_select_wake: runs in the
// same registration sweep right after AsyncReceive.asyncWait pushes B onto
// wait_queue and before select() suspends to let the canceled A run cleanup.
const ObserveParkArm = struct {
    probe: *Probe,
    event: *zio.Event,
    recorded: bool = false,

    pub const Result = void;

    pub fn asyncWait(self: *@This(), waiter: anytype) @TypeOf(self.event.asyncWait(waiter)) {
        if (!self.recorded) {
            self.recorded = true;
            self.probe.b_active = true;
            self.probe.b_node = self.probe.waitQueueTail();
            self.probe.observe("parkSelectB", "Parked", 0);
        }
        return self.event.asyncWait(waiter);
    }

    pub fn asyncCancelWait(self: *@This(), waiter: anytype) bool {
        return self.event.asyncCancelWait(waiter);
    }

    pub fn getResult(self: *const @This()) void {
        self.event.getResult();
    }
};

fn waitTasksDone(probe: *Probe, a_task: *ReceiveTask, b_task: *SelectTask) !bool {
    for (0..max_yields) |_| {
        if (a_task.done and b_task.done) return true;
        try zio.yield();
    }
    if (!a_task.done) probe.observe("resumeReceiveA", "TimedOut", 0);
    if (!b_task.done) probe.observe("resumeSelectB", "TimedOut", 0);
    return false;
}

fn lagAfterCloseCap3(rec: *Recorder) void {
    var buffer: [3]u32 = undefined;
    var probe = Probe.init(rec, "lag_after_close_cap3", &buffer);

    probe.tryReceive(true);
    probe.send();
    probe.send();
    probe.send();
    probe.send();
    probe.close();
    probe.send();
    probe.tryReceive(true);
    probe.tryReceive(true);
    probe.tryReceive(true);
    probe.tryReceive(true);
    probe.tryReceive(true);
}

fn resubscribeLagged(rec: *Recorder) void {
    var buffer: [3]u32 = undefined;
    var probe = Probe.init(rec, "resubscribe_lagged", &buffer);

    probe.send();
    probe.send();
    probe.send();
    probe.send();
    probe.subscribeB();
    probe.tryReceive(false);
    probe.send();
    probe.tryReceive(false);
    probe.tryReceive(true);
    probe.tryReceive(true);
    probe.tryReceive(true);
    probe.tryReceive(true);
}

fn broadcastWakeAndSelect(rec: *Recorder) !void {
    var buffer: [3]u32 = undefined;
    var probe = Probe.init(rec, "broadcast_wake_and_select", &buffer);

    // Round 1: park A (blocking receive) and B (AsyncReceive/select), then
    // broadcast-wake both with a single send().
    {
        var a_task: ReceiveTask = .{};
        var a_handle = try zio.spawn(ReceiveTask.run, .{ &a_task, &probe });
        var a_joined = false;
        defer if (!a_joined) {
            a_task.suppress_observe = true;
            a_handle.cancel();
            probe.a_active = false;
            probe.a_node = null;
        };

        if (!try a_task.waitParked(&probe, 1)) return;

        var b_task: SelectTask = .{};
        var b_handle = try zio.spawn(SelectTask.run, .{ &b_task, &probe });
        var b_joined = false;
        defer if (!b_joined) {
            b_task.suppress_observe = true;
            b_handle.cancel();
            probe.b_active = false;
            probe.b_node = null;
        };

        if (!try b_task.waitParked(&probe, 2)) return;

        probe.send();
        if (!try waitTasksDone(&probe, &a_task, &b_task)) return;

        a_handle.join();
        a_joined = true;
        b_handle.join();
        b_joined = true;
    }

    // Round 2: park A and B again on empty channel, then broadcast-wake both
    // with close().
    {
        var a_task: ReceiveTask = .{};
        var a_handle = try zio.spawn(ReceiveTask.run, .{ &a_task, &probe });
        var a_joined = false;
        defer if (!a_joined) {
            a_task.suppress_observe = true;
            a_handle.cancel();
            probe.a_active = false;
            probe.a_node = null;
        };

        if (!try a_task.waitParked(&probe, 1)) return;

        var b_task: SelectTask = .{};
        var b_handle = try zio.spawn(SelectTask.run, .{ &b_task, &probe });
        var b_joined = false;
        defer if (!b_joined) {
            b_task.suppress_observe = true;
            b_handle.cancel();
            probe.b_active = false;
            probe.b_node = null;
        };

        if (!try b_task.waitParked(&probe, 2)) return;

        probe.close();
        if (!try waitTasksDone(&probe, &a_task, &b_task)) return;

        a_handle.join();
        a_joined = true;
        b_handle.join();
        b_joined = true;
    }
}

fn cancelReceiveNoSpuriousSelectWake(rec: *Recorder) !void {
    var buffer: [3]u32 = undefined;
    var probe = Probe.init(rec, "cancel_receive_no_spurious_select_wake", &buffer);

    var cancel_event: zio.Event = .init;
    var a_task: ReceiveTask = .{};
    var a_handle = try zio.spawn(ReceiveTask.run, .{ &a_task, &probe });
    var a_joined = false;
    defer if (!a_joined) {
        a_task.suppress_observe = true;
        a_handle.cancel();
        probe.a_active = false;
        probe.a_node = null;
    };

    if (!try a_task.waitParked(&probe, 1)) return;

    // Pop and signal A, then subscribe B at the new head (unread == 0) and mark
    // A canceled before it resumes on the single executor.
    probe.send();
    probe.subscribeB();

    a_task.cancel_requested = true;
    a_task.on_done_event = &cancel_event;
    a_handle.requestCancel();

    // Park B in select() before A runs cancellation cleanup; A must not transfer
    // a spurious wake to B, and when A finishes cancel_event completes select()
    // and cancels B's AsyncReceive via asyncCancelWait.
    var observe_arm: ObserveParkArm = .{ .probe = &probe, .event = &cancel_event };
    var recv_b = probe.ch.asyncReceive(&probe.b);
    const sel = try zio.select(.{ .bc = &recv_b, .done = &observe_arm });
    probe.b_active = false;
    probe.b_node = null;
    switch (sel) {
        .done => probe.observe("cancelSelectB", "Canceled", 0),
        .bc => |res| {
            if (res) |val| {
                probe.observe("cancelSelectB", "Received", val);
            } else |err| {
                probe.observe("cancelSelectB", @errorName(err), 0);
            }
        },
    }

    a_handle.join();
    a_joined = true;

    probe.tryReceive(true);
}

fn emptyCloseAndCancelParked(rec: *Recorder) !void {
    var buffer: [3]u32 = undefined;
    var probe = Probe.init(rec, "empty_close_and_cancel_parked", &buffer);

    var a_task: ReceiveTask = .{};
    var a_handle = try zio.spawn(ReceiveTask.run, .{ &a_task, &probe });
    var a_joined = false;
    defer if (!a_joined) {
        a_task.suppress_observe = true;
        a_handle.cancel();
        probe.a_active = false;
        probe.a_node = null;
    };

    if (!try a_task.waitParked(&probe, 1)) return;

    a_task.cancel_requested = true;
    a_handle.cancel();
    a_joined = true;

    probe.close();
    probe.tryReceive(true);
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        const rt = try zio.Runtime.init(gpa.allocator(), .{ .executors = .exact(1) });
        defer rt.deinit();

        lagAfterCloseCap3(rec);
        resubscribeLagged(rec);
        try broadcastWakeAndSelect(rec);
        try cancelReceiveNoSpuriousSelectWake(rec);
        try emptyCloseAndCancelParked(rec);
    }
    try recorder.checkLeaks(&gpa);
}
