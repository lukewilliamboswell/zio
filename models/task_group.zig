// SPDX-License-Identifier: MIT

const zio = @import("zio");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

const max_yields: usize = 1000;

// Mirrors src/group.zig state layout: [8 bits flags (high)][24 bits counter (low)].
const group_counter_mask: u32 = 0x00FFFFFF;
const group_closed_bit: u32 = 1 << 27;

const GateWaitQueue = @TypeOf((@as(zio.Event, .init)).wait_queue);
const GateWaitNodePtr = @typeInfo(@typeInfo(@TypeOf(GateWaitQueue.pop)).@"fn".return_type.?).optional.child;

const Op = enum { failFast, spawn, spawnFailing, drain, cancel, waitCanceled };

fn groupState(group: *zio.Group) u32 {
    const state_ptr: *u32 = @ptrCast(@alignCast(&group.inner.state));
    return @atomicLoad(u32, state_ptr, .acquire);
}

fn groupActive(group: *zio.Group) usize {
    return @intCast(groupState(group) & group_counter_mask);
}

fn groupIsClosed(group: *zio.Group) bool {
    return (groupState(group) & group_closed_bit) != 0;
}

fn gateWaiters(gate: *const zio.Event) usize {
    const raw = gate.wait_queue.head.load(.acquire);
    const ptr_val = raw & ~@as(usize, 0b11);
    if (ptr_val == 0) return 0;
    var count: usize = 0;
    var cur: ?GateWaitNodePtr = @as(GateWaitNodePtr, @ptrFromInt(ptr_val));
    while (cur) |node| : (cur = node.next) {
        count += 1;
        if (count > 16) break;
    }
    return count;
}

// A single executor serializes updates to the counters. Each gated child
// announces startup and parks on `gate.wait()` before the owner proceeds, so
// drain, cancel, and waitCanceled act on genuinely suspended children.
const Batch = struct {
    gate: zio.Event = .init,
    started: usize = 0,
    completed: usize = 0,
    errored: usize = 0,
    stopped: usize = 0,

    fn child(self: *Batch) zio.Cancelable!void {
        self.started += 1;
        self.gate.wait() catch |err| {
            self.stopped += 1;
            return err;
        };
        self.completed += 1;
    }

    fn failingChild(self: *Batch) error{TestChildFailure}!void {
        self.errored += 1;
        return error.TestChildFailure;
    }
};

const WaiterTask = struct {
    group: *zio.Group,
    started: bool = false,
    done: bool = false,
    canceled: bool = false,

    fn run(self: *WaiterTask) void {
        self.started = true;
        self.group.wait() catch |err| switch (err) {
            error.Canceled => {
                self.canceled = true;
                self.done = true;
                return;
            },
        };
        self.done = true;
    }
};

fn scenario(rec: *Recorder, name: []const u8, ops: []const Op) !void {
    var batch: Batch = .{};
    var group: zio.Group = .init;
    defer group.cancel();

    rec.trace("task_group", name);
    for (ops) |op| {
        var outcome: []const u8 = "Ok";
        switch (op) {
            .failFast => {
                group.setFailFast();
                outcome = "Ok";
            },
            .spawn => {
                const expected_started = batch.started + 1;
                const expected_parked = gateWaiters(&batch.gate) + 1;
                if (group.spawn(Batch.child, .{&batch})) |_| {
                    outcome = "Spawned";
                    // Yield until the child has actually started and parked on gate.wait().
                    for (0..max_yields) |_| {
                        if (batch.started >= expected_started and gateWaiters(&batch.gate) >= expected_parked) break;
                        try zio.yield();
                    }
                    try zio.yield();
                    if (batch.started != expected_started) return error.ChildDidNotStart;
                    if (gateWaiters(&batch.gate) != expected_parked) return error.ChildDidNotPark;
                } else |err| switch (err) {
                    error.Closed => outcome = @errorName(err),
                    else => return err,
                }
            },
            .spawnFailing => {
                const expected_errored = batch.errored + 1;
                const expected_active = groupActive(&group);
                if (group.spawn(Batch.failingChild, .{&batch})) |_| {
                    outcome = "Failed";
                    // Wait until failingChild has returned through Wrapper.start and unregistered.
                    for (0..max_yields) |_| {
                        if (batch.errored >= expected_errored and groupActive(&group) == expected_active) break;
                        try zio.yield();
                    }
                    if (batch.errored != expected_errored or groupActive(&group) != expected_active) {
                        return error.FailingChildDidNotFinish;
                    }
                } else |err| switch (err) {
                    error.Closed => outcome = @errorName(err),
                    else => return err,
                }
            },
            .drain => {
                const expected_parked = groupActive(&group);
                if (gateWaiters(&batch.gate) != expected_parked) return error.UnexpectedGateWaiters;
                batch.gate.set();
                try group.wait();
                batch.gate.reset();
                outcome = "Drained";
            },
            .cancel => {
                const expected_parked = groupActive(&group);
                if (gateWaiters(&batch.gate) != expected_parked) return error.UnexpectedGateWaiters;
                group.cancel();
                outcome = "Canceled";
            },
            .waitCanceled => {
                const active_before = groupActive(&group);
                if (active_before == 0 or gateWaiters(&batch.gate) != active_before) {
                    return error.NoParkedChildren;
                }
                var waiter: WaiterTask = .{ .group = &group };
                var handle = try zio.spawn(WaiterTask.run, .{&waiter});
                errdefer handle.cancel();

                for (0..max_yields) |_| {
                    if (waiter.started) break;
                    try zio.yield();
                }
                if (!waiter.started) return error.WaiterDidNotStart;
                // Yield once more so the waiter is parked inside Group.wait()'s Futex.wait.
                try zio.yield();
                if (waiter.done) return error.WaiterFinishedEarly;

                // Queue a user cancellation before handle.cancel() adds a second pending
                // error so Group.wait()'s errdefer group.cancel() executes its Futex.wait
                // while cancellation is still pending, directly exercising beginShield().
                handle.requestCancel();
                handle.cancel();

                if (!waiter.done or !waiter.canceled) return error.WaiterNotCanceled;
                outcome = "WaitCanceled";
            },
        }
        rec.step(@tagName(op), outcome, &.{
            @intCast(groupActive(&group)),
            @intCast(batch.completed),
            @intCast(batch.errored),
            @intCast(batch.stopped),
            @intFromBool(group.isFailFast()),
            @intFromBool(group.hasFailed()),
            @intFromBool(group.isCanceled()),
            @intFromBool(groupIsClosed(&group)),
        });
    }
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        // Single executor serializes counter updates and keeps parking deterministic.
        const rt = try zio.Runtime.init(gpa.allocator(), .{ .executors = .exact(1) });
        defer rt.deinit();

        try scenario(rec, "reuse_and_empty_cancel", &.{
            .cancel, .spawn, .spawn, .cancel, .spawn, .drain, .drain,
        });
        try scenario(rec, "child_error_and_late_fail_fast", &.{
            .spawn, .spawnFailing, .spawn, .drain, .failFast, .spawn,
        });
        try scenario(rec, "fail_fast_multi_batch", &.{
            .failFast, .spawn, .drain, .spawn, .spawnFailing, .spawn, .drain,
        });
        try scenario(rec, "wait_canceled_and_cancel_fast", &.{
            .spawn, .spawn, .waitCanceled, .failFast, .spawn, .spawnFailing,
        });
        try scenario(rec, "fail_fast_cancel_closes", &.{
            .failFast, .spawn, .cancel, .spawn, .cancel,
        });
    }
    try recorder.checkLeaks(&gpa);
}
