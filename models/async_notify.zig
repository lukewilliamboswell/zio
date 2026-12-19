const std = @import("std");
const ev = @import("zio").ev;
const LoopState = @FieldType(ev.Loop, "state");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

const Counts = struct {
    fired: usize = 0,
    stopped: usize = 0,
    result: []const u8 = "None",

    fn callback(_: *ev.Loop, c: *ev.Completion) void {
        const self: *Counts = @ptrCast(@alignCast(c.userdata.?));
        c.cast(ev.Async).getResult() catch |err| {
            self.stopped += 1;
            self.result = @errorName(err);
            return;
        };
        self.fired += 1;
        self.result = "Fired";
    }
};

const Op = enum { add, notify, notifyBegin, notifyEnd, cancel, poll, deinitLoop };

fn record(rec: *Recorder, allocator: std.mem.Allocator, name: []const u8, ops: []const Op) !void {
    var counts: Counts = .{};
    var event = ev.Async.init();
    event.c.callback = Counts.callback;
    event.c.userdata = &counts;
    event.c.flags.defer_callback = true;
    var loop: ev.Loop = undefined;
    try loop.init(.{ .allocator = allocator });
    var deinited = false;
    defer if (!deinited) loop.deinit();
    rec.trace("async_notify", name);
    for (ops) |op| {
        counts.result = "None";
        switch (op) {
            .add => loop.add(&event.c),
            .notify => event.notify(),
            .notifyBegin => {
                _ = event.pending.fetchOr(.{ .notified = true, .busy = true, .disarmed = false }, .acq_rel);
                loop.wakeAsync();
            },
            .notifyEnd => {
                _ = event.pending.fetchAnd(ev.Async.Pending.clear_busy, .release);
            },
            .cancel => loop.cancel(&event.c),
            .poll => {
                try loop.poll(.zero);
                if (std.mem.eql(u8, counts.result, "None") and
                    (loop.state.wake_requested.load(.acquire) & LoopState.wake_async) != 0)
                {
                    counts.result = "Retry";
                }
            },
            .deinitLoop => {
                loop.stop();
                loop.deinit();
                deinited = true;
                counts.result = "Deinited";
            },
        }
        const pending = event.pending.load(.acquire);
        const phase: i64 = switch (event.c.loadState().phase) {
            .new => 0,
            .running => if (pending.disarmed) 3 else 1,
            .completed => 2,
            .dead => 3,
        };
        const wake_async = (loop.state.wake_requested.load(.acquire) & LoopState.wake_async) != 0;
        rec.step(@tagName(op), counts.result, &.{
            phase,
            @intFromBool(pending.notified),
            @intFromBool(pending.busy),
            @intFromBool(wake_async),
            @intCast(counts.fired),
            @intCast(counts.stopped),
        });
    }
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        const allocator = gpa.allocator();
        try record(rec, allocator, "coalesce", &.{
            .notify, .notify, .add, .poll, .add, .poll, .notify, .poll,
        });
        try record(rec, allocator, "cancel_before_add", &.{
            .notify, .cancel, .add, .poll, .add, .poll,
        });
        try record(rec, allocator, "unnotified_cancel_and_rearm", &.{
            .add, .cancel, .poll, .add, .notify, .poll,
        });
        try record(rec, allocator, "late_cancel_and_reuse", &.{
            .add, .notify, .cancel, .cancel, .poll, .cancel, .add, .cancel, .poll,
        });
        try record(rec, allocator, "busy_retry", &.{
            .add, .notifyBegin, .notify, .poll, .poll, .notifyEnd, .poll,
        });
        try record(rec, allocator, "deinit_armed", &.{
            .add, .deinitLoop, .notify,
        });
    }
    try recorder.checkLeaks(&gpa);
}
