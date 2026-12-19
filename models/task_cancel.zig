// SPDX-License-Identifier: MIT

const std = @import("std");
const zio = @import("zio");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

const AnyTask = @typeInfo(@typeInfo(@TypeOf((@as(zio.AutoCancel, .init)).task)).optional.child).pointer.child;

const StatusBits = packed struct(u32) {
    user_canceled: bool,
    delivered: u7,
    auto_canceled: u8,
    pending_errors: u8,
    shield_count: u7,
    shield_protected: bool,
};

const max_yields: usize = 1000;
const wake_yields: usize = 64;
const shield_check_yields: usize = 8;

const Op = enum {
    request,
    request_self,
    cancel_task,
    check,
    rearm,
    enter,
    leave,
    block,
    unblock,
    park,
    park_auto,
    resume_parked,
    auto_fire,
    auto_check,
    auto_clear,
};

const Cmd = enum {
    stop,
    request_self,
    check,
    rearm,
    enter,
    leave,
    block,
    unblock,
    park,
    park_auto,
    auto_fire,
    auto_check,
    auto_clear,
};

const Phase = enum { idle, command_ready, command_done };

const ScenarioCtx = struct {
    phase: Phase = .idle,
    cmd: Cmd = .stop,
    outcome: []const u8 = "Ok",
    park_event: zio.Event = .init,
    park_done: bool = false,
    park_outcome: []const u8 = "Resumed",
    ac: zio.AutoCancel = .init,
};

fn readStatus(task: *const AnyTask) StatusBits {
    return @bitCast(task.canceled_status.load(.acquire));
}

fn observe(rec: *Recorder, task: *const AnyTask, action: []const u8, outcome: []const u8) void {
    const status = readStatus(task);
    rec.step(action, outcome, &.{
        @intCast(status.pending_errors),
        @intCast(status.delivered),
        @intFromBool(status.user_canceled),
        @intCast(status.auto_canceled),
        @intCast(status.shield_count),
        @intFromBool(status.shield_protected),
    });
}

fn targetTask(ctx: *ScenarioCtx, io: std.Io) void {
    var own_handle = zio.CancelHandle.current();
    defer own_handle.deinit();
    const self_task = AnyTask.fromAwaitable(own_handle.awaitable.?);

    defer ctx.ac.clear();

    while (true) {
        while (ctx.phase != .command_ready) {
            self_task.yield(.reschedule, .no_cancel);
        }

        const cmd = ctx.cmd;
        if (cmd == .stop) {
            ctx.phase = .command_done;
            return;
        }

        var outcome: []const u8 = "Ok";
        switch (cmd) {
            .stop => unreachable,
            .request_self => own_handle.requestCancel(),
            .check => {
                outcome = "Clear";
                io.checkCancel() catch |err| {
                    outcome = @errorName(err);
                };
            },
            .rearm => io.recancel(),
            .enter => zio.beginShield(),
            .leave => zio.endShield(),
            .block, .unblock => {
                const old = io.swapCancelProtection(if (cmd == .block) .blocked else .unblocked);
                outcome = if (old == .blocked) "Blocked" else "Unblocked";
            },
            .park, .park_auto => {
                if (cmd == .park_auto) {
                    ctx.ac.set(.fromMilliseconds(10));
                }
                ctx.park_event.wait() catch |err| {
                    ctx.park_outcome = @errorName(err);
                    ctx.park_done = true;
                    ctx.outcome = ctx.park_outcome;
                    ctx.phase = .command_done;
                    continue;
                };
                ctx.park_outcome = "Resumed";
                ctx.park_done = true;
                ctx.outcome = "Resumed";
                ctx.phase = .command_done;
                continue;
            },
            .auto_fire => {
                ctx.ac.set(.{ .duration = .zero });
                zio.beginShield();
                defer zio.endShield();
                const deadline = zio.Timestamp.now(.awake).addDuration(.fromMilliseconds(200));
                var spins: usize = 0;
                while (!ctx.ac.fired.load(.acquire).done) {
                    if (zio.Timestamp.now(.awake).value >= deadline.value) {
                        outcome = "TimedOut";
                        break;
                    }
                    if (spins < 16) {
                        self_task.yield(.reschedule, .no_cancel);
                    } else {
                        zio.sleep(.fromMicroseconds(100)) catch unreachable;
                    }
                    spins += 1;
                }
                if (ctx.ac.fired.load(.acquire).done) {
                    outcome = "Fired";
                }
            },
            .auto_check => {
                outcome = if (ctx.ac.check(error.Canceled)) "Timeout" else "Canceled";
            },
            .auto_clear => {
                const before_triggered = ctx.ac.triggered.load(.acquire);
                ctx.ac.clear();
                const after_triggered = ctx.ac.triggered.load(.acquire);
                outcome = if (before_triggered and !after_triggered) "Retracted" else "Kept";
            },
        }
        ctx.outcome = outcome;
        ctx.phase = .command_done;
    }
}

fn sendCmd(ctx: *ScenarioCtx, cmd: Cmd) []const u8 {
    ctx.cmd = cmd;
    ctx.phase = .command_ready;
    while (ctx.phase != .command_done) {
        zio.yield() catch unreachable;
    }
    return ctx.outcome;
}

fn scenario(rec: *Recorder, rt: *zio.Runtime, name: []const u8, ops: []const Op) !void {
    rec.trace("task_cancel", name);

    var ctx: ScenarioCtx = .{};
    var handle = try rt.spawn(targetTask, .{ &ctx, rt.io() });
    var cancel_handle = handle.cancelHandle();
    defer cancel_handle.deinit();
    const target_task = AnyTask.fromAwaitable(cancel_handle.awaitable.?);

    var parked = false;
    defer {
        if (parked) {
            ctx.park_event.set();
            for (0..max_yields) |_| {
                if (ctx.park_done) break;
                zio.yield() catch unreachable;
            }
        }
        ctx.cmd = .stop;
        ctx.phase = .command_ready;
        handle.join();
    }

    for (ops) |op| {
        switch (op) {
            .request => {
                cancel_handle.requestCancel();
                observe(rec, target_task, "request", "Ok");
            },
            .request_self => {
                const out = sendCmd(&ctx, .request_self);
                observe(rec, target_task, "request", out);
            },
            .cancel_task => {
                cancel_handle.awaitable.?.cancel();
                observe(rec, target_task, "cancelTask", "Ok");
            },
            .check => {
                const out = sendCmd(&ctx, .check);
                observe(rec, target_task, "check", out);
            },
            .rearm => {
                const out = sendCmd(&ctx, .rearm);
                observe(rec, target_task, "rearm", out);
            },
            .enter => {
                const out = sendCmd(&ctx, .enter);
                observe(rec, target_task, "enter", out);
            },
            .leave => {
                const out = sendCmd(&ctx, .leave);
                observe(rec, target_task, "leave", out);
            },
            .block => {
                const out = sendCmd(&ctx, .block);
                observe(rec, target_task, "block", out);
            },
            .unblock => {
                const out = sendCmd(&ctx, .unblock);
                observe(rec, target_task, "unblock", out);
            },
            .park, .park_auto => {
                ctx.park_event.reset();
                ctx.park_done = false;
                ctx.park_outcome = "Resumed";
                ctx.cmd = if (op == .park) .park else .park_auto;
                ctx.phase = .command_ready;

                var outcome: []const u8 = "TimedOut";
                for (0..max_yields) |_| {
                    zio.yield() catch unreachable;
                    if (ctx.park_done) {
                        parked = false;
                        outcome = ctx.park_outcome;
                        break;
                    }
                    if (target_task.state.load(.acquire).tag == .waiting) {
                        parked = true;
                        outcome = "Parked";
                        break;
                    }
                }
                observe(rec, target_task, "park", outcome);
            },
            .resume_parked => {
                const status = readStatus(target_task);
                const is_shielded = status.shield_count > 0 or status.shield_protected;
                const probe_yields = if (is_shielded) shield_check_yields else wake_yields;

                for (0..probe_yields) |_| {
                    if (ctx.park_done) break;
                    zio.yield() catch unreachable;
                }

                var outcome: []const u8 = undefined;
                if (ctx.park_done) {
                    outcome = ctx.park_outcome;
                } else if (is_shielded) {
                    ctx.park_event.set();
                    for (0..max_yields) |_| {
                        if (ctx.park_done) break;
                        zio.yield() catch unreachable;
                    }
                    outcome = if (ctx.park_done) ctx.park_outcome else "TimedOut";
                } else {
                    outcome = "TimedOut";
                    ctx.park_event.set();
                    for (0..max_yields) |_| {
                        if (ctx.park_done) break;
                        zio.yield() catch unreachable;
                    }
                }
                parked = false;
                observe(rec, target_task, "resumeParked", outcome);
            },
            .auto_fire => {
                if (parked) {
                    // Main task stays .ready while yielding, so Executor.run polls
                    // the event loop and returns here as soon as autoCancelCallback
                    // runs, before the woken target executes.
                    const deadline = zio.Timestamp.now(.awake).addDuration(.fromMilliseconds(500));
                    var outcome: []const u8 = "TimedOut";
                    while (zio.Timestamp.now(.awake).value < deadline.value) {
                        zio.yield() catch unreachable;
                        if (ctx.ac.fired.load(.acquire).done) {
                            outcome = "Fired";
                            break;
                        }
                    }
                    observe(rec, target_task, "autoFire", outcome);
                } else {
                    const out = sendCmd(&ctx, .auto_fire);
                    observe(rec, target_task, "autoFire", out);
                }
            },
            .auto_check => {
                const out = sendCmd(&ctx, .auto_check);
                observe(rec, target_task, "autoCheck", out);
            },
            .auto_clear => {
                const out = sendCmd(&ctx, .auto_clear);
                observe(rec, target_task, "autoClear", out);
            },
        }
    }
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        const rt = try zio.Runtime.init(gpa.allocator(), .{ .executors = .exact(1) });
        defer rt.deinit();

        try scenario(rec, rt, "idempotent_and_double_rearm", &.{
            .check,
            .request_self,
            .request,
            .check,
            .request_self,
            .check,
            .rearm,
            .check,
            .rearm,
            .check,
            .check,
        });

        try scenario(rec, rt, "cancel_stack_and_shields", &.{
            .unblock,
            .enter,
            .enter,
            .cancel_task,
            .cancel_task,
            .check,
            .block,
            .block,
            .leave,
            .unblock,
            .check,
            .leave,
            .check,
            .check,
            .check,
        });

        try scenario(rec, rt, "protected_rearm", &.{
            .request,
            .check,
            .enter,
            .rearm,
            .block,
            .leave,
            .check,
            .unblock,
            .check,
        });

        try scenario(rec, rt, "parked_wake_and_shield", &.{
            .park,
            .request,
            .resume_parked,
            .park,
            .request,
            .cancel_task,
            .resume_parked,
            .block,
            .park,
            .cancel_task,
            .resume_parked,
            .unblock,
            .park,
        });

        try scenario(rec, rt, "autocancel_retract_and_recancel", &.{
            .auto_fire,
            .check,
            .rearm,
            .auto_clear,
            .check,
        });

        try scenario(rec, rt, "autocancel_delivered_blocks_retract", &.{
            .auto_fire,
            .check,
            .auto_clear,
            .auto_check,
            .check,
            .auto_fire,
            .auto_clear,
            .check,
        });

        try scenario(rec, rt, "user_cancel_beats_autocancel", &.{
            .auto_fire,
            .request,
            .auto_check,
            .auto_clear,
            .check,
            .check,
            .check,
        });

        try scenario(rec, rt, "autocancel_wakes_parked", &.{
            .park_auto,
            .auto_fire,
            .resume_parked,
            .auto_check,
            .auto_clear,
            .check,
        });

        try scenario(rec, rt, "autocancel_shadowed_by_user", &.{
            .request,
            .auto_fire,
            .auto_check,
            .auto_clear,
            .check,
            .check,
        });
    }
    try recorder.checkLeaks(&gpa);
}
