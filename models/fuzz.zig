// SPDX-License-Identifier: MIT
//! Structure-aware stateful fuzzer for ZIO concurrency and runtime primitives.
//!
//! Supports two input modes:
//!   1. Seeded PRNG campaign (default): runs deterministic randomized sessions across
//!      all 8 targets (or a selected `--target`), checking strict per-step safety
//!      invariants and zero memory leaks via `std.heap.SafeAllocator`.
//!   2. Raw byte input (`--stdin` or `--file <path>`): plugs directly into AFL++ /
//!      corpus replay (`afl-fuzz -i corpus -o out -- zig-out/bin/model-fuzz --stdin`
//!      or `--file @@`).

const std = @import("std");
const zio = @import("zio");

pub const std_options: std.Options = .{
    .logFn = fuzzLogFn,
};

fn fuzzLogFn(
    comptime level: std.log.Level,
    comptime scope: @TypeOf(.enum_literal),
    comptime format: []const u8,
    args: anytype,
) void {
    // Expected failing-child tests in the `group` target log through `.zio`.
    if (scope == .zio) return;
    std.debug.print("(" ++ @tagName(scope) ++ "/" ++ @tagName(level) ++ "): " ++ format ++ "\n", args);
}

const max_yields: usize = 1000;
const max_raw_input_bytes: usize = 64 * 1024;
const default_raw_steps_cap: usize = 512;

pub const Target = enum {
    channel,
    broadcast,
    rwlock,
    semaphore,
    completion_queue,
    group,
    task_cancel,
    rwlock_mt,
};

const all_targets = [_]Target{
    .channel,
    .broadcast,
    .rwlock,
    .semaphore,
    .completion_queue,
    .group,
    .task_cancel,
    .rwlock_mt,
};

const Config = struct {
    seed: u64 = 0x210,
    iters: usize = 200,
    steps: usize = 48,
    steps_explicit: bool = false,
    target: ?Target = null, // null => all
    use_stdin: bool = false,
    file_path: ?[]const u8 = null,
    quiet: bool = false,
};

/// Fixed-capacity operation trace (no heap allocations, never perturbs leak checks).
const OpTrace = struct {
    const cap = 128;

    const Entry = struct {
        step: u16,
        byte: u8,
        name: []const u8,
        detail: [48]u8 = undefined,
        detail_len: u8 = 0,
    };

    entries: [cap]Entry = undefined,
    len: usize = 0,
    total: usize = 0,
    fail_msg: [256]u8 = undefined,
    fail_msg_len: usize = 0,

    fn reset(self: *OpTrace) void {
        self.len = 0;
        self.total = 0;
        self.fail_msg_len = 0;
    }

    fn record(self: *OpTrace, step: usize, byte: u8, name: []const u8, comptime fmt: []const u8, args: anytype) void {
        const idx = self.total % cap;
        self.entries[idx] = .{
            .step = @intCast(@min(step, std.math.maxInt(u16))),
            .byte = byte,
            .name = name,
        };
        const slice = std.fmt.bufPrint(&self.entries[idx].detail, fmt, args) catch self.entries[idx].detail[0..0];
        self.entries[idx].detail_len = @intCast(slice.len);
        self.total += 1;
        if (self.len < cap) self.len += 1;
    }

    fn fail(self: *OpTrace, err: anyerror, comptime fmt: []const u8, args: anytype) anyerror {
        const slice = std.fmt.bufPrint(&self.fail_msg, fmt, args) catch self.fail_msg[0..0];
        self.fail_msg_len = slice.len;
        return err;
    }

    fn dump(self: *const OpTrace) void {
        if (self.fail_msg_len > 0) {
            std.debug.print("  detail: {s}\n", .{self.fail_msg[0..self.fail_msg_len]});
        }
        const start = if (self.total > cap) self.total - cap else 0;
        std.debug.print("  op trace ({d} total, showing last {d}):\n", .{ self.total, self.len });
        for (0..self.len) |i| {
            const e = &self.entries[(start + i) % cap];
            if (e.detail_len > 0) {
                std.debug.print("    [{d:3}] 0x{x:0>2} {s} ({s})\n", .{ e.step, e.byte, e.name, e.detail[0..e.detail_len] });
            } else {
                std.debug.print("    [{d:3}] 0x{x:0>2} {s}\n", .{ e.step, e.byte, e.name });
            }
        }
    }
};

fn parseTarget(name: []const u8) ?Target {
    inline for (all_targets) |t| {
        if (std.mem.eql(u8, name, @tagName(t))) return t;
    }
    return null;
}

fn mix64(x_in: u64) u64 {
    var x = x_in +% 0x9E3779B97F4A7C15;
    x = (x ^ (x >> 30)) *% 0xBF58476D1CE4E5B9;
    x = (x ^ (x >> 27)) *% 0x94D049BB133111EB;
    return x ^ (x >> 31);
}

fn splitFlag(arg: []const u8) struct { key: []const u8, val: ?[]const u8 } {
    if (std.mem.findScalar(u8, arg, '=')) |eq| {
        return .{ .key = arg[0..eq], .val = arg[eq + 1 ..] };
    }
    return .{ .key = arg, .val = null };
}

fn printUsage() void {
    std.debug.print(
        \\Usage: model-fuzz [options]
        \\  --seed <u64>       Initial PRNG seed (decimal or 0x..., default: 0x210)
        \\  --iters <usize>    Number of seeded sessions (default: 200)
        \\  --steps <usize>    Max opcode bytes per session (default: 48)
        \\  --target <name>    Target: all (default), channel, broadcast, rwlock,
        \\                     semaphore, completion_queue, group, task_cancel, rwlock_mt
        \\  --stdin            Read raw fuzz bytes from stdin (single session, AFL++ mode)
        \\  --file <path>      Read raw fuzz bytes from file (single session, AFL++ @@ mode)
        \\  --quiet            Only print final summary or failures
        \\
    , .{});
}

fn parseArgs(args: []const []const u8) !Config {
    var cfg: Config = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const raw = args[i];
        if (std.mem.eql(u8, raw, "-h") or std.mem.eql(u8, raw, "--help")) {
            printUsage();
            std.process.exit(0);
        } else if (std.mem.eql(u8, raw, "--stdin")) {
            cfg.use_stdin = true;
        } else if (std.mem.eql(u8, raw, "--quiet")) {
            cfg.quiet = true;
        } else {
            const parts = splitFlag(raw);
            if (std.mem.eql(u8, parts.key, "--seed")) {
                const val = parts.val orelse blk: {
                    i += 1;
                    if (i >= args.len) return error.MissingFlagValue;
                    break :blk args[i];
                };
                cfg.seed = try std.fmt.parseInt(u64, val, 0);
            } else if (std.mem.eql(u8, parts.key, "--iters")) {
                const val = parts.val orelse blk: {
                    i += 1;
                    if (i >= args.len) return error.MissingFlagValue;
                    break :blk args[i];
                };
                cfg.iters = try std.fmt.parseInt(usize, val, 0);
            } else if (std.mem.eql(u8, parts.key, "--steps")) {
                const val = parts.val orelse blk: {
                    i += 1;
                    if (i >= args.len) return error.MissingFlagValue;
                    break :blk args[i];
                };
                cfg.steps = try std.fmt.parseInt(usize, val, 0);
                cfg.steps_explicit = true;
            } else if (std.mem.eql(u8, parts.key, "--target")) {
                const val = parts.val orelse blk: {
                    i += 1;
                    if (i >= args.len) return error.MissingFlagValue;
                    break :blk args[i];
                };
                if (std.mem.eql(u8, val, "all")) {
                    cfg.target = null;
                } else {
                    cfg.target = parseTarget(val) orelse {
                        std.debug.print("Unknown --target '{s}'\n", .{val});
                        return error.UnknownTarget;
                    };
                }
            } else if (std.mem.eql(u8, parts.key, "--file")) {
                const val = parts.val orelse blk: {
                    i += 1;
                    if (i >= args.len) return error.MissingFlagValue;
                    break :blk args[i];
                };
                cfg.file_path = val;
            } else {
                std.debug.print("Unknown option '{s}'\n", .{raw});
                printUsage();
                return error.UnknownOption;
            }
        }
    }
    if (cfg.use_stdin and cfg.file_path != null) {
        std.debug.print("Cannot specify both --stdin and --file\n", .{});
        return error.ConflictingInputModes;
    }
    return cfg;
}

fn readStdinAll(io: std.Io, allocator: std.mem.Allocator, max_bytes: usize) ![]u8 {
    const stdin = std.Io.File.stdin();
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var chunk: [4096]u8 = undefined;
    while (out.items.len < max_bytes) {
        const want = @min(chunk.len, max_bytes - out.items.len);
        const n = stdin.readStreaming(io, &.{chunk[0..want]}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        try out.appendSlice(allocator, chunk[0..n]);
    }
    return out.items;
}

fn readFileCapped(io: std.Io, path: []const u8, allocator: std.mem.Allocator, max_bytes: usize) ![]u8 {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var chunk: [4096]u8 = undefined;
    while (out.items.len < max_bytes) {
        const want = @min(chunk.len, max_bytes - out.items.len);
        const n = file.readStreaming(io, &.{chunk[0..want]}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        try out.appendSlice(allocator, chunk[0..n]);
    }
    return out.items;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const cfg = parseArgs(args) catch |err| {
        std.debug.print("Argument error: {s}\n", .{@errorName(err)});
        std.process.exit(2);
    };

    var trace: OpTrace = .{};

    // Raw bytes mode (AFL++ stdin or file).
    if (cfg.use_stdin or cfg.file_path != null) {
        const raw = if (cfg.use_stdin)
            try readStdinAll(init.io, arena, max_raw_input_bytes)
        else
            try readFileCapped(init.io, cfg.file_path.?, arena, max_raw_input_bytes);

        const cap_steps = if (cfg.steps_explicit) cfg.steps else default_raw_steps_cap;
        const target: Target = blk: {
            if (cfg.target) |t| break :blk t;
            if (raw.len == 0) return;
            break :blk all_targets[raw[0] % all_targets.len];
        };
        const payload_full = if (cfg.target == null and raw.len > 0) raw[1..] else raw;
        const payload = payload_full[0..@min(payload_full.len, cap_steps)];

        trace.reset();
        runSession(target, payload, init.gpa, &trace) catch |err| {
            std.debug.print("\n[FUZZ FAILURE] target={s} err={s} input_len={d}\n", .{
                @tagName(target),
                @errorName(err),
                payload.len,
            });
            if (cfg.file_path) |p| {
                std.debug.print("  repro: model-fuzz --target {s} --file {s}\n", .{ @tagName(target), p });
            } else {
                std.debug.print("  repro: model-fuzz --target {s} --stdin\n", .{@tagName(target)});
            }
            trace.dump();
            std.process.exit(1);
        };

        if (!cfg.quiet) {
            const msg = try std.fmt.allocPrint(
                arena,
                "fuzz ok: target={s} bytes={d} ops={d}\n",
                .{ @tagName(target), payload.len, trace.total },
            );
            try std.Io.File.stdout().writeStreamingAll(init.io, msg);
        }
        return;
    }

    // Seeded PRNG campaign mode.
    const buf = try arena.alloc(u8, cfg.steps);
    var per_target: [all_targets.len]usize = @splat(0);
    var total_ops: usize = 0;

    for (0..cfg.iters) |iter| {
        const target = cfg.target orelse all_targets[iter % all_targets.len];
        // iter == 0 uses cfg.seed directly so reproducing with `--seed 0x<session_seed> --iters 1`
        // generates the exact same byte stream.
        const session_seed: u64 = if (iter == 0)
            cfg.seed
        else
            mix64(cfg.seed ^ (@as(u64, iter) *% 0x9E3779B97F4A7C15));

        var prng = std.Random.DefaultPrng.init(session_seed);
        prng.fill(buf);

        trace.reset();
        runSession(target, buf, init.gpa, &trace) catch |err| {
            std.debug.print("\n[FUZZ FAILURE] target={s} iter={d}/{d} seed=0x{x} err={s}\n", .{
                @tagName(target),
                iter,
                cfg.iters,
                session_seed,
                @errorName(err),
            });
            std.debug.print("  repro: zig build fuzz -Dfuzz-target={s} -Dfuzz-seed=0x{x} -Dfuzz-iters=1 -Dfuzz-steps={d}\n", .{
                @tagName(target),
                session_seed,
                cfg.steps,
            });
            trace.dump();
            std.process.exit(1);
        };

        per_target[@backingInt(target)] += 1;
        total_ops += trace.total;
    }

    var out: std.Io.Writer.Allocating = .init(arena);
    try out.writer.print(
        "fuzz ok: {d} sessions, {d} ops, seed=0x{x}, steps={d}",
        .{ cfg.iters, total_ops, cfg.seed, cfg.steps },
    );
    if (!cfg.quiet) {
        try out.writer.writeAll(" [");
        var first = true;
        for (all_targets, 0..) |t, idx| {
            if (per_target[idx] == 0) continue;
            if (!first) try out.writer.writeAll(", ");
            first = false;
            try out.writer.print("{s}={d}", .{ @tagName(t), per_target[idx] });
        }
        try out.writer.writeAll("]");
    }
    try out.writer.writeAll("\n");
    try std.Io.File.stdout().writeStreamingAll(init.io, out.written());
}

fn runSession(target: Target, bytes: []const u8, backing: std.mem.Allocator, trace: *OpTrace) !void {
    var gpa: std.heap.SafeAllocator = .init(backing, .{});
    {
        errdefer _ = gpa.deinit();
        try fuzzBytes(target, bytes, gpa.allocator(), trace);
    }
    if (gpa.deinit() != 0) {
        return trace.fail(error.MemoryLeak, "SafeAllocator detected memory leak in target {s}", .{@tagName(target)});
    }
}

pub fn fuzzBytes(target: Target, bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    switch (target) {
        .channel => try fuzzChannel(bytes, allocator, trace),
        .broadcast => try fuzzBroadcast(bytes, allocator, trace),
        .rwlock => try fuzzRwLock(bytes, allocator, trace),
        .semaphore => try fuzzSemaphore(bytes, allocator, trace),
        .completion_queue => try fuzzCompletionQueue(bytes, allocator, trace),
        .group => try fuzzGroup(bytes, allocator, trace),
        .task_cancel => try fuzzTaskCancel(bytes, allocator, trace),
        .rwlock_mt => try fuzzRwLockMt(bytes, allocator, trace),
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn simpleQueueLen(queue: anytype) usize {
    var n: usize = 0;
    var cur = queue.head;
    while (cur) |node| : (cur = node.next) {
        n += 1;
        if (n > 64) break;
    }
    return n;
}

// ============================================================================
// Target 1: channel
// ============================================================================

fn fuzzChannel(bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    const rt = try zio.Runtime.init(allocator, .{ .executors = .exact(1) });
    defer rt.deinit();

    const hdr: u8 = if (bytes.len > 0) bytes[0] else 0;
    const ops = if (bytes.len > 0) bytes[1..] else bytes;
    const caps = [_]usize{ 0, 1, 3, 5 };
    const cap = caps[hdr % caps.len];

    var storage: [5]u32 = undefined;

    const Ring = struct {
        buf: [5]u32 = undefined,
        head: usize = 0,
        len: usize = 0,

        fn push(self: *@This(), val: u32) void {
            const idx = (self.head + self.len) % 5;
            self.buf[idx] = val;
            self.len += 1;
        }

        fn pop(self: *@This()) u32 {
            const v = self.buf[self.head];
            self.head = (self.head + 1) % 5;
            self.len -= 1;
            return v;
        }

        fn clear(self: *@This()) void {
            self.head = 0;
            self.len = 0;
        }
    };

    const SenderResult = enum { none, sent, closed, canceled };
    const SenderState = enum { idle, parked, admitted, closed_woken };

    const SenderSlot = struct {
        active: bool = false,
        state: SenderState = .idle,
        item: u32 = 0,
        done: bool = false,
        cancel_requested: bool = false,
        recancel_ok: bool = false,
        result: SenderResult = .none,
        handle: zio.JoinHandle(void) = undefined,

        fn run(self: *@This(), ch: *zio.Channel(u32)) void {
            defer self.done = true;
            if (ch.send(self.item)) |_| {
                self.result = .sent;
                if (self.cancel_requested) {
                    self.recancel_ok = if (zio.checkCancel()) |_| false else |_| true;
                }
            } else |err| switch (err) {
                error.Closed => {
                    self.result = .closed;
                    if (self.cancel_requested) {
                        self.recancel_ok = if (zio.checkCancel()) |_| false else |_| true;
                    }
                },
                error.Canceled => {
                    self.result = .canceled;
                },
            }
        }
    };

    const RecvResult = union(enum) {
        none,
        received: u32,
        closed,
        canceled,
        aborted,
    };
    const RecvState = enum { idle, parked, handed_off, closed_woken };

    const RecvSlot = struct {
        active: bool = false,
        is_select: bool = false,
        state: RecvState = .idle,
        expected_item: u32 = 0,
        abort_ev: zio.Event = .init,
        done: bool = false,
        cancel_requested: bool = false,
        recancel_ok: bool = false,
        result: RecvResult = .none,
        handle: zio.JoinHandle(void) = undefined,

        fn run(self: *@This(), ch: *zio.Channel(u32)) void {
            defer self.done = true;
            if (self.is_select) {
                var recv = ch.asyncReceive();
                const sel = zio.select(.{ .recv = &recv, .abort = &self.abort_ev }) catch |err| switch (err) {
                    error.Canceled => {
                        self.result = .canceled;
                        return;
                    },
                };
                switch (sel) {
                    .abort => {
                        self.result = .aborted;
                        if (self.cancel_requested) {
                            self.recancel_ok = if (zio.checkCancel()) |_| false else |_| true;
                        }
                    },
                    .recv => |res| {
                        if (res) |val| {
                            self.result = .{ .received = val };
                        } else |err| switch (err) {
                            error.Closed => self.result = .closed,
                        }
                        if (self.cancel_requested) {
                            self.recancel_ok = if (zio.checkCancel()) |_| false else |_| true;
                        }
                    },
                }
            } else {
                if (ch.receive()) |val| {
                    self.result = .{ .received = val };
                    if (self.cancel_requested) {
                        self.recancel_ok = if (zio.checkCancel()) |_| false else |_| true;
                    }
                } else |err| switch (err) {
                    error.Closed => {
                        self.result = .closed;
                        if (self.cancel_requested) {
                            self.recancel_ok = if (zio.checkCancel()) |_| false else |_| true;
                        }
                    },
                    error.Canceled => {
                        self.result = .canceled;
                    },
                }
            }
        }
    };

    const Oracle = struct {
        ch: zio.Channel(u32),
        cap: usize,
        ref_buf: Ring = .{},
        closed: bool = false,
        next_val: u32 = 1,
        sent: usize = 0,
        received: usize = 0,
        dropped: usize = 0,
        in_flight: usize = 0,
        senders: [2]SenderSlot = .{ .{}, .{} },
        receivers: [2]RecvSlot = .{ .{}, .{} },
        parked_senders: [2]usize = undefined,
        parked_senders_len: usize = 0,
        parked_receivers: [2]usize = undefined,
        parked_receivers_len: usize = 0,
        trace: *OpTrace,

        fn senderQueueLen(self: *@This()) usize {
            self.ch.impl.mutex.lockUncancelable();
            defer self.ch.impl.mutex.unlock();
            return simpleQueueLen(&self.ch.impl.sender_queue);
        }

        fn receiverQueueLen(self: *@This()) usize {
            self.ch.impl.mutex.lockUncancelable();
            defer self.ch.impl.mutex.unlock();
            return simpleQueueLen(&self.ch.impl.receiver_queue);
        }

        fn popParkedSender(self: *@This()) usize {
            const idx = self.parked_senders[0];
            if (self.parked_senders_len == 2) self.parked_senders[0] = self.parked_senders[1];
            self.parked_senders_len -= 1;
            return idx;
        }

        fn removeParkedSender(self: *@This(), target: usize) void {
            for (0..self.parked_senders_len) |i| {
                if (self.parked_senders[i] == target) {
                    if (i == 0 and self.parked_senders_len == 2) self.parked_senders[0] = self.parked_senders[1];
                    self.parked_senders_len -= 1;
                    return;
                }
            }
        }

        fn popParkedReceiver(self: *@This()) usize {
            const idx = self.parked_receivers[0];
            if (self.parked_receivers_len == 2) self.parked_receivers[0] = self.parked_receivers[1];
            self.parked_receivers_len -= 1;
            return idx;
        }

        fn removeParkedReceiver(self: *@This(), target: usize) void {
            for (0..self.parked_receivers_len) |i| {
                if (self.parked_receivers[i] == target) {
                    if (i == 0 and self.parked_receivers_len == 2) self.parked_receivers[0] = self.parked_receivers[1];
                    self.parked_receivers_len -= 1;
                    return;
                }
            }
        }

        fn finishSender(self: *@This(), idx: usize) !void {
            var s = &self.senders[idx];
            switch (s.state) {
                .admitted => {
                    if (s.result != .sent) {
                        return self.trace.fail(error.SenderResultMismatch, "admitted sender got {s}", .{@tagName(s.result)});
                    }
                    if (s.cancel_requested and !s.recancel_ok) {
                        return self.trace.fail(error.MissingRecancel, "admitted sender lost recancel after cancel", .{});
                    }
                },
                .closed_woken => {
                    if (s.result != .closed) {
                        return self.trace.fail(error.SenderResultMismatch, "closed_woken sender got {s}", .{@tagName(s.result)});
                    }
                    if (s.cancel_requested and !s.recancel_ok) {
                        return self.trace.fail(error.MissingRecancel, "closed_woken sender lost recancel after cancel", .{});
                    }
                },
                .parked => {
                    if (s.result != .canceled) {
                        return self.trace.fail(error.SenderResultMismatch, "parked canceled sender got {s}", .{@tagName(s.result)});
                    }
                    self.removeParkedSender(idx);
                },
                .idle => unreachable,
            }
            s.active = false;
            s.state = .idle;
        }

        fn finishReceiver(self: *@This(), idx: usize) !void {
            var r = &self.receivers[idx];
            switch (r.state) {
                .handed_off => {
                    switch (r.result) {
                        .received => |val| {
                            if (val != r.expected_item) {
                                return self.trace.fail(
                                    error.FifoOrderViolation,
                                    "handed-off receiver expected {d}, got {d}",
                                    .{ r.expected_item, val },
                                );
                            }
                            self.in_flight -= 1;
                            self.received += 1;
                        },
                        else => return self.trace.fail(error.ReceiverResultMismatch, "handed-off receiver got {s}", .{@tagName(r.result)}),
                    }
                    if (r.cancel_requested and !r.recancel_ok) {
                        return self.trace.fail(error.MissingRecancel, "handed-off receiver lost recancel after cancel", .{});
                    }
                },
                .closed_woken => {
                    if (r.result != .closed) {
                        return self.trace.fail(error.ReceiverResultMismatch, "closed_woken receiver got {s}", .{@tagName(r.result)});
                    }
                    if (r.cancel_requested and !r.recancel_ok) {
                        return self.trace.fail(error.MissingRecancel, "closed_woken receiver lost recancel after cancel", .{});
                    }
                },
                .parked => {
                    if (r.is_select and !r.cancel_requested) {
                        if (r.result != .aborted) {
                            return self.trace.fail(error.ReceiverResultMismatch, "aborted select receiver got {s}", .{@tagName(r.result)});
                        }
                    } else if (r.result != .canceled) {
                        return self.trace.fail(error.ReceiverResultMismatch, "canceled parked receiver got {s}", .{@tagName(r.result)});
                    }
                    self.removeParkedReceiver(idx);
                },
                .idle => unreachable,
            }
            r.active = false;
            r.state = .idle;
        }

        fn reapDone(self: *@This()) !void {
            for (0..self.senders.len) |i| {
                if (self.senders[i].active and self.senders[i].done) {
                    self.senders[i].handle.join();
                    try self.finishSender(i);
                }
            }
            for (0..self.receivers.len) |i| {
                if (self.receivers[i].active and self.receivers[i].done) {
                    self.receivers[i].handle.join();
                    try self.finishReceiver(i);
                }
            }
        }

        fn checkInvariants(self: *@This()) !void {
            self.ch.impl.mutex.lockUncancelable();
            const count = self.ch.impl.count;
            const closed = self.ch.impl.closed;
            const sq = simpleQueueLen(&self.ch.impl.sender_queue);
            const rq = simpleQueueLen(&self.ch.impl.receiver_queue);
            self.ch.impl.mutex.unlock();

            if (count > self.cap) {
                return self.trace.fail(error.CapacityExceeded, "count={d} > cap={d}", .{ count, self.cap });
            }
            if (count != self.ref_buf.len) {
                return self.trace.fail(error.CountMismatch, "actual count={d}, oracle len={d}", .{ count, self.ref_buf.len });
            }
            if (closed != self.closed) {
                return self.trace.fail(error.ClosedMismatch, "actual closed={}, oracle closed={}", .{ closed, self.closed });
            }
            if (sq != self.parked_senders_len) {
                return self.trace.fail(error.SenderQueueMismatch, "actual sq={d}, oracle sq={d}", .{ sq, self.parked_senders_len });
            }
            if (rq != self.parked_receivers_len) {
                return self.trace.fail(error.ReceiverQueueMismatch, "actual rq={d}, oracle rq={d}", .{ rq, self.parked_receivers_len });
            }
            if (self.sent != self.ref_buf.len + self.received + self.dropped + self.in_flight) {
                return self.trace.fail(
                    error.ItemConservationViolation,
                    "sent={d} != buf={d}+recv={d}+drop={d}+inflight={d}",
                    .{ self.sent, self.ref_buf.len, self.received, self.dropped, self.in_flight },
                );
            }
        }

        fn cleanup(self: *@This()) void {
            for (0..self.senders.len) |i| {
                if (self.senders[i].active) {
                    self.senders[i].handle.cancel();
                    self.senders[i].active = false;
                }
            }
            for (0..self.receivers.len) |i| {
                if (self.receivers[i].active) {
                    self.receivers[i].handle.cancel();
                    self.receivers[i].active = false;
                }
            }
        }
    };

    var o: Oracle = .{
        .ch = zio.Channel(u32).init(storage[0..cap]),
        .cap = cap,
        .trace = trace,
    };
    defer o.cleanup();

    trace.record(0, hdr, "init", "cap={d}", .{cap});
    try o.checkInvariants();

    for (ops, 0..) |b, step_idx| {
        try o.reapDone();
        const op = b % 10;
        switch (op) {
            0 => { // trySend
                const val = o.next_val;
                o.next_val += 1;
                if (o.ch.trySend(val)) |_| {
                    if (o.closed) return trace.fail(error.SendOnClosed, "trySend succeeded after close", .{});
                    if (o.ref_buf.len == 0 and o.parked_receivers_len > 0) {
                        const r_idx = o.popParkedReceiver();
                        o.receivers[r_idx].state = .handed_off;
                        o.receivers[r_idx].expected_item = val;
                        o.sent += 1;
                        o.in_flight += 1;
                        trace.record(step_idx + 1, b, "trySend", "handoff={d}->r{d}", .{ val, r_idx });
                    } else if (o.ref_buf.len < o.cap) {
                        o.ref_buf.push(val);
                        o.sent += 1;
                        trace.record(step_idx + 1, b, "trySend", "buffered={d}", .{val});
                    } else {
                        return trace.fail(error.UnexpectedSendSuccess, "trySend succeeded when full", .{});
                    }
                } else |err| switch (err) {
                    error.Closed => {
                        if (!o.closed) return trace.fail(error.UnexpectedClosed, "trySend got Closed while open", .{});
                        trace.record(step_idx + 1, b, "trySend", "Closed", .{});
                    },
                    error.WouldBlock => {
                        if (o.closed) return trace.fail(error.ExpectedClosed, "trySend got WouldBlock while closed", .{});
                        if (o.ref_buf.len < o.cap or (o.ref_buf.len == 0 and o.parked_receivers_len > 0)) {
                            return trace.fail(error.UnexpectedWouldBlock, "trySend WouldBlock with space/receiver", .{});
                        }
                        trace.record(step_idx + 1, b, "trySend", "WouldBlock", .{});
                    },
                }
            },
            1 => { // tryReceive
                if (o.ch.tryReceive()) |got| {
                    if (o.ref_buf.len > 0) {
                        const exp = o.ref_buf.pop();
                        if (got != exp) {
                            return trace.fail(error.FifoOrderViolation, "tryReceive expected {d}, got {d}", .{ exp, got });
                        }
                        o.received += 1;
                        if (!o.closed and o.parked_senders_len > 0) {
                            const s_idx = o.popParkedSender();
                            o.senders[s_idx].state = .admitted;
                            o.ref_buf.push(o.senders[s_idx].item);
                            o.sent += 1;
                        }
                        trace.record(step_idx + 1, b, "tryReceive", "val={d}", .{got});
                    } else if (!o.closed and o.parked_senders_len > 0) {
                        const s_idx = o.popParkedSender();
                        const exp = o.senders[s_idx].item;
                        if (got != exp) {
                            return trace.fail(error.FifoOrderViolation, "unbuf tryReceive expected {d}, got {d}", .{ exp, got });
                        }
                        o.senders[s_idx].state = .admitted;
                        o.sent += 1;
                        o.received += 1;
                        trace.record(step_idx + 1, b, "tryReceive", "direct={d}<-s{d}", .{ got, s_idx });
                    } else {
                        return trace.fail(error.UnexpectedReceiveSuccess, "tryReceive got {d} on empty channel", .{got});
                    }
                } else |err| switch (err) {
                    error.Closed => {
                        if (!o.closed or o.ref_buf.len > 0) {
                            return trace.fail(error.PrematureClosed, "tryReceive Closed with closed={} buf={d}", .{ o.closed, o.ref_buf.len });
                        }
                        trace.record(step_idx + 1, b, "tryReceive", "Closed", .{});
                    },
                    error.WouldBlock => {
                        if (o.ref_buf.len > 0 or o.closed or o.parked_senders_len > 0) {
                            return trace.fail(error.UnexpectedWouldBlock, "tryReceive WouldBlock with items/closed/sender", .{});
                        }
                        trace.record(step_idx + 1, b, "tryReceive", "WouldBlock", .{});
                    },
                }
            },
            2 => { // spawnSend
                const slot_opt: ?usize = if (!o.senders[0].active) 0 else if (!o.senders[1].active) 1 else null;
                if (slot_opt) |s_idx| {
                    const val = o.next_val;
                    o.next_val += 1;
                    o.senders[s_idx] = .{
                        .active = true,
                        .state = .parked,
                        .item = val,
                    };
                    o.senders[s_idx].handle = try zio.spawn(SenderSlot.run, .{ &o.senders[s_idx], &o.ch });
                    const target_sq = o.parked_senders_len + 1;
                    var parked = false;
                    for (0..max_yields) |_| {
                        if (o.senders[s_idx].done) break;
                        if (o.senderQueueLen() == target_sq) {
                            parked = true;
                            break;
                        }
                        try zio.yield();
                    }
                    if (o.senders[s_idx].done) {
                        o.senders[s_idx].handle.join();
                        const res = o.senders[s_idx].result;
                        o.senders[s_idx].active = false;
                        o.senders[s_idx].state = .idle;
                        if (o.closed) {
                            if (res != .closed) return trace.fail(error.ExpectedClosed, "spawnSend got {s} when closed", .{@tagName(res)});
                            trace.record(step_idx + 1, b, "spawnSend", "s{d} Closed", .{s_idx});
                        } else if (o.ref_buf.len == 0 and o.parked_receivers_len > 0) {
                            if (res != .sent) return trace.fail(error.SenderResultMismatch, "spawnSend handoff got {s}", .{@tagName(res)});
                            const r_idx = o.popParkedReceiver();
                            o.receivers[r_idx].state = .handed_off;
                            o.receivers[r_idx].expected_item = val;
                            o.sent += 1;
                            o.in_flight += 1;
                            trace.record(step_idx + 1, b, "spawnSend", "s{d} handoff={d}->r{d}", .{ s_idx, val, r_idx });
                        } else if (o.ref_buf.len < o.cap) {
                            if (res != .sent) return trace.fail(error.SenderResultMismatch, "spawnSend buf got {s}", .{@tagName(res)});
                            o.ref_buf.push(val);
                            o.sent += 1;
                            trace.record(step_idx + 1, b, "spawnSend", "s{d} buffered={d}", .{ s_idx, val });
                        } else {
                            return trace.fail(error.UnexpectedSendSuccess, "spawnSend finished immediately when full", .{});
                        }
                    } else if (parked) {
                        if (o.closed or o.ref_buf.len < o.cap or o.parked_receivers_len > 0) {
                            return trace.fail(error.UnexpectedPark, "spawnSend parked unexpectedly", .{});
                        }
                        o.parked_senders[o.parked_senders_len] = s_idx;
                        o.parked_senders_len += 1;
                        trace.record(step_idx + 1, b, "spawnSend", "s{d} parked={d}", .{ s_idx, val });
                    } else {
                        return trace.fail(error.SenderTimedOut, "spawnSend neither parked nor finished", .{});
                    }
                }
            },
            3, 6 => { // spawnReceive (3) or selectRecv (6)
                const is_sel = (op == 6);
                const slot_opt: ?usize = if (!o.receivers[0].active) 0 else if (!o.receivers[1].active) 1 else null;
                if (slot_opt) |r_idx| {
                    o.receivers[r_idx] = .{
                        .active = true,
                        .is_select = is_sel,
                        .state = .parked,
                    };
                    o.receivers[r_idx].handle = try zio.spawn(RecvSlot.run, .{ &o.receivers[r_idx], &o.ch });
                    const target_rq = o.parked_receivers_len + 1;
                    var parked = false;
                    for (0..max_yields) |_| {
                        if (o.receivers[r_idx].done) break;
                        if (o.receiverQueueLen() == target_rq) {
                            parked = true;
                            break;
                        }
                        try zio.yield();
                    }
                    const op_name = if (is_sel) "selectRecv" else "spawnRecv";
                    if (o.receivers[r_idx].done) {
                        o.receivers[r_idx].handle.join();
                        const res = o.receivers[r_idx].result;
                        o.receivers[r_idx].active = false;
                        o.receivers[r_idx].state = .idle;
                        if (o.ref_buf.len > 0) {
                            const exp = o.ref_buf.pop();
                            switch (res) {
                                .received => |got| {
                                    if (got != exp) return trace.fail(error.FifoOrderViolation, "{s} expected {d}, got {d}", .{ op_name, exp, got });
                                    o.received += 1;
                                    if (!o.closed and o.parked_senders_len > 0) {
                                        const s_idx = o.popParkedSender();
                                        o.senders[s_idx].state = .admitted;
                                        o.ref_buf.push(o.senders[s_idx].item);
                                        o.sent += 1;
                                    }
                                    trace.record(step_idx + 1, b, op_name, "r{d} val={d}", .{ r_idx, got });
                                },
                                else => return trace.fail(error.ReceiverResultMismatch, "{s} got {s} with buffered items", .{ op_name, @tagName(res) }),
                            }
                        } else if (o.closed) {
                            if (res != .closed) return trace.fail(error.ExpectedClosed, "{s} got {s} when closed", .{ op_name, @tagName(res) });
                            trace.record(step_idx + 1, b, op_name, "r{d} Closed", .{r_idx});
                        } else if (o.parked_senders_len > 0) {
                            const s_idx = o.popParkedSender();
                            const exp = o.senders[s_idx].item;
                            switch (res) {
                                .received => |got| {
                                    if (got != exp) return trace.fail(error.FifoOrderViolation, "{s} unbuf expected {d}, got {d}", .{ op_name, exp, got });
                                    o.senders[s_idx].state = .admitted;
                                    o.sent += 1;
                                    o.received += 1;
                                    trace.record(step_idx + 1, b, op_name, "r{d} direct={d}<-s{d}", .{ r_idx, got, s_idx });
                                },
                                else => return trace.fail(error.ReceiverResultMismatch, "{s} unbuf got {s}", .{ op_name, @tagName(res) }),
                            }
                        } else {
                            return trace.fail(error.UnexpectedReceiveSuccess, "{s} finished immediately on empty channel", .{op_name});
                        }
                    } else if (parked) {
                        if (o.closed or o.ref_buf.len > 0 or o.parked_senders_len > 0) {
                            return trace.fail(error.UnexpectedPark, "{s} parked unexpectedly", .{op_name});
                        }
                        o.parked_receivers[o.parked_receivers_len] = r_idx;
                        o.parked_receivers_len += 1;
                        trace.record(step_idx + 1, b, op_name, "r{d} parked", .{r_idx});
                    } else {
                        return trace.fail(error.ReceiverTimedOut, "{s} neither parked nor finished", .{op_name});
                    }
                }
            },
            4 => { // cancelSender
                const pref: usize = (b >> 4) & 1;
                const s_idx_opt: ?usize = if (o.senders[pref].active) pref else if (o.senders[1 - pref].active) 1 - pref else null;
                if (s_idx_opt) |s_idx| {
                    o.senders[s_idx].cancel_requested = true;
                    o.senders[s_idx].handle.cancel();
                    trace.record(step_idx + 1, b, "cancelSender", "s{d} st={s} res={s}", .{
                        s_idx,
                        @tagName(o.senders[s_idx].state),
                        @tagName(o.senders[s_idx].result),
                    });
                    try o.finishSender(s_idx);
                }
            },
            5 => { // cancelReceiver (either handle.cancel or select abort_ev.set)
                const pref: usize = (b >> 4) & 1;
                const r_idx_opt: ?usize = if (o.receivers[pref].active) pref else if (o.receivers[1 - pref].active) 1 - pref else null;
                if (r_idx_opt) |r_idx| {
                    if (o.receivers[r_idx].is_select and (b & 0x20) != 0) {
                        o.receivers[r_idx].abort_ev.set();
                        for (0..max_yields) |_| {
                            if (o.receivers[r_idx].done) break;
                            try zio.yield();
                        }
                        if (!o.receivers[r_idx].done) {
                            return trace.fail(error.SelectAbortTimedOut, "select receiver did not wake on event", .{});
                        }
                        o.receivers[r_idx].handle.join();
                        trace.record(step_idx + 1, b, "abortSelectRecv", "r{d} st={s} res={s}", .{
                            r_idx,
                            @tagName(o.receivers[r_idx].state),
                            @tagName(o.receivers[r_idx].result),
                        });
                    } else {
                        o.receivers[r_idx].cancel_requested = true;
                        o.receivers[r_idx].handle.cancel();
                        trace.record(step_idx + 1, b, "cancelRecv", "r{d} st={s} res={s}", .{
                            r_idx,
                            @tagName(o.receivers[r_idx].state),
                            @tagName(o.receivers[r_idx].result),
                        });
                    }
                    try o.finishReceiver(r_idx);
                }
            },
            7 => { // close(.graceful)
                o.ch.close(.graceful);
                o.closed = true;
                while (o.parked_senders_len > 0) {
                    const s_idx = o.popParkedSender();
                    o.senders[s_idx].state = .closed_woken;
                }
                while (o.parked_receivers_len > 0) {
                    const r_idx = o.popParkedReceiver();
                    o.receivers[r_idx].state = .closed_woken;
                }
                trace.record(step_idx + 1, b, "closeGraceful", "buf={d}", .{o.ref_buf.len});
            },
            8 => { // close(.immediate)
                o.ch.close(.immediate);
                o.closed = true;
                o.dropped += o.ref_buf.len;
                o.ref_buf.clear();
                while (o.parked_senders_len > 0) {
                    const s_idx = o.popParkedSender();
                    o.senders[s_idx].state = .closed_woken;
                }
                while (o.parked_receivers_len > 0) {
                    const r_idx = o.popParkedReceiver();
                    o.receivers[r_idx].state = .closed_woken;
                }
                trace.record(step_idx + 1, b, "closeImmediate", "dropped_total={d}", .{o.dropped});
            },
            9 => { // yield
                try zio.yield();
                try o.reapDone();
                trace.record(step_idx + 1, b, "yield", "buf={d}", .{o.ref_buf.len});
            },
            else => unreachable,
        }
        try o.reapDone();
        try o.checkInvariants();
    }

    // Drain graceful-closed buffer completely to confirm FIFO order and final error.Closed.
    if (o.closed) {
        while (o.ref_buf.len > 0) {
            const exp = o.ref_buf.pop();
            const got = o.ch.tryReceive() catch |err| {
                return trace.fail(error.GracefulDrainFailed, "expected {d}, got {s}", .{ exp, @errorName(err) });
            };
            if (got != exp) {
                return trace.fail(error.FifoOrderViolation, "drain expected {d}, got {d}", .{ exp, got });
            }
            o.received += 1;
        }
        if (o.ch.tryReceive()) |val| {
            return trace.fail(error.ExpectedClosed, "expected Closed after drain, got {d}", .{val});
        } else |err| {
            if (err != error.Closed) return trace.fail(error.ExpectedClosed, "expected Closed, got {s}", .{@errorName(err)});
        }
    }
    try o.checkInvariants();
}

// ============================================================================
// Target 2: broadcast
// ============================================================================

fn fuzzBroadcast(bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    const rt = try zio.Runtime.init(allocator, .{ .executors = .exact(1) });
    defer rt.deinit();

    const hdr: u8 = if (bytes.len > 0) bytes[0] else 0;
    const ops = if (bytes.len > 0) bytes[1..] else bytes;
    const caps = [_]usize{ 1, 2, 3, 5 };
    const cap = caps[hdr % caps.len];
    const wrap_start = ((hdr >> 2) & 1) != 0;

    const Channel = zio.BroadcastChannel(u32);
    var storage: [5]u32 = undefined;
    var ch = Channel.init(storage[0..cap]);
    const base_pos: usize = if (wrap_start) std.math.maxInt(usize) - 2 else 0;
    if (wrap_start) {
        ch.impl.write_pos = base_pos;
    }

    const WaitOutcome = union(enum) {
        none,
        value: u32,
        lagged,
        closed,
        canceled,
        aborted,
    };

    const ConsumerWaiter = struct {
        active: bool = false,
        is_select: bool = false,
        done: bool = false,
        cancel_ev: zio.Event = .init,
        outcome: WaitOutcome = .none,
        handle: zio.JoinHandle(void) = undefined,

        fn run(self: *@This(), bc: *Channel, consumer: *Channel.Consumer) void {
            defer self.done = true;
            if (self.is_select) {
                var recv = bc.asyncReceive(consumer);
                const sel = zio.select(.{ .bc = &recv, .abort = &self.cancel_ev }) catch |err| switch (err) {
                    error.Canceled => {
                        self.outcome = .canceled;
                        return;
                    },
                };
                switch (sel) {
                    .abort => self.outcome = .aborted,
                    .bc => |res| {
                        if (res) |val| {
                            self.outcome = .{ .value = val };
                        } else |err| switch (err) {
                            error.Lagged => self.outcome = .lagged,
                            error.Closed => self.outcome = .closed,
                        }
                    },
                }
            } else {
                if (bc.receive(consumer)) |val| {
                    self.outcome = .{ .value = val };
                } else |err| switch (err) {
                    error.Lagged => self.outcome = .lagged,
                    error.Closed => self.outcome = .closed,
                    error.Canceled => self.outcome = .canceled,
                }
            }
        }
    };

    const Oracle = struct {
        ch: *Channel,
        cap: usize,
        base_pos: usize,
        sent_count: usize = 0,
        closed: bool = false,
        consumers: [3]Channel.Consumer,
        ref_pos: [3]usize,
        waiters: [3]ConsumerWaiter = .{ .{}, .{}, .{} },
        history: [1024]u32 = undefined,
        trace: *OpTrace,

        fn writePos(self: *const @This()) usize {
            return self.base_pos +% self.sent_count;
        }

        fn expectedValueAt(self: *const @This(), read_pos: usize) u32 {
            const seq = read_pos -% self.base_pos;
            return self.history[seq % self.history.len];
        }

        fn waitQueueLen(self: *@This()) usize {
            self.ch.impl.mutex.lockUncancelable();
            defer self.ch.impl.mutex.unlock();
            return simpleQueueLen(&self.ch.impl.wait_queue);
        }

        fn validateOutcome(self: *@This(), c: usize, outcome: WaitOutcome) !void {
            const wpos = self.writePos();
            const rpos = self.ref_pos[c];
            const unread = wpos -% rpos;
            switch (outcome) {
                .none => return self.trace.fail(error.MissingOutcome, "c{d} finished without outcome", .{c}),
                .canceled, .aborted => {
                    if (self.consumers[c].read_pos != rpos) {
                        return self.trace.fail(error.PosMovedOnCancel, "c{d} read_pos moved on {s}", .{ c, @tagName(outcome) });
                    }
                },
                .value => |got| {
                    if (unread == 0) {
                        return self.trace.fail(error.SpuriousReceive, "c{d} received {d} with unread=0", .{ c, got });
                    }
                    if (unread > self.cap) {
                        return self.trace.fail(error.MissedLag, "c{d} received {d} instead of Lagged (unread={d} > cap={d})", .{ c, got, unread, self.cap });
                    }
                    const exp = self.expectedValueAt(rpos);
                    if (got != exp) {
                        return self.trace.fail(error.ValueMismatch, "c{d} expected {d}, got {d}", .{ c, exp, got });
                    }
                    self.ref_pos[c] = rpos +% 1;
                    if (self.consumers[c].read_pos != self.ref_pos[c]) {
                        return self.trace.fail(error.PosMismatch, "c{d} pos after receive mismatch", .{c});
                    }
                },
                .lagged => {
                    if (unread <= self.cap) {
                        return self.trace.fail(error.SpuriousLag, "c{d} Lagged with unread={d} <= cap={d}", .{ c, unread, self.cap });
                    }
                    self.ref_pos[c] = wpos -% self.cap;
                    if (self.consumers[c].read_pos != self.ref_pos[c]) {
                        return self.trace.fail(error.PosMismatch, "c{d} pos after Lagged mismatch", .{c});
                    }
                },
                .closed => {
                    if (!self.closed or unread != 0) {
                        return self.trace.fail(error.SpuriousClosed, "c{d} Closed with closed={} unread={d}", .{ c, self.closed, unread });
                    }
                    if (self.consumers[c].read_pos != rpos) {
                        return self.trace.fail(error.PosMismatch, "c{d} pos moved on Closed", .{c});
                    }
                },
            }
        }

        fn reapDone(self: *@This()) !void {
            for (0..3) |c| {
                if (self.waiters[c].active and self.waiters[c].done) {
                    self.waiters[c].handle.join();
                    self.waiters[c].active = false;
                    try self.validateOutcome(c, self.waiters[c].outcome);
                }
            }
        }

        fn checkInvariants(self: *@This()) !void {
            self.ch.impl.mutex.lockUncancelable();
            const wpos = self.ch.impl.write_pos;
            const widx = self.ch.impl.write_idx;
            const closed = self.ch.impl.closed;
            self.ch.impl.mutex.unlock();

            if (wpos != self.writePos()) {
                return self.trace.fail(error.WritePosMismatch, "actual wpos={d}, oracle={d}", .{ wpos, self.writePos() });
            }
            if (widx != (self.sent_count % self.cap)) {
                return self.trace.fail(error.WriteIdxMismatch, "actual widx={d}, oracle={d}", .{ widx, self.sent_count % self.cap });
            }
            if (closed != self.closed) {
                return self.trace.fail(error.ClosedMismatch, "actual closed={}, oracle={}", .{ closed, self.closed });
            }
            for (0..3) |c| {
                if (!self.waiters[c].active) {
                    if (self.consumers[c].read_pos != self.ref_pos[c]) {
                        return self.trace.fail(error.ConsumerPosMismatch, "c{d} actual={d} oracle={d}", .{ c, self.consumers[c].read_pos, self.ref_pos[c] });
                    }
                }
            }
        }

        fn cleanup(self: *@This()) void {
            for (0..3) |c| {
                if (self.waiters[c].active) {
                    self.waiters[c].handle.cancel();
                    self.waiters[c].active = false;
                }
            }
        }
    };

    var o: Oracle = .{
        .ch = &ch,
        .cap = cap,
        .base_pos = base_pos,
        .consumers = .{ ch.subscribe(), ch.subscribe(), ch.subscribe() },
        .ref_pos = .{ base_pos, base_pos, base_pos },
        .trace = trace,
    };
    defer o.cleanup();

    trace.record(0, hdr, "init", "cap={d} wrap={}", .{ cap, wrap_start });
    try o.checkInvariants();

    for (ops, 0..) |b, step_idx| {
        try o.reapDone();
        const op = b % 8;
        const c: usize = (b >> 3) % 3;
        switch (op) {
            0 => { // send
                const val: u32 = @truncate(o.sent_count + 1);
                if (o.ch.send(val)) |_| {
                    if (o.closed) return trace.fail(error.SendOnClosed, "broadcast send succeeded after close", .{});
                    o.history[o.sent_count % o.history.len] = val;
                    o.sent_count += 1;
                    trace.record(step_idx + 1, b, "send", "val={d}", .{val});
                } else |err| switch (err) {
                    error.Closed => {
                        if (!o.closed) return trace.fail(error.UnexpectedClosed, "broadcast send Closed while open", .{});
                        trace.record(step_idx + 1, b, "send", "Closed", .{});
                    },
                }
            },
            1 => { // tryReceive(c)
                if (!o.waiters[c].active) {
                    const unread = o.writePos() -% o.ref_pos[c];
                    if (o.ch.tryReceive(&o.consumers[c])) |got| {
                        try o.validateOutcome(c, .{ .value = got });
                        trace.record(step_idx + 1, b, "tryReceive", "c{d}={d}", .{ c, got });
                    } else |err| switch (err) {
                        error.Lagged => {
                            try o.validateOutcome(c, .lagged);
                            trace.record(step_idx + 1, b, "tryReceive", "c{d} Lagged", .{c});
                        },
                        error.Closed => {
                            try o.validateOutcome(c, .closed);
                            trace.record(step_idx + 1, b, "tryReceive", "c{d} Closed", .{c});
                        },
                        error.WouldBlock => {
                            if (unread != 0 or o.closed) {
                                return trace.fail(error.UnexpectedWouldBlock, "c{d} WouldBlock with unread={d} closed={}", .{ c, unread, o.closed });
                            }
                            trace.record(step_idx + 1, b, "tryReceive", "c{d} WouldBlock", .{c});
                        },
                    }
                }
            },
            2, 3 => { // spawnReceive(c) (2) or spawnSelect(c) (3)
                const is_sel = (op == 3);
                if (!o.waiters[c].active) {
                    const unread_before = o.writePos() -% o.ref_pos[c];
                    const wq_before = o.waitQueueLen();
                    o.waiters[c] = .{ .active = true, .is_select = is_sel };
                    o.waiters[c].handle = try zio.spawn(ConsumerWaiter.run, .{ &o.waiters[c], o.ch, &o.consumers[c] });
                    for (0..max_yields) |_| {
                        if (o.waiters[c].done) break;
                        if (o.waitQueueLen() > wq_before) break;
                        try zio.yield();
                    }
                    const name = if (is_sel) "spawnSelect" else "spawnRecv";
                    if (o.waiters[c].done) {
                        o.waiters[c].handle.join();
                        o.waiters[c].active = false;
                        // Must NOT spuriously wake when unread == 0 and !closed.
                        if (unread_before == 0 and !o.closed) {
                            return trace.fail(error.SpuriousSelectWake, "{s} c{d} finished ({s}) with unread=0 !closed", .{
                                name,
                                c,
                                @tagName(o.waiters[c].outcome),
                            });
                        }
                        try o.validateOutcome(c, o.waiters[c].outcome);
                        trace.record(step_idx + 1, b, name, "c{d} imm={s}", .{ c, @tagName(o.waiters[c].outcome) });
                    } else {
                        if (unread_before > 0 or o.closed) {
                            return trace.fail(error.UnexpectedPark, "{s} c{d} parked with unread={d} closed={}", .{ name, c, unread_before, o.closed });
                        }
                        trace.record(step_idx + 1, b, name, "c{d} parked", .{c});
                    }
                }
            },
            4 => { // cancelWaiter(c)
                if (o.waiters[c].active) {
                    if (o.waiters[c].is_select and (b & 0x40) != 0) {
                        o.waiters[c].cancel_ev.set();
                        for (0..max_yields) |_| {
                            if (o.waiters[c].done) break;
                            try zio.yield();
                        }
                        if (!o.waiters[c].done) return trace.fail(error.SelectAbortTimedOut, "broadcast select abort timed out", .{});
                        o.waiters[c].handle.join();
                        trace.record(step_idx + 1, b, "abortSelect", "c{d}={s}", .{ c, @tagName(o.waiters[c].outcome) });
                    } else {
                        o.waiters[c].handle.cancel();
                        trace.record(step_idx + 1, b, "cancelWaiter", "c{d}={s}", .{ c, @tagName(o.waiters[c].outcome) });
                    }
                    o.waiters[c].active = false;
                    try o.validateOutcome(c, o.waiters[c].outcome);
                }
            },
            5 => { // subscribe(c)
                if (!o.waiters[c].active) {
                    o.consumers[c] = o.ch.subscribe();
                    o.ref_pos[c] = o.writePos();
                    trace.record(step_idx + 1, b, "subscribe", "c{d}", .{c});
                }
            },
            6 => { // close
                o.ch.close();
                o.closed = true;
                trace.record(step_idx + 1, b, "close", "", .{});
            },
            7 => { // yield
                try zio.yield();
                try o.reapDone();
                trace.record(step_idx + 1, b, "yield", "", .{});
            },
            else => unreachable,
        }
        try o.reapDone();
        try o.checkInvariants();
    }
}

// ============================================================================
// Target 3: rwlock (single-executor cooperative)
// ============================================================================

const RwCount = @Int(.unsigned, @divFloor(@bitSizeOf(usize) - 1, 2));
const rw_is_writing: usize = 1;
const rw_writer_bit: usize = 1 << 1;
const rw_reader_bit: usize = 1 << (1 + @bitSizeOf(RwCount));
const rw_writer_shift: std.math.Log2Int(usize) = @intCast(@ctz(rw_writer_bit));
const rw_reader_shift: std.math.Log2Int(usize) = @intCast(@ctz(rw_reader_bit));
const rw_writer_mask: usize = @as(usize, std.math.maxInt(RwCount)) << rw_writer_shift;
const rw_reader_mask: usize = @as(usize, std.math.maxInt(RwCount)) << rw_reader_shift;

fn fuzzRwLock(bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    const rt = try zio.Runtime.init(allocator, .{ .executors = .exact(1) });
    defer rt.deinit();

    const Oracle = struct {
        rw: zio.RwLock = .init,
        direct_readers: usize = 0,
        direct_writer: bool = false,
        active_readers: usize = 0,
        active_writers: usize = 0,
        mutex_violation: bool = false,
        writers: [2]WriterSlot = .{ .{}, .{} },
        readers: [2]ReaderSlot = .{ .{}, .{} },
        trace: *OpTrace,

        const WriterSlot = struct {
            active: bool = false,
            uncancelable: bool = false,
            started: bool = false,
            holding: bool = false,
            done: bool = false,
            gate: zio.Event = .init,
            handle: zio.JoinHandle(void) = undefined,

            fn run(self: *@This(), o: *OracleRef) void {
                defer self.done = true;
                self.started = true;
                if (self.uncancelable) {
                    o.rw.lockUncancelable();
                } else {
                    o.rw.lock() catch return;
                }
                self.holding = true;
                o.active_writers += 1;
                if (o.active_writers > 1 or o.active_readers > 0) o.mutex_violation = true;
                self.gate.wait() catch {};
                if (o.active_writers > 1 or o.active_readers > 0) o.mutex_violation = true;
                o.active_writers -= 1;
                self.holding = false;
                o.rw.unlock();
            }
        };

        const ReaderSlot = struct {
            active: bool = false,
            uncancelable: bool = false,
            started: bool = false,
            holding: bool = false,
            done: bool = false,
            gate: zio.Event = .init,
            handle: zio.JoinHandle(void) = undefined,

            fn run(self: *@This(), o: *OracleRef) void {
                defer self.done = true;
                self.started = true;
                if (self.uncancelable) {
                    o.rw.lockSharedUncancelable();
                } else {
                    o.rw.lockShared() catch return;
                }
                self.holding = true;
                o.active_readers += 1;
                if (o.active_writers > 0) o.mutex_violation = true;
                self.gate.wait() catch {};
                if (o.active_writers > 0) o.mutex_violation = true;
                o.active_readers -= 1;
                self.holding = false;
                o.rw.unlockShared();
            }
        };

        const OracleRef = @This();

        fn permits(self: *@This()) usize {
            self.rw.semaphore.mutex.lockUncancelable();
            defer self.rw.semaphore.mutex.unlock();
            return self.rw.semaphore.permits;
        }

        fn reapDone(self: *@This()) void {
            for (0..2) |i| {
                if (self.writers[i].active and self.writers[i].done) {
                    self.writers[i].handle.join();
                    self.writers[i].active = false;
                }
                if (self.readers[i].active and self.readers[i].done) {
                    self.readers[i].handle.join();
                    self.readers[i].active = false;
                }
            }
        }

        fn checkInvariants(self: *@This()) !void {
            if (self.mutex_violation) {
                return self.trace.fail(error.MutualExclusionViolation, "worker observed mutual exclusion violation", .{});
            }
            if (self.active_writers > 1) {
                return self.trace.fail(error.MutualExclusionViolation, "active_writers={d} > 1", .{self.active_writers});
            }
            if (self.active_writers > 0 and self.active_readers > 0) {
                return self.trace.fail(
                    error.MutualExclusionViolation,
                    "concurrent writer={d} and readers={d}",
                    .{ self.active_writers, self.active_readers },
                );
            }

            const state = @atomicLoad(usize, &self.rw.state, .acquire);
            const r_bits = (state & rw_reader_mask) >> rw_reader_shift;
            const w_bits = (state & rw_writer_mask) >> rw_writer_shift;
            const writing_bit = state & rw_is_writing;

            if (r_bits != self.active_readers) {
                return self.trace.fail(error.ReaderCountMismatch, "state readers={d} != oracle {d}", .{ r_bits, self.active_readers });
            }
            if (self.active_writers == 1) {
                if (writing_bit != 1 or r_bits != 0) {
                    return self.trace.fail(error.StateMismatch, "active writer but writing_bit={d} r_bits={d}", .{ writing_bit, r_bits });
                }
            }

            var active_w_tasks: usize = 0;
            var active_r_tasks: usize = 0;
            for (0..2) |i| {
                if (self.writers[i].active) active_w_tasks += 1;
                if (self.readers[i].active) active_r_tasks += 1;
            }
            if (w_bits > active_w_tasks) {
                return self.trace.fail(error.QueuedWritersMismatch, "queued_writers={d} > active_w_tasks={d}", .{ w_bits, active_w_tasks });
            }
            if (active_w_tasks == 0 and !self.direct_writer) {
                if (writing_bit != 0 or w_bits != 0) {
                    return self.trace.fail(error.LeakedWriterState, "no writers active but state=0x{x}", .{state});
                }
            }
            if (active_w_tasks == 0 and active_r_tasks == 0 and !self.direct_writer and self.direct_readers == 0) {
                if (state != 0) {
                    return self.trace.fail(error.QuiescentStateNonZero, "quiescent state=0x{x}", .{state});
                }
                const p = self.permits();
                if (p != 0) {
                    return self.trace.fail(error.LeakedSemaphorePermit, "quiescent semaphore.permits={d}", .{p});
                }
            }
        }

        fn drainAll(self: *@This()) void {
            // Release all gates first so uncancelable tasks can exit once direct locks unlock.
            for (0..2) |i| {
                if (self.writers[i].active) self.writers[i].gate.set();
                if (self.readers[i].active) self.readers[i].gate.set();
            }
            while (self.direct_readers > 0) {
                self.direct_readers -= 1;
                self.active_readers -= 1;
                self.rw.unlockShared();
            }
            if (self.direct_writer) {
                self.direct_writer = false;
                self.active_writers -= 1;
                self.rw.unlock();
            }
            for (0..2) |i| {
                if (self.writers[i].active) {
                    if (self.writers[i].uncancelable) {
                        self.writers[i].handle.join();
                    } else {
                        self.writers[i].handle.cancel();
                    }
                    self.writers[i].active = false;
                }
                if (self.readers[i].active) {
                    if (self.readers[i].uncancelable) {
                        self.readers[i].handle.join();
                    } else {
                        self.readers[i].handle.cancel();
                    }
                    self.readers[i].active = false;
                }
            }
        }
    };

    var o: Oracle = .{ .trace = trace };
    defer o.drainAll();

    try o.checkInvariants();

    for (bytes, 0..) |b, step_idx| {
        o.reapDone();
        const op = b % 11;
        switch (op) {
            0 => { // tryLock
                if (!o.direct_writer) {
                    const ok = o.rw.tryLock();
                    if (ok) {
                        if (o.active_writers > 0 or o.active_readers > 0) {
                            return trace.fail(error.MutualExclusionViolation, "tryLock acquired while busy", .{});
                        }
                        o.direct_writer = true;
                        o.active_writers += 1;
                    }
                    trace.record(step_idx, b, "tryLock", "ok={}", .{ok});
                }
            },
            1 => { // tryLockShared
                if (o.direct_readers < 4) {
                    const ok = o.rw.tryLockShared();
                    if (ok) {
                        if (o.active_writers > 0) {
                            return trace.fail(error.MutualExclusionViolation, "tryLockShared acquired during write", .{});
                        }
                        o.direct_readers += 1;
                        o.active_readers += 1;
                    }
                    trace.record(step_idx, b, "tryLockShared", "ok={}", .{ok});
                }
            },
            2, 3 => { // spawnLock (2) / spawnLockUncancelable (3)
                const unc = (op == 3);
                const slot_opt: ?usize = if (!o.writers[0].active) 0 else if (!o.writers[1].active) 1 else null;
                if (slot_opt) |idx| {
                    o.writers[idx] = .{ .active = true, .uncancelable = unc };
                    o.writers[idx].handle = try zio.spawn(Oracle.WriterSlot.run, .{ &o.writers[idx], &o });
                    for (0..8) |_| {
                        if (o.writers[idx].started) break;
                        try zio.yield();
                    }
                    try zio.yield();
                    trace.record(step_idx, b, if (unc) "spawnLockUnc" else "spawnLock", "w{d} hold={}", .{ idx, o.writers[idx].holding });
                }
            },
            4, 5 => { // spawnLockShared (4) / spawnLockSharedUncancelable (5)
                const unc = (op == 5);
                const slot_opt: ?usize = if (!o.readers[0].active) 0 else if (!o.readers[1].active) 1 else null;
                if (slot_opt) |idx| {
                    o.readers[idx] = .{ .active = true, .uncancelable = unc };
                    o.readers[idx].handle = try zio.spawn(Oracle.ReaderSlot.run, .{ &o.readers[idx], &o });
                    for (0..8) |_| {
                        if (o.readers[idx].started) break;
                        try zio.yield();
                    }
                    try zio.yield();
                    trace.record(step_idx, b, if (unc) "spawnSharedUnc" else "spawnShared", "r{d} hold={}", .{ idx, o.readers[idx].holding });
                }
            },
            6 => { // releaseReader
                const pref: usize = (b >> 4) & 1;
                if (o.readers[pref].active and o.readers[pref].holding) {
                    o.readers[pref].gate.set();
                    o.readers[pref].handle.join();
                    o.readers[pref].active = false;
                    try zio.yield();
                    trace.record(step_idx, b, "releaseReader", "r{d}", .{pref});
                } else if (o.readers[1 - pref].active and o.readers[1 - pref].holding) {
                    o.readers[1 - pref].gate.set();
                    o.readers[1 - pref].handle.join();
                    o.readers[1 - pref].active = false;
                    try zio.yield();
                    trace.record(step_idx, b, "releaseReader", "r{d}", .{1 - pref});
                } else if (o.direct_readers > 0) {
                    o.direct_readers -= 1;
                    o.active_readers -= 1;
                    o.rw.unlockShared();
                    try zio.yield();
                    trace.record(step_idx, b, "releaseReader", "direct rem={d}", .{o.direct_readers});
                }
            },
            7 => { // releaseWriter
                if (o.direct_writer) {
                    o.direct_writer = false;
                    o.active_writers -= 1;
                    o.rw.unlock();
                    try zio.yield();
                    trace.record(step_idx, b, "releaseWriter", "direct", .{});
                } else {
                    for (0..2) |i| {
                        if (o.writers[i].active and o.writers[i].holding) {
                            o.writers[i].gate.set();
                            o.writers[i].handle.join();
                            o.writers[i].active = false;
                            try zio.yield();
                            trace.record(step_idx, b, "releaseWriter", "w{d}", .{i});
                            break;
                        }
                    }
                }
            },
            8 => { // cancelParkedWriter
                const pref: usize = (b >> 4) & 1;
                const cand = [_]usize{ pref, 1 - pref };
                for (cand) |i| {
                    if (o.writers[i].active and !o.writers[i].uncancelable) {
                        o.writers[i].gate.set();
                        o.writers[i].handle.cancel();
                        o.writers[i].active = false;
                        try zio.yield();
                        trace.record(step_idx, b, "cancelWriter", "w{d}", .{i});
                        break;
                    }
                }
            },
            9 => { // cancelParkedReader
                const pref: usize = (b >> 4) & 1;
                const cand = [_]usize{ pref, 1 - pref };
                for (cand) |i| {
                    if (o.readers[i].active and !o.readers[i].uncancelable) {
                        o.readers[i].gate.set();
                        o.readers[i].handle.cancel();
                        o.readers[i].active = false;
                        try zio.yield();
                        trace.record(step_idx, b, "cancelReader", "r{d}", .{i});
                        break;
                    }
                }
            },
            10 => { // yield
                try zio.yield();
                o.reapDone();
                trace.record(step_idx, b, "yield", "r={d} w={d}", .{ o.active_readers, o.active_writers });
            },
            else => unreachable,
        }
        o.reapDone();
        try o.checkInvariants();
    }

    // Drain everything and verify quiescent state (zero leaked state/permits).
    o.drainAll();
    try o.checkInvariants();
}

// ============================================================================
// Target 4: rwlock_mt (multi-executor race fuzzer)
// ============================================================================

fn fuzzRwLockMt(bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    const rt = try zio.Runtime.init(allocator, .{ .executors = .exact(3) });
    defer rt.deinit();

    const Shared = struct {
        rw: zio.RwLock = .init,
        start_ev: zio.Event = .init,
        active_readers: std.atomic.Value(usize) = .init(0),
        active_writers: std.atomic.Value(usize) = .init(0),
        shared_val: std.atomic.Value(u64) = .init(0),
        violation: std.atomic.Value(u32) = .init(0),
        cancel_handles: [3]*zio.CancelHandle = undefined,
        bytes: []const u8,

        fn enterWrite(self: *@This(), do_yield: bool) void {
            const prev_w = self.active_writers.fetchAdd(1, .seq_cst);
            const cur_r = self.active_readers.load(.seq_cst);
            if (prev_w != 0) _ = self.violation.fetchOr(1, .seq_cst);
            if (cur_r != 0) _ = self.violation.fetchOr(2, .seq_cst);

            const v = self.shared_val.load(.monotonic);
            if ((v & 1) != 0) _ = self.violation.fetchOr(4, .seq_cst);
            self.shared_val.store(v + 1, .monotonic);
            if (do_yield) zio.yield() catch {};
            if (self.shared_val.load(.monotonic) != v + 1) _ = self.violation.fetchOr(8, .seq_cst);
            self.shared_val.store(v + 2, .monotonic);

            const after_r = self.active_readers.load(.seq_cst);
            if (after_r != 0) _ = self.violation.fetchOr(2, .seq_cst);
            _ = self.active_writers.fetchSub(1, .seq_cst);
        }

        fn enterRead(self: *@This(), do_yield: bool) void {
            _ = self.active_readers.fetchAdd(1, .seq_cst);
            if (self.active_writers.load(.seq_cst) != 0) _ = self.violation.fetchOr(2, .seq_cst);
            if ((self.shared_val.load(.monotonic) & 1) != 0) _ = self.violation.fetchOr(4, .seq_cst);
            if (do_yield) zio.yield() catch {};
            if (self.active_writers.load(.seq_cst) != 0) _ = self.violation.fetchOr(2, .seq_cst);
            _ = self.active_readers.fetchSub(1, .seq_cst);
        }

        fn worker(self: *@This(), id: usize) void {
            zio.beginShield();
            self.start_ev.wait() catch {};
            zio.endShield();
            var executed: usize = 0;
            var idx: usize = id;
            while (idx < self.bytes.len and executed < 32) : ({
                idx += 3;
                executed += 1;
            }) {
                const b = self.bytes[idx];
                const do_yield = (b & 0x10) != 0;
                switch (b % 8) {
                    0 => {
                        if (self.rw.tryLock()) {
                            defer self.rw.unlock();
                            self.enterWrite(do_yield);
                        }
                    },
                    1 => {
                        if (self.rw.tryLockShared()) {
                            defer self.rw.unlockShared();
                            self.enterRead(do_yield);
                        }
                    },
                    2 => {
                        if (self.rw.lock()) |_| {
                            defer self.rw.unlock();
                            self.enterWrite(do_yield);
                        } else |_| {}
                    },
                    3 => {
                        if (self.rw.lockShared()) |_| {
                            defer self.rw.unlockShared();
                            self.enterRead(do_yield);
                        } else |_| {}
                    },
                    4 => {
                        self.rw.lockUncancelable();
                        defer self.rw.unlock();
                        self.enterWrite(do_yield);
                    },
                    5 => {
                        self.rw.lockSharedUncancelable();
                        defer self.rw.unlockShared();
                        self.enterRead(do_yield);
                    },
                    6 => {
                        const peer = (id + 1 + ((b >> 3) & 1)) % 3;
                        self.cancel_handles[peer].requestCancel();
                    },
                    7 => {
                        zio.yield() catch {};
                    },
                    else => unreachable,
                }
            }
        }
    };

    var shared: Shared = .{ .bytes = bytes };
    trace.record(0, if (bytes.len > 0) bytes[0] else 0, "rwlock_mt", "len={d}", .{bytes.len});

    var handles: [3]zio.JoinHandle(void) = undefined;
    var spawned: usize = 0;
    errdefer {
        shared.start_ev.set();
        for (0..spawned) |i| handles[i].join();
    }

    for (0..3) |i| {
        handles[i] = try zio.spawn(Shared.worker, .{ &shared, i });
        spawned += 1;
    }

    var ch0 = handles[0].cancelHandle();
    defer ch0.deinit();
    var ch1 = handles[1].cancelHandle();
    defer ch1.deinit();
    var ch2 = handles[2].cancelHandle();
    defer ch2.deinit();
    shared.cancel_handles = .{ &ch0, &ch1, &ch2 };

    shared.start_ev.set();
    for (0..3) |i| handles[i].join();

    const viol = shared.violation.load(.seq_cst);
    if (viol != 0) {
        return trace.fail(error.MutualExclusionViolation, "rwlock_mt violation bitmask=0x{x}", .{viol});
    }
    if (shared.active_readers.load(.seq_cst) != 0 or shared.active_writers.load(.seq_cst) != 0) {
        return trace.fail(error.UnbalancedLockCount, "active_r={d} active_w={d}", .{
            shared.active_readers.load(.seq_cst),
            shared.active_writers.load(.seq_cst),
        });
    }
    const final_state = @atomicLoad(usize, &shared.rw.state, .seq_cst);
    if (final_state != 0) {
        return trace.fail(error.QuiescentStateNonZero, "rwlock_mt final state=0x{x}", .{final_state});
    }
    shared.rw.semaphore.mutex.lockUncancelable();
    const final_permits = shared.rw.semaphore.permits;
    shared.rw.semaphore.mutex.unlock();
    if (final_permits != 0) {
        return trace.fail(error.LeakedSemaphorePermit, "rwlock_mt final permits={d}", .{final_permits});
    }
}

// ============================================================================
// Target 5: semaphore
// ============================================================================

const SemWaitQueue = @TypeOf((@as(zio.Semaphore, .{})).cond.wait_queue);
const SemWaitNodePtr = @typeInfo(@typeInfo(@TypeOf(SemWaitQueue.pop)).@"fn".return_type.?).optional.child;

fn fuzzSemaphore(bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    const rt = try zio.Runtime.init(allocator, .{ .executors = .exact(1) });
    defer rt.deinit();

    const hdr: u8 = if (bytes.len > 0) bytes[0] else 0;
    const ops = if (bytes.len > 0) bytes[1..] else bytes;
    const initial: usize = hdr % 3;

    const WaitMode = enum { wait, wait_timeout_none, wait_uncancelable };

    const Oracle = struct {
        sem: zio.Semaphore,
        initial: usize,
        posted: usize = 0,
        acquired: usize = 0,
        waiters: [4]WaitSlot = .{ .{}, .{}, .{}, .{} },
        trace: *OpTrace,

        const WaitSlot = struct {
            active: bool = false,
            mode: WaitMode = .wait,
            started: bool = false,
            done: bool = false,
            acquired: bool = false,
            handle: zio.JoinHandle(void) = undefined,

            fn run(self: *@This(), o: *OracleRef) void {
                self.started = true;
                switch (self.mode) {
                    .wait => {
                        if (o.sem.wait()) |_| {
                            self.acquired = true;
                            o.acquired += 1;
                        } else |_| {}
                    },
                    .wait_timeout_none => {
                        if (o.sem.waitTimeout(.none)) |_| {
                            self.acquired = true;
                            o.acquired += 1;
                        } else |_| {}
                    },
                    .wait_uncancelable => {
                        o.sem.waitUncancelable();
                        self.acquired = true;
                        o.acquired += 1;
                    },
                }
                self.done = true;
            }
        };

        const OracleRef = @This();

        fn currentPermits(self: *@This()) usize {
            self.sem.mutex.lockUncancelable();
            defer self.sem.mutex.unlock();
            return self.sem.permits;
        }

        fn reapDone(self: *@This()) void {
            for (0..4) |i| {
                if (self.waiters[i].active and self.waiters[i].done) {
                    self.waiters[i].handle.join();
                    self.waiters[i].active = false;
                }
            }
        }

        fn checkInvariants(self: *@This()) !void {
            self.sem.mutex.lockUncancelable();
            const permits = self.sem.permits;
            self.sem.mutex.unlock();

            const total_supply = self.initial + self.posted;
            if (permits > total_supply) {
                return self.trace.fail(error.PermitUnderflow, "permits={d} > supply={d}", .{ permits, total_supply });
            }
            if (total_supply != self.acquired + permits) {
                return self.trace.fail(
                    error.PermitConservationViolation,
                    "init({d})+posted({d}) != acq({d})+permits({d})",
                    .{ self.initial, self.posted, self.acquired, permits },
                );
            }

            // Walk WaitQueue and verify doubly-linked + head.userdata == tail pointer integrity.
            const raw = self.sem.cond.wait_queue.head.load(.acquire);
            const ptr_val = raw & ~@as(usize, 0b11);
            var queued: usize = 0;
            if (ptr_val != 0) {
                const head: SemWaitNodePtr = @ptrFromInt(ptr_val);
                if (head.prev != null) {
                    return self.trace.fail(error.WaitQueueCorrupt, "head.prev != null", .{});
                }
                var cur: ?SemWaitNodePtr = head;
                var last: SemWaitNodePtr = head;
                while (cur) |node| {
                    queued += 1;
                    if (queued > 8) {
                        return self.trace.fail(error.WaitQueueCycle, "WaitQueue walk exceeded 8 nodes", .{});
                    }
                    if (node.next) |nxt| {
                        if (nxt.prev != node) {
                            return self.trace.fail(error.WaitQueueCorrupt, "node.next.prev != node", .{});
                        }
                    }
                    last = node;
                    cur = node.next;
                }
                if (head.userdata != @intFromPtr(last)) {
                    return self.trace.fail(
                        error.WaitQueueTailCorrupt,
                        "head.userdata=0x{x} != tail=0x{x}",
                        .{ head.userdata, @intFromPtr(last) },
                    );
                }
            }

            if (self.sem.cond.wait_queue.hasWaiters() != (queued > 0)) {
                return self.trace.fail(error.WaitQueueFlagMismatch, "hasWaiters={} queued={d}", .{
                    self.sem.cond.wait_queue.hasWaiters(),
                    queued,
                });
            }

            var live: usize = 0;
            for (0..4) |i| {
                if (self.waiters[i].active and !self.waiters[i].done) live += 1;
            }
            if (queued > live) {
                return self.trace.fail(error.WaitQueueGhostNode, "queued={d} > live_waiters={d}", .{ queued, live });
            }
        }

        fn drainAll(self: *@This()) void {
            // Cancel cancelable waiters first.
            for (0..4) |i| {
                if (self.waiters[i].active and self.waiters[i].mode != .wait_uncancelable) {
                    self.waiters[i].handle.cancel();
                    self.waiters[i].active = false;
                }
            }
            // Post permits to unblock any remaining uncancelable waiters.
            for (0..4) |i| {
                if (self.waiters[i].active) {
                    while (!self.waiters[i].done) {
                        self.sem.post();
                        self.posted += 1;
                        zio.yield() catch {};
                    }
                    self.waiters[i].handle.join();
                    self.waiters[i].active = false;
                }
            }
        }
    };

    var o: Oracle = .{
        .sem = .{ .permits = initial },
        .initial = initial,
        .trace = trace,
    };
    defer o.drainAll();

    trace.record(0, hdr, "init", "permits={d}", .{initial});
    try o.checkInvariants();

    for (ops, 0..) |b, step_idx| {
        o.reapDone();
        const op = b % 8;
        switch (op) {
            0 => { // post
                o.sem.post();
                o.posted += 1;
                trace.record(step_idx + 1, b, "post", "permits={d}", .{o.currentPermits()});
            },
            1 => { // bargeWait when permits > 0
                if (o.currentPermits() > 0) {
                    if ((b & 0x10) != 0) {
                        o.sem.waitUncancelable();
                    } else {
                        try o.sem.waitTimeout(.none);
                    }
                    o.acquired += 1;
                    trace.record(step_idx + 1, b, "bargeWait", "permits={d}", .{o.currentPermits()});
                }
            },
            2, 3, 4 => { // spawnWait / spawnWaitTimeoutNone / spawnWaitUncancelable
                const mode: WaitMode = switch (op) {
                    2 => .wait,
                    3 => .wait_timeout_none,
                    4 => .wait_uncancelable,
                    else => unreachable,
                };
                var free_opt: ?usize = null;
                for (0..4) |i| {
                    if (!o.waiters[i].active) {
                        free_opt = i;
                        break;
                    }
                }
                if (free_opt) |idx| {
                    o.waiters[idx] = .{ .active = true, .mode = mode };
                    o.waiters[idx].handle = try zio.spawn(Oracle.WaitSlot.run, .{ &o.waiters[idx], &o });
                    for (0..8) |_| {
                        if (o.waiters[idx].started) break;
                        try zio.yield();
                    }
                    try zio.yield();
                    trace.record(step_idx + 1, b, @tagName(mode), "w{d} done={}", .{ idx, o.waiters[idx].done });
                }
            },
            5 => { // timedZero
                if (o.sem.waitTimeout(.fromMilliseconds(0))) |_| {
                    o.acquired += 1;
                    trace.record(step_idx + 1, b, "timedZero", "Acquired", .{});
                } else |err| switch (err) {
                    error.Timeout => trace.record(step_idx + 1, b, "timedZero", "Timeout", .{}),
                    error.Canceled => return trace.fail(error.UnexpectedCancel, "driver timedZero canceled", .{}),
                }
            },
            6 => { // cancelWaiter(idx) - targets head, middle, or tail
                const start_idx: usize = (b >> 3) % 4;
                for (0..4) |off| {
                    const idx = (start_idx + off) % 4;
                    if (o.waiters[idx].active and o.waiters[idx].mode != .wait_uncancelable) {
                        o.waiters[idx].handle.cancel();
                        o.waiters[idx].active = false;
                        trace.record(step_idx + 1, b, "cancelWaiter", "w{d} acq={}", .{ idx, o.waiters[idx].acquired });
                        break;
                    }
                }
            },
            7 => { // yield
                try zio.yield();
                o.reapDone();
                trace.record(step_idx + 1, b, "yield", "permits={d}", .{o.currentPermits()});
            },
            else => unreachable,
        }
        o.reapDone();
        try o.checkInvariants();
    }

    o.drainAll();
    try o.checkInvariants();
}

// ============================================================================
// Target 6: completion_queue
// ============================================================================

fn fuzzCompletionQueue(bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    const rt = try zio.Runtime.init(allocator, .{ .executors = .exact(1) });
    defer rt.deinit();

    const OpState = enum { idle, pending, ready };

    const IdList = struct {
        items: [4]usize = undefined,
        len: usize = 0,

        fn push(self: *@This(), id: usize) void {
            self.items[self.len] = id;
            self.len += 1;
        }

        fn pop(self: *@This()) usize {
            const first = self.items[0];
            for (1..self.len) |i| self.items[i - 1] = self.items[i];
            self.len -= 1;
            return first;
        }

        fn remove(self: *@This(), id: usize) bool {
            for (0..self.len) |i| {
                if (self.items[i] == id) {
                    for (i + 1..self.len) |j| self.items[j - 1] = self.items[j];
                    self.len -= 1;
                    return true;
                }
            }
            return false;
        }

        fn clear(self: *@This()) void {
            self.len = 0;
        }
    };

    const WaitOutcome = union(enum) {
        none,
        completion: *zio.ev.Completion,
        closed,
        interrupted,
        canceled,
    };

    const WaitSlot = struct {
        active: bool = false,
        entered: bool = false,
        done: bool = false,
        outcome: WaitOutcome = .none,
        handle: zio.JoinHandle(void) = undefined,

        fn run(self: *@This(), cq: *zio.CompletionQueue) void {
            defer self.done = true;
            self.entered = true;
            if (cq.wait()) |c| {
                self.outcome = .{ .completion = c };
            } else |err| switch (err) {
                error.Closed => self.outcome = .closed,
                error.Interrupted => self.outcome = .interrupted,
                error.Canceled => self.outcome = .canceled,
            }
        }
    };

    const Oracle = struct {
        cq: zio.CompletionQueue,
        events: [4]zio.ev.Async,
        op_state: [4]OpState = .{ .idle, .idle, .idle, .idle },
        pending: IdList = .{},
        ready: IdList = .{},
        closed: bool = false,
        interrupted: bool = false,
        ever_closed: bool = false,
        ever_drained: bool = false,
        waiter: WaitSlot = .{},
        trace: *OpTrace,

        fn isPendingLocked(self: *@This(), idx: usize) bool {
            self.cq.mutex.lock();
            defer self.cq.mutex.unlock();
            var node = self.cq.pending.head;
            while (node) |cur| : (node = cur.next) {
                if (cur == &self.events[idx].c.group) return true;
            }
            return false;
        }

        fn completionId(self: *const @This(), c: *const zio.ev.Completion) ?usize {
            for (0..4) |i| {
                if (c == &self.events[i].c) return i;
            }
            return null;
        }

        fn validateWaitOutcome(self: *@This(), outcome: WaitOutcome) !void {
            switch (outcome) {
                .none => return self.trace.fail(error.MissingOutcome, "wait finished without outcome", .{}),
                .completion => |c| {
                    if (self.ready.len == 0) {
                        return self.trace.fail(error.UnexpectedCompletion, "wait got completion when ready empty", .{});
                    }
                    const exp_id = self.ready.pop();
                    if (c != &self.events[exp_id].c) {
                        return self.trace.fail(error.FifoOrderViolation, "wait expected op{d}, got {?}", .{ exp_id, self.completionId(c) });
                    }
                    self.op_state[exp_id] = .idle;
                },
                .closed => {
                    if (!self.closed or self.pending.len != 0 or self.ready.len != 0) {
                        return self.trace.fail(error.PrematureClosed, "wait Closed with closed={} p={d} r={d}", .{
                            self.closed,
                            self.pending.len,
                            self.ready.len,
                        });
                    }
                },
                .interrupted => {
                    if (!self.interrupted or self.ready.len != 0 or (self.closed and self.pending.len == 0)) {
                        return self.trace.fail(error.SpuriousInterrupt, "wait Interrupted with int={} r={d} closed={} p={d}", .{
                            self.interrupted,
                            self.ready.len,
                            self.closed,
                            self.pending.len,
                        });
                    }
                    self.interrupted = false;
                },
                .canceled => {
                    // Canceled wait() calls closeAndKeepResults(): closes queue and moves pending -> ready.
                    self.closed = true;
                    while (self.pending.len > 0) {
                        const id = self.pending.pop();
                        self.op_state[id] = .ready;
                        self.ready.push(id);
                    }
                },
            }
        }

        fn reapWaiter(self: *@This()) !void {
            if (self.waiter.active and self.waiter.done) {
                self.waiter.handle.join();
                self.waiter.active = false;
                try self.validateWaitOutcome(self.waiter.outcome);
            }
        }

        fn checkInvariants(self: *@This()) !void {
            self.cq.mutex.lock();
            const p_len = simpleQueueLen(&self.cq.pending);
            const r_len = simpleQueueLen(&self.cq.completed);
            const closed = self.cq.closed;
            const interrupted = self.cq.interrupted;
            self.cq.mutex.unlock();
            const drained = self.cq.isDrained();

            if (self.ever_closed and !closed) {
                return self.trace.fail(error.ClosedNotPermanent, "closed cleared after being set", .{});
            }
            if (self.ever_drained and !drained) {
                return self.trace.fail(error.DrainedNotPermanent, "drained cleared after being set", .{});
            }
            if (closed) self.ever_closed = true;
            if (drained) self.ever_drained = true;

            if (p_len != self.pending.len) {
                return self.trace.fail(error.PendingMismatch, "actual pending={d}, oracle={d}", .{ p_len, self.pending.len });
            }
            if (r_len != self.ready.len) {
                return self.trace.fail(error.ReadyMismatch, "actual ready={d}, oracle={d}", .{ r_len, self.ready.len });
            }
            if (closed != self.closed) {
                return self.trace.fail(error.ClosedMismatch, "actual closed={}, oracle={}", .{ closed, self.closed });
            }
            if (interrupted != self.interrupted) {
                return self.trace.fail(error.InterruptedMismatch, "actual interrupted={}, oracle={}", .{ interrupted, self.interrupted });
            }
            const exp_drained = self.closed and self.pending.len == 0 and self.ready.len == 0;
            if (drained != exp_drained) {
                return self.trace.fail(error.DrainedMismatch, "actual drained={}, oracle={}", .{ drained, exp_drained });
            }
        }

        fn cleanup(self: *@This()) void {
            if (self.waiter.active) {
                self.waiter.handle.cancel();
                self.waiter.active = false;
            }
            self.cq.cancelAll(.discard);
        }
    };

    var o: Oracle = .{
        .cq = zio.CompletionQueue.init(),
        .events = .{ .init(), .init(), .init(), .init() },
        .trace = trace,
    };
    defer o.cleanup();

    try o.checkInvariants();

    for (bytes, 0..) |b, step_idx| {
        try o.reapWaiter();
        const op = b % 12;
        const id: usize = (b >> 4) % 4;
        switch (op) {
            0 => { // submit(id)
                if (o.op_state[id] == .idle) {
                    if (o.cq.submit(&o.events[id].c)) |_| {
                        if (o.closed) return trace.fail(error.SubmitOnClosed, "submit op{d} succeeded after close", .{id});
                        o.op_state[id] = .pending;
                        o.pending.push(id);
                        trace.record(step_idx, b, "submit", "op{d} Ok", .{id});
                    } else |err| switch (err) {
                        error.Closed => {
                            if (!o.closed) return trace.fail(error.UnexpectedClosed, "submit op{d} Closed while open", .{id});
                            trace.record(step_idx, b, "submit", "op{d} Closed", .{id});
                        },
                        else => return err,
                    }
                }
            },
            1 => { // notify(id)
                if (o.op_state[id] == .pending) {
                    // On a single executor, if an earlier interrupt/close already
                    // scheduled the parked waiter ahead of the next event-loop poll,
                    // let it finish and validate against the pre-notify state before
                    // notifying this async event.
                    if (o.waiter.active and (o.interrupted or (o.closed and o.pending.len == 0))) {
                        try zio.yield();
                        try o.reapWaiter();
                    }
                    o.events[id].notify();
                    for (0..max_yields) |_| {
                        if (!o.isPendingLocked(id)) break;
                        try o.reapWaiter();
                        try zio.yield();
                    }
                    if (o.isPendingLocked(id)) {
                        return trace.fail(error.NotifyTimedOut, "op{d} stayed pending after notify", .{id});
                    }
                    _ = o.pending.remove(id);
                    o.op_state[id] = .ready;
                    o.ready.push(id);
                    try o.reapWaiter();
                    trace.record(step_idx, b, "notify", "op{d}", .{id});
                }
            },
            2 => { // cancel(id) (driver-only)
                if (!o.waiter.active) {
                    o.cq.cancel(&o.events[id].c);
                    switch (o.op_state[id]) {
                        .pending => {
                            _ = o.pending.remove(id);
                            o.op_state[id] = .idle;
                        },
                        .ready => {
                            _ = o.ready.remove(id);
                            o.op_state[id] = .idle;
                        },
                        .idle => {},
                    }
                    trace.record(step_idx, b, "cancel", "op{d}", .{id});
                }
            },
            3 => { // next (driver-only) - NEVER clears interrupted or returns Closed
                if (!o.waiter.active) {
                    const int_before = o.interrupted;
                    if (o.cq.next()) |c| {
                        if (o.ready.len == 0) return trace.fail(error.UnexpectedCompletion, "next() returned completion on empty ready", .{});
                        const exp_id = o.ready.pop();
                        if (c != &o.events[exp_id].c) {
                            return trace.fail(error.FifoOrderViolation, "next() expected op{d}, got {?}", .{ exp_id, o.completionId(c) });
                        }
                        o.op_state[exp_id] = .idle;
                        trace.record(step_idx, b, "next", "op{d}", .{exp_id});
                    } else {
                        if (o.ready.len > 0) return trace.fail(error.MissedCompletion, "next() returned null with ready={d}", .{o.ready.len});
                        trace.record(step_idx, b, "next", "None", .{});
                    }
                    o.cq.mutex.lock();
                    const int_after = o.cq.interrupted;
                    o.cq.mutex.unlock();
                    if (int_after != int_before) {
                        return trace.fail(error.NextClearedInterrupt, "next() mutated interrupted flag", .{});
                    }
                }
            },
            4 => { // waitTimeoutZero (driver-only)
                if (!o.waiter.active) {
                    if (o.cq.waitTimeout(.fromMilliseconds(0))) |c| {
                        try o.validateWaitOutcome(.{ .completion = c });
                        trace.record(step_idx, b, "waitTimeout0", "op{?}", .{o.completionId(c)});
                    } else |err| switch (err) {
                        error.Closed => {
                            try o.validateWaitOutcome(.closed);
                            trace.record(step_idx, b, "waitTimeout0", "Closed", .{});
                        },
                        error.Interrupted => {
                            try o.validateWaitOutcome(.interrupted);
                            trace.record(step_idx, b, "waitTimeout0", "Interrupted", .{});
                        },
                        error.Timeout => {
                            if (o.ready.len > 0 or o.interrupted or (o.closed and o.pending.len == 0)) {
                                return trace.fail(error.UnexpectedTimeout, "waitTimeout0 timed out while ready/int/drained", .{});
                            }
                            trace.record(step_idx, b, "waitTimeout0", "Timeout", .{});
                        },
                        error.Canceled => return trace.fail(error.UnexpectedCancel, "driver waitTimeout0 canceled", .{}),
                    }
                }
            },
            5 => { // spawnWait
                if (!o.waiter.active) {
                    o.waiter = .{ .active = true };
                    o.waiter.handle = try zio.spawn(WaitSlot.run, .{ &o.waiter, &o.cq });
                    for (0..8) |_| {
                        if (o.waiter.done or o.waiter.entered) break;
                        try zio.yield();
                    }
                    try zio.yield();
                    if (o.waiter.done) {
                        try o.reapWaiter();
                        trace.record(step_idx, b, "spawnWait", "imm={s}", .{@tagName(o.waiter.outcome)});
                    } else {
                        if (o.ready.len > 0 or o.interrupted or (o.closed and o.pending.len == 0)) {
                            return trace.fail(error.UnexpectedPark, "spawnWait parked when queue was ready", .{});
                        }
                        trace.record(step_idx, b, "spawnWait", "parked", .{});
                    }
                }
            },
            6 => { // cancelWait
                if (o.waiter.active) {
                    o.waiter.handle.cancel();
                    o.waiter.active = false;
                    try o.validateWaitOutcome(o.waiter.outcome);
                    trace.record(step_idx, b, "cancelWait", "{s}", .{@tagName(o.waiter.outcome)});
                }
            },
            7 => { // close
                o.cq.close();
                o.closed = true;
                trace.record(step_idx, b, "close", "", .{});
            },
            8 => { // interrupt
                o.cq.interrupt();
                if (!o.interrupted and !(o.closed and o.pending.len == 0)) {
                    o.interrupted = true;
                }
                trace.record(step_idx, b, "interrupt", "int={}", .{o.interrupted});
            },
            9 => { // cancelAll(.keep) (driver-only)
                if (!o.waiter.active) {
                    o.cq.cancelAll(.keep);
                    while (o.pending.len > 0) {
                        const pid = o.pending.pop();
                        o.op_state[pid] = .ready;
                        o.ready.push(pid);
                    }
                    trace.record(step_idx, b, "cancelAllKeep", "ready={d}", .{o.ready.len});
                }
            },
            10 => { // cancelAll(.discard) (driver-only)
                if (!o.waiter.active) {
                    o.cq.cancelAll(.discard);
                    while (o.pending.len > 0) o.op_state[o.pending.pop()] = .idle;
                    while (o.ready.len > 0) o.op_state[o.ready.pop()] = .idle;
                    trace.record(step_idx, b, "cancelAllDiscard", "", .{});
                }
            },
            11 => { // yield
                try zio.yield();
                try o.reapWaiter();
                trace.record(step_idx, b, "yield", "", .{});
            },
            else => unreachable,
        }
        try o.reapWaiter();
        try o.checkInvariants();
    }
}

// ============================================================================
// Target 7: group
// ============================================================================

const group_counter_mask: u32 = 0x00FFFFFF;
const group_closed_bit: u32 = 1 << 27;

const GateWaitQueue = @TypeOf((@as(zio.Event, .init)).wait_queue);
const GateWaitNodePtr = @typeInfo(@typeInfo(@TypeOf(GateWaitQueue.pop)).@"fn".return_type.?).optional.child;

fn groupStateWord(group: *zio.Group) u32 {
    const state_ptr: *u32 = @ptrCast(@alignCast(&group.inner.state));
    return @atomicLoad(u32, state_ptr, .acquire);
}

fn groupActiveCount(group: *zio.Group) usize {
    return @intCast(groupStateWord(group) & group_counter_mask);
}

fn groupIsClosedBit(group: *zio.Group) bool {
    return (groupStateWord(group) & group_closed_bit) != 0;
}

fn eventWaiterCount(ev: *const zio.Event) usize {
    const raw = ev.wait_queue.head.load(.acquire);
    const ptr_val = raw & ~@as(usize, 0b11);
    if (ptr_val == 0) return 0;
    var count: usize = 0;
    var cur: ?GateWaitNodePtr = @ptrFromInt(ptr_val);
    while (cur) |node| : (cur = node.next) {
        count += 1;
        if (count > 32) break;
    }
    return count;
}

fn fuzzGroup(bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    const rt = try zio.Runtime.init(allocator, .{ .executors = .exact(1) });
    defer rt.deinit();

    const Batch = struct {
        gate: zio.Event = .init,
        started: usize = 0,
        completed: usize = 0,
        errored: usize = 0,
        self_canceled: usize = 0,
        stopped: usize = 0,

        fn gatedChild(self: *@This()) zio.Cancelable!void {
            self.started += 1;
            self.gate.wait() catch |err| {
                self.stopped += 1;
                return err;
            };
            self.completed += 1;
        }

        fn failingChild(self: *@This()) error{FuzzChildFailed}!void {
            self.errored += 1;
            return error.FuzzChildFailed;
        }

        fn selfCancelChild(self: *@This()) zio.Cancelable!void {
            self.self_canceled += 1;
            return error.Canceled;
        }
    };

    const WaiterTask = struct {
        group: *zio.Group,
        started: bool = false,
        done: bool = false,
        canceled: bool = false,

        fn run(self: *@This()) void {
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

    var batch: Batch = .{};
    var group: zio.Group = .init;
    defer group.cancel();

    var ref_fast = false;
    var ref_failed = false;
    var ref_canceled = false;
    var ref_closed = false;
    var ref_active: usize = 0;

    var prev_fast = false;
    var prev_failed = false;
    var prev_canceled = false;
    var prev_closed = false;

    const check = struct {
        fn run(
            g: *zio.Group,
            ba: *const Batch,
            rf: bool,
            rfail: bool,
            rcanc: bool,
            rcls: bool,
            ract: usize,
            pf: *bool,
            pfail: *bool,
            pcanc: *bool,
            pcls: *bool,
            tr: *OpTrace,
        ) !void {
            const af = g.isFailFast();
            const afail = g.hasFailed();
            const acanc = g.isCanceled();
            const acls = groupIsClosedBit(g);
            const aact = groupActiveCount(g);

            // Monotonicity.
            if (pf.* and !af) return tr.fail(error.FlagNotMonotonic, "fail_fast cleared", .{});
            if (pfail.* and !afail) return tr.fail(error.FlagNotMonotonic, "failed cleared", .{});
            if (pcanc.* and !acanc) return tr.fail(error.FlagNotMonotonic, "canceled cleared", .{});
            if (pcls.* and !acls) return tr.fail(error.FlagNotMonotonic, "closed cleared", .{});
            pf.* = af;
            pfail.* = afail;
            pcanc.* = acanc;
            pcls.* = acls;

            // Derived closed invariant.
            if (acls != (af and (afail or acanc))) {
                return tr.fail(error.ClosedInvariantViolation, "closed={} != fast({}) and (fail({}) or cancel({}))", .{ acls, af, afail, acanc });
            }
            if (af != rf or afail != rfail or acanc != rcanc or acls != rcls) {
                return tr.fail(error.GroupFlagsMismatch, "actual=({},{},{},{}) oracle=({},{},{},{})", .{ af, afail, acanc, acls, rf, rfail, rcanc, rcls });
            }
            if (aact != ract) {
                return tr.fail(error.GroupActiveMismatch, "actual active={d}, oracle={d}", .{ aact, ract });
            }
            if (eventWaiterCount(&ba.gate) != ract) {
                return tr.fail(error.GateWaitersMismatch, "gate waiters={d} != active={d}", .{ eventWaiterCount(&ba.gate), ract });
            }
            if (ba.started != ract + ba.completed + ba.stopped) {
                return tr.fail(error.ChildAccountingMismatch, "started={d} != act={d}+comp={d}+stop={d}", .{
                    ba.started,
                    ract,
                    ba.completed,
                    ba.stopped,
                });
            }
        }
    };

    try check.run(&group, &batch, ref_fast, ref_failed, ref_canceled, ref_closed, ref_active, &prev_fast, &prev_failed, &prev_canceled, &prev_closed, trace);

    for (bytes, 0..) |b, step_idx| {
        switch (b % 8) {
            0 => { // setFailFast
                group.setFailFast();
                ref_fast = true;
                ref_closed = ref_fast and (ref_failed or ref_canceled);
                trace.record(step_idx, b, "setFailFast", "closed={}", .{ref_closed});
            },
            1 => { // spawnGated
                if (ref_active < 8) {
                    const exp_started = batch.started + 1;
                    const exp_parked = ref_active + 1;
                    if (group.spawn(Batch.gatedChild, .{&batch})) |_| {
                        if (ref_closed) return trace.fail(error.SpawnOnClosed, "spawnGated succeeded when closed", .{});
                        for (0..max_yields) |_| {
                            if (batch.started >= exp_started and eventWaiterCount(&batch.gate) >= exp_parked) break;
                            try zio.yield();
                        }
                        try zio.yield();
                        if (batch.started != exp_started or eventWaiterCount(&batch.gate) != exp_parked) {
                            return trace.fail(error.ChildDidNotPark, "gated child failed to park", .{});
                        }
                        ref_active += 1;
                        trace.record(step_idx, b, "spawnGated", "active={d}", .{ref_active});
                    } else |err| switch (err) {
                        error.Closed => {
                            if (!ref_closed) return trace.fail(error.UnexpectedClosed, "spawnGated Closed while open", .{});
                            trace.record(step_idx, b, "spawnGated", "Closed", .{});
                        },
                        else => return err,
                    }
                }
            },
            2 => { // spawnFailing
                const exp_errored = batch.errored + 1;
                if (group.spawn(Batch.failingChild, .{&batch})) |_| {
                    if (ref_closed) return trace.fail(error.SpawnOnClosed, "spawnFailing succeeded when closed", .{});
                    for (0..max_yields) |_| {
                        if (batch.errored >= exp_errored and groupActiveCount(&group) == ref_active) break;
                        try zio.yield();
                    }
                    if (batch.errored != exp_errored or groupActiveCount(&group) != ref_active) {
                        return trace.fail(error.FailingChildDidNotFinish, "failing child did not unregister", .{});
                    }
                    ref_failed = true;
                    ref_closed = ref_fast and (ref_failed or ref_canceled);
                    trace.record(step_idx, b, "spawnFailing", "closed={}", .{ref_closed});
                } else |err| switch (err) {
                    error.Closed => {
                        if (!ref_closed) return trace.fail(error.UnexpectedClosed, "spawnFailing Closed while open", .{});
                        trace.record(step_idx, b, "spawnFailing", "Closed", .{});
                    },
                    else => return err,
                }
            },
            3 => { // spawnSelfCancel
                const exp_sc = batch.self_canceled + 1;
                if (group.spawn(Batch.selfCancelChild, .{&batch})) |_| {
                    if (ref_closed) return trace.fail(error.SpawnOnClosed, "spawnSelfCancel succeeded when closed", .{});
                    for (0..max_yields) |_| {
                        if (batch.self_canceled >= exp_sc and groupActiveCount(&group) == ref_active) break;
                        try zio.yield();
                    }
                    if (batch.self_canceled != exp_sc or groupActiveCount(&group) != ref_active) {
                        return trace.fail(error.SelfCancelChildDidNotFinish, "self-cancel child did not unregister", .{});
                    }
                    ref_canceled = true;
                    ref_closed = ref_fast and (ref_failed or ref_canceled);
                    trace.record(step_idx, b, "spawnSelfCancel", "closed={}", .{ref_closed});
                } else |err| switch (err) {
                    error.Closed => {
                        if (!ref_closed) return trace.fail(error.UnexpectedClosed, "spawnSelfCancel Closed while open", .{});
                        trace.record(step_idx, b, "spawnSelfCancel", "Closed", .{});
                    },
                    else => return err,
                }
            },
            4 => { // drain
                const before = ref_active;
                const exp_comp = batch.completed + before;
                batch.gate.set();
                try group.wait();
                batch.gate.reset();
                ref_active = 0;
                if (groupActiveCount(&group) != 0) return trace.fail(error.ActiveAfterDrain, "active != 0 after drain", .{});
                if (batch.completed != exp_comp) return trace.fail(error.DrainCountMismatch, "completed mismatch after drain", .{});
                trace.record(step_idx, b, "drain", "drained={d}", .{before});
            },
            5 => { // cancel
                const before = ref_active;
                const exp_stop = batch.stopped + before;
                group.cancel();
                ref_canceled = true;
                ref_closed = ref_fast and (ref_failed or ref_canceled);
                ref_active = 0;
                if (groupActiveCount(&group) != 0) return trace.fail(error.ActiveAfterCancel, "active != 0 after cancel", .{});
                if (batch.stopped != exp_stop) return trace.fail(error.CancelCountMismatch, "stopped mismatch after cancel", .{});
                trace.record(step_idx, b, "cancel", "stopped={d}", .{before});
            },
            6 => { // spawnWaitAndCancel
                var waiter: WaiterTask = .{ .group = &group };
                var handle = try zio.spawn(WaiterTask.run, .{&waiter});
                errdefer handle.cancel();

                if (ref_active > 0) {
                    const before = ref_active;
                    const exp_stop = batch.stopped + before;
                    for (0..max_yields) |_| {
                        if (waiter.started) break;
                        try zio.yield();
                    }
                    if (!waiter.started) return trace.fail(error.WaiterDidNotStart, "group waiter did not start", .{});
                    try zio.yield();
                    if (waiter.done) return trace.fail(error.WaiterFinishedEarly, "group waiter finished with active children", .{});

                    handle.requestCancel();
                    handle.cancel();
                    if (!waiter.done or !waiter.canceled) {
                        return trace.fail(error.WaiterNotCanceled, "group waiter was not canceled", .{});
                    }
                    ref_canceled = true;
                    ref_closed = ref_fast and (ref_failed or ref_canceled);
                    ref_active = 0;
                    if (groupActiveCount(&group) != 0) return trace.fail(error.ActiveAfterWaitCancel, "active != 0 after waitCanceled", .{});
                    if (batch.stopped != exp_stop) return trace.fail(error.CancelCountMismatch, "stopped mismatch after waitCanceled", .{});
                    trace.record(step_idx, b, "waitCanceled", "stopped={d}", .{before});
                } else {
                    for (0..max_yields) |_| {
                        if (waiter.done) break;
                        try zio.yield();
                    }
                    handle.join();
                    if (!waiter.done or waiter.canceled) {
                        return trace.fail(error.EmptyWaitFailed, "wait on empty group failed/canceled", .{});
                    }
                    trace.record(step_idx, b, "waitEmpty", "Ok", .{});
                }
            },
            7 => { // yield
                try zio.yield();
                trace.record(step_idx, b, "yield", "active={d}", .{ref_active});
            },
            else => unreachable,
        }

        try check.run(&group, &batch, ref_fast, ref_failed, ref_canceled, ref_closed, ref_active, &prev_fast, &prev_failed, &prev_canceled, &prev_closed, trace);
    }
}

// ============================================================================
// Target 8: task_cancel
// ============================================================================

const CancelAnyTask = @typeInfo(@typeInfo(@TypeOf((@as(zio.AutoCancel, .init)).task)).optional.child).pointer.child;

const CancelStatusBits = packed struct(u32) {
    user_canceled: bool,
    delivered: u7,
    auto_canceled: u8,
    pending_errors: u8,
    shield_count: u7,
    shield_protected: bool,
};

fn fuzzTaskCancel(bytes: []const u8, allocator: std.mem.Allocator, trace: *OpTrace) !void {
    const rt = try zio.Runtime.init(allocator, .{ .executors = .exact(1) });
    defer rt.deinit();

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

    const Ctx = struct {
        phase: Phase = .idle,
        cmd: Cmd = .stop,
        bool_out: bool = false,
        canceled_out: bool = false,
        park_event: zio.Event = .init,
        park_done: bool = false,
        park_canceled: bool = false,
        ac: zio.AutoCancel = .init,

        fn worker(self: *@This(), io: std.Io) void {
            var own = zio.CancelHandle.current();
            defer own.deinit();
            const self_task = CancelAnyTask.fromAwaitable(own.awaitable.?);
            defer self.ac.clear();

            while (true) {
                while (self.phase != .command_ready) {
                    self_task.yield(.reschedule, .no_cancel);
                }
                const cmd = self.cmd;
                if (cmd == .stop) {
                    self.phase = .command_done;
                    return;
                }
                self.bool_out = false;
                self.canceled_out = false;
                switch (cmd) {
                    .stop => unreachable,
                    .request_self => own.requestCancel(),
                    .check => {
                        if (io.checkCancel()) |_| {
                            self.canceled_out = false;
                        } else |_| {
                            self.canceled_out = true;
                        }
                    },
                    .rearm => io.recancel(),
                    .enter => zio.beginShield(),
                    .leave => zio.endShield(),
                    .block => self.bool_out = (io.swapCancelProtection(.blocked) == .blocked),
                    .unblock => self.bool_out = (io.swapCancelProtection(.unblocked) == .blocked),
                    .park, .park_auto => {
                        if (cmd == .park_auto) {
                            self.ac.set(.fromMilliseconds(5));
                        }
                        if (self.park_event.wait()) |_| {
                            self.park_canceled = false;
                        } else |_| {
                            self.park_canceled = true;
                        }
                        self.park_done = true;
                        self.phase = .command_done;
                        continue;
                    },
                    .auto_fire => {
                        self.ac.set(.{ .duration = .zero });
                        zio.beginShield();
                        defer zio.endShield();
                        const deadline = zio.Timestamp.now(.awake).addDuration(.fromMilliseconds(200));
                        var spins: usize = 0;
                        while (!self.ac.fired.load(.acquire).done) {
                            if (zio.Timestamp.now(.awake).value >= deadline.value) break;
                            if (spins < 16) {
                                self_task.yield(.reschedule, .no_cancel);
                            } else {
                                zio.sleep(.fromMicroseconds(100)) catch unreachable;
                            }
                            spins += 1;
                        }
                        self.bool_out = self.ac.fired.load(.acquire).done;
                    },
                    .auto_check => {
                        self.bool_out = self.ac.check(error.Canceled);
                    },
                    .auto_clear => {
                        const before = self.ac.triggered.load(.acquire);
                        self.ac.clear();
                        const after = self.ac.triggered.load(.acquire);
                        self.bool_out = before and !after;
                    },
                }
                self.phase = .command_done;
            }
        }

        fn send(self: *@This(), cmd: Cmd) void {
            self.cmd = cmd;
            self.phase = .command_ready;
            while (self.phase != .command_done) {
                zio.yield() catch unreachable;
            }
        }
    };

    const Model = struct {
        user_canceled: bool = false,
        auto_canceled: u8 = 0,
        auto_armed: bool = false,
        auto_triggered: bool = false,
        auto_fired_canceled: bool = false,
        auto_fired_delivered: u7 = 0,
        pending_errors: u8 = 0,
        delivered: u7 = 0,
        shields: u7 = 0,
        blocked: bool = false,
        parked: bool = false,
        woken: bool = false,

        fn shielded(self: *const @This()) bool {
            return self.shields > 0 or self.blocked;
        }

        fn checkStatus(self: *const @This(), task: *const CancelAnyTask, tr: *OpTrace) !void {
            const st: CancelStatusBits = @bitCast(task.canceled_status.load(.acquire));
            if (st.pending_errors != self.pending_errors or
                st.delivered != self.delivered or
                st.user_canceled != self.user_canceled or
                st.auto_canceled != self.auto_canceled or
                st.shield_count != self.shields or
                st.shield_protected != self.blocked)
            {
                return tr.fail(
                    error.CancelStatusMismatch,
                    "actual=(p={d},d={d},u={},a={d},s={d},b={}) oracle=(p={d},d={d},u={},a={d},s={d},b={})",
                    .{
                        st.pending_errors,
                        st.delivered,
                        st.user_canceled,
                        st.auto_canceled,
                        st.shield_count,
                        st.shield_protected,
                        self.pending_errors,
                        self.delivered,
                        self.user_canceled,
                        self.auto_canceled,
                        self.shields,
                        self.blocked,
                    },
                );
            }
        }
    };

    var ctx: Ctx = .{};
    var handle = try rt.spawn(Ctx.worker, .{ &ctx, rt.io() });
    var cancel_handle = handle.cancelHandle();
    defer cancel_handle.deinit();
    const target_task = CancelAnyTask.fromAwaitable(cancel_handle.awaitable.?);

    var m: Model = .{};
    defer {
        if (m.parked) {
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

    var park_auto_budget: usize = 2;
    try m.checkStatus(target_task, trace);

    for (bytes, 0..) |b, step_idx| {
        const op = b % 14;
        switch (op) {
            0 => { // controller requestCancel
                if (m.user_canceled or m.pending_errors < 100) {
                    cancel_handle.requestCancel();
                    if (!m.user_canceled) {
                        m.user_canceled = true;
                        m.pending_errors += 1;
                        if (m.parked) m.woken = true;
                    }
                    trace.record(step_idx, b, "request", "p={d}", .{m.pending_errors});
                }
            },
            1 => { // worker requestCancel (self)
                if (!m.parked and (m.user_canceled or m.pending_errors < 100)) {
                    ctx.send(.request_self);
                    if (!m.user_canceled) {
                        m.user_canceled = true;
                        m.pending_errors += 1;
                    }
                    trace.record(step_idx, b, "requestSelf", "p={d}", .{m.pending_errors});
                }
            },
            2 => { // non-idempotent task cancel
                if (m.pending_errors < 100) {
                    cancel_handle.awaitable.?.cancel();
                    m.user_canceled = true;
                    m.pending_errors += 1;
                    if (m.parked) m.woken = true;
                    trace.record(step_idx, b, "cancelTask", "p={d}", .{m.pending_errors});
                }
            },
            3 => { // io.checkCancel
                if (!m.parked) {
                    ctx.send(.check);
                    const exp_canceled = !m.shielded() and m.pending_errors > 0;
                    if (ctx.canceled_out != exp_canceled) {
                        return trace.fail(error.CheckCancelMismatch, "checkCancel actual={} oracle={}", .{ ctx.canceled_out, exp_canceled });
                    }
                    if (exp_canceled) {
                        m.pending_errors -= 1;
                        m.delivered += 1;
                    }
                    trace.record(step_idx, b, "checkCancel", "canceled={}", .{ctx.canceled_out});
                }
            },
            4 => { // io.recancel
                if (!m.parked and (m.user_canceled or m.auto_canceled > 0) and m.delivered > 0 and m.pending_errors < 100) {
                    ctx.send(.rearm);
                    m.pending_errors += 1;
                    m.delivered -= 1;
                    trace.record(step_idx, b, "recancel", "p={d} d={d}", .{ m.pending_errors, m.delivered });
                }
            },
            5 => { // beginShield
                if (!m.parked and m.shields < 8) {
                    ctx.send(.enter);
                    m.shields += 1;
                    trace.record(step_idx, b, "beginShield", "s={d}", .{m.shields});
                }
            },
            6 => { // endShield
                if (!m.parked and m.shields > 0) {
                    ctx.send(.leave);
                    m.shields -= 1;
                    trace.record(step_idx, b, "endShield", "s={d}", .{m.shields});
                }
            },
            7 => { // swapCancelProtection(.blocked)
                if (!m.parked) {
                    ctx.send(.block);
                    if (ctx.bool_out != m.blocked) {
                        return trace.fail(error.SwapProtectionMismatch, "block prior actual={} oracle={}", .{ ctx.bool_out, m.blocked });
                    }
                    m.blocked = true;
                    trace.record(step_idx, b, "block", "prior={}", .{ctx.bool_out});
                }
            },
            8 => { // swapCancelProtection(.unblocked)
                if (!m.parked) {
                    ctx.send(.unblock);
                    if (ctx.bool_out != m.blocked) {
                        return trace.fail(error.SwapProtectionMismatch, "unblock prior actual={} oracle={}", .{ ctx.bool_out, m.blocked });
                    }
                    m.blocked = false;
                    trace.record(step_idx, b, "unblock", "prior={}", .{ctx.bool_out});
                }
            },
            9 => { // park on Event.wait
                if (!m.parked) {
                    ctx.park_event.reset();
                    ctx.park_done = false;
                    ctx.park_canceled = false;
                    ctx.cmd = .park;
                    ctx.phase = .command_ready;
                    var did_park = false;
                    for (0..max_yields) |_| {
                        try zio.yield();
                        if (ctx.park_done) break;
                        if (target_task.state.load(.acquire).tag == .waiting) {
                            did_park = true;
                            break;
                        }
                    }
                    const exp_cancel_imm = !m.shielded() and m.pending_errors > 0;
                    if (exp_cancel_imm) {
                        if (!ctx.park_done or !ctx.park_canceled) {
                            return trace.fail(error.PreParkCancelMissed, "expected immediate cancel on park", .{});
                        }
                        m.pending_errors -= 1;
                        m.delivered += 1;
                        trace.record(step_idx, b, "park", "ImmediateCancel", .{});
                    } else {
                        if (!did_park or ctx.park_done) {
                            return trace.fail(error.FailedToPark, "expected task to park in .waiting", .{});
                        }
                        m.parked = true;
                        m.woken = false;
                        trace.record(step_idx, b, "park", "Parked", .{});
                    }
                }
            },
            10 => { // resumeParked
                if (m.parked) {
                    const should_cancel = m.woken and !m.shielded() and m.pending_errors > 0;
                    if (should_cancel) {
                        for (0..64) |_| {
                            if (ctx.park_done) break;
                            try zio.yield();
                        }
                        if (!ctx.park_done or !ctx.park_canceled) {
                            return trace.fail(error.ParkedCancelMissed, "woken unshielded task did not cancel", .{});
                        }
                        m.pending_errors -= 1;
                        m.delivered += 1;
                        m.parked = false;
                        m.woken = false;
                        trace.record(step_idx, b, "resumeParked", "Canceled", .{});
                    } else {
                        // Shielded or not woken: must NOT cancel spontaneously.
                        for (0..8) |_| {
                            if (ctx.park_done) break;
                            try zio.yield();
                        }
                        if (ctx.park_done) {
                            return trace.fail(error.SpuriousWakeCancel, "shielded/unwoken parked task exited early", .{});
                        }
                        ctx.park_event.set();
                        for (0..max_yields) |_| {
                            if (ctx.park_done) break;
                            try zio.yield();
                        }
                        if (!ctx.park_done or ctx.park_canceled) {
                            return trace.fail(error.ResumeFailed, "parked task did not resume cleanly", .{});
                        }
                        m.parked = false;
                        m.woken = false;
                        trace.record(step_idx, b, "resumeParked", "Resumed", .{});
                    }
                }
            },
            11 => { // autoFire (or park_auto + fire if budget allows)
                if (!m.parked and !m.auto_armed and !m.auto_triggered and m.auto_canceled == 0 and m.pending_errors < 100) {
                    const use_park_auto = (b & 0x20) != 0 and park_auto_budget > 0 and (m.shielded() or m.pending_errors == 0);
                    if (use_park_auto) {
                        park_auto_budget -= 1;
                        ctx.park_event.reset();
                        ctx.park_done = false;
                        ctx.park_canceled = false;
                        ctx.cmd = .park_auto;
                        ctx.phase = .command_ready;
                        var did_park = false;
                        for (0..max_yields) |_| {
                            try zio.yield();
                            if (ctx.park_done) break;
                            if (target_task.state.load(.acquire).tag == .waiting) {
                                did_park = true;
                                break;
                            }
                        }
                        if (ctx.park_done) {
                            // Timer fired before main observed .waiting (OS scheduling jitter).
                            if (!ctx.ac.fired.load(.acquire).done or !ctx.park_canceled or m.shielded()) {
                                return trace.fail(error.FailedToPark, "park_auto exited early without auto-cancel", .{});
                            }
                            m.auto_armed = true;
                            m.auto_fired_delivered = m.delivered;
                            if (m.user_canceled) {
                                m.auto_triggered = false;
                                m.auto_fired_canceled = false;
                            } else {
                                m.auto_triggered = true;
                                m.auto_fired_canceled = true;
                                m.auto_canceled += 1;
                            }
                            // +1 from autoFire, -1 from immediate park_event cancel => net 0 pending, +1 delivered.
                            m.delivered += 1;
                            trace.record(step_idx, b, "parkAutoFire", "early u={}", .{m.user_canceled});
                        } else {
                            if (!did_park) return trace.fail(error.FailedToPark, "park_auto failed to park", .{});
                            m.parked = true;
                            m.woken = false;

                            const deadline = zio.Timestamp.now(.awake).addDuration(.fromMilliseconds(500));
                            while (!ctx.ac.fired.load(.acquire).done) {
                                if (zio.Timestamp.now(.awake).value >= deadline.value) {
                                    return trace.fail(error.AutoCancelTimedOut, "park_auto timer did not fire", .{});
                                }
                                try zio.yield();
                            }
                            m.auto_armed = true;
                            m.auto_fired_delivered = m.delivered;
                            m.pending_errors += 1;
                            m.woken = true;
                            if (m.user_canceled) {
                                m.auto_triggered = false;
                                m.auto_fired_canceled = false;
                            } else {
                                m.auto_triggered = true;
                                m.auto_fired_canceled = true;
                                m.auto_canceled += 1;
                            }
                            // If target_task also resumed on the same yield while unshielded, account for it.
                            if (ctx.park_done) {
                                if (!ctx.park_canceled or m.shielded()) {
                                    return trace.fail(error.SpuriousWakeCancel, "park_auto resumed unexpectedly", .{});
                                }
                                m.pending_errors -= 1;
                                m.delivered += 1;
                                m.parked = false;
                                m.woken = false;
                            }
                            trace.record(step_idx, b, "parkAutoFire", "u={}", .{m.user_canceled});
                        }
                    } else {
                        ctx.send(.auto_fire);
                        if (!ctx.bool_out) return trace.fail(error.AutoCancelTimedOut, "auto_fire timer did not fire", .{});
                        m.auto_armed = true;
                        m.auto_fired_delivered = m.delivered;
                        m.pending_errors += 1;
                        if (m.user_canceled) {
                            m.auto_triggered = false;
                            m.auto_fired_canceled = false;
                        } else {
                            m.auto_triggered = true;
                            m.auto_fired_canceled = true;
                            m.auto_canceled += 1;
                        }
                        trace.record(step_idx, b, "autoFire", "u={}", .{m.user_canceled});
                    }
                }
            },
            12 => { // autoCheck
                if (!m.parked and (m.auto_armed or m.auto_triggered)) {
                    ctx.send(.auto_check);
                    const exp_timeout = m.auto_triggered and !m.user_canceled and m.auto_canceled > 0;
                    if (ctx.bool_out != exp_timeout) {
                        return trace.fail(error.AutoCheckMismatch, "autoCheck actual={} oracle={}", .{ ctx.bool_out, exp_timeout });
                    }
                    if (m.user_canceled and ctx.bool_out) {
                        return trace.fail(error.UserCancelPriorityViolation, "AutoCancel beat user cancel", .{});
                    }
                    if (exp_timeout) {
                        m.auto_canceled -= 1;
                        m.auto_triggered = false;
                    }
                    trace.record(step_idx, b, "autoCheck", "timeout={}", .{ctx.bool_out});
                }
            },
            13 => { // autoClear
                if (!m.parked and m.auto_armed) {
                    ctx.send(.auto_clear);
                    const exp_retract = m.auto_fired_canceled and
                        m.auto_triggered and
                        !m.user_canceled and
                        m.delivered == m.auto_fired_delivered and
                        m.auto_canceled > 0 and
                        m.pending_errors > 0;
                    if (ctx.bool_out != exp_retract) {
                        return trace.fail(error.AutoClearMismatch, "autoClear retract actual={} oracle={}", .{ ctx.bool_out, exp_retract });
                    }
                    m.auto_armed = false;
                    m.auto_fired_canceled = false;
                    if (exp_retract) {
                        m.auto_triggered = false;
                        m.auto_canceled -= 1;
                        m.pending_errors -= 1;
                    }
                    trace.record(step_idx, b, "autoClear", "retracted={}", .{ctx.bool_out});
                }
            },
            else => unreachable,
        }

        try m.checkStatus(target_task, trace);
    }
}
