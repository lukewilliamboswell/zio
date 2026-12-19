// SPDX-License-Identifier: MIT
//! Buffered trace recorder for Quint model probes.
//! Writes TRACE and STEP lines to stdout (or a file given as argv[1]) on flush,
//! keeping stderr free for allocator leak diagnostics, std.log and panic traces.

const std = @import("std");

pub const Recorder = struct {
    io: std.Io,
    backing: std.mem.Allocator,
    output_path: ?[]const u8,
    buf: std.Io.Writer.Allocating,
    locked: std.atomic.Value(bool) = .init(false),

    pub fn init(process_init: std.process.Init) !Recorder {
        const arena = process_init.arena.allocator();
        const args = try process_init.minimal.args.toSlice(arena);
        return .{
            .io = process_init.io,
            .backing = process_init.gpa,
            .output_path = if (args.len > 1) args[1] else null,
            .buf = .init(arena),
        };
    }

    pub fn safeAllocator(self: *const Recorder) std.heap.SafeAllocator {
        return .init(self.backing, .{});
    }

    fn lock(self: *Recorder) void {
        while (self.locked.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlock(self: *Recorder) void {
        self.locked.store(false, .release);
    }

    pub fn trace(self: *Recorder, model: []const u8, scenario: []const u8) void {
        self.lock();
        defer self.unlock();
        self.buf.writer.print("TRACE {s} {s}\n", .{ model, scenario }) catch @panic("OOM");
    }

    pub fn step(self: *Recorder, action: []const u8, result: []const u8, values: []const i64) void {
        std.debug.assert(values.len > 0);
        self.lock();
        defer self.unlock();
        const w = &self.buf.writer;
        w.print("STEP {s} {s}", .{ action, result }) catch @panic("OOM");
        for (values) |v| w.print(" {d}", .{v}) catch @panic("OOM");
        w.writeAll("\n") catch @panic("OOM");
    }

    pub fn flush(self: *Recorder) !void {
        const data = self.buf.written();
        if (self.output_path) |path| {
            try std.Io.Dir.cwd().writeFile(self.io, .{ .sub_path = path, .data = data });
        } else {
            try std.Io.File.stdout().writeStreamingAll(self.io, data);
        }
    }

    pub fn checkLeaks(gpa: *std.heap.SafeAllocator) !void {
        if (gpa.deinit() != 0) return error.MemoryLeak;
    }
};

pub const checkLeaks = Recorder.checkLeaks;
