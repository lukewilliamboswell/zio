// SPDX-License-Identifier: MIT

const std = @import("std");
const zio = @import("zio");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

const Op = enum {
    seed,
    seedDir,
    unseed,
    stage,
    stageSub,
    link,
    replace,
    cancelTask,
    dispose,
    clearCancel,
};

fn observeDest(dir: zio.Dir) !u8 {
    const info = dir.statPath("dest") catch |err| switch (err) {
        error.FileNotFound => return 0,
        else => return err,
    };
    if (info.kind == .directory) return 3;
    var buf: [1]u8 = undefined;
    const bytes = try dir.readFileBuf("dest", &buf);
    if (bytes.len != 1) return error.InvalidContents;
    return bytes[0];
}

// Detect any staging file in `sub_dir` (and verify no stray entry leaked into
// `root_dir`) without reading private `AtomicFile.file_basename_hex`.
fn observeStaged(root_dir: zio.Dir, sub_dir: zio.Dir) !bool {
    var root_it = root_dir.iterate();
    while (try root_it.next()) |entry| {
        if (!std.mem.eql(u8, entry.name, "sub")) return error.UnexpectedRootEntry;
    }
    var sub_it = sub_dir.iterate();
    var count: usize = 0;
    while (try sub_it.next()) |entry| {
        if (!std.mem.eql(u8, entry.name, "dest")) count += 1;
    }
    if (count > 1) return error.MultipleTempFiles;
    return count == 1;
}

fn observeCanceled() bool {
    zio.checkCancel() catch {
        zio.recancel();
        return true;
    };
    return false;
}

fn runOps(rec: *Recorder, root_dir: zio.Dir, sub_dir: zio.Dir, ops: []const Op) anyerror!void {
    var cancel_handle = zio.CancelHandle.current();
    defer cancel_handle.deinit();

    var af: zio.AtomicFile = undefined;
    var active = false;
    defer if (active) af.deinit();
    var was_canceled = false;

    for (ops) |op| {
        var reply: []const u8 = "Ok";
        switch (op) {
            // External actor actions run shielded from the writer task's cancellation.
            .seed => {
                zio.beginShield();
                defer zio.endShield();
                try sub_dir.writeFile("dest", &.{1});
            },
            .seedDir => {
                zio.beginShield();
                defer zio.endShield();
                try sub_dir.createDir("dest", 0o755);
            },
            .unseed => {
                zio.beginShield();
                defer zio.endShield();
                const info = try sub_dir.statPath("dest");
                if (info.kind == .directory) {
                    try sub_dir.deleteDir("dest");
                } else {
                    try sub_dir.deleteFile("dest");
                }
            },
            .stage => {
                af = try sub_dir.createAtomicFile("dest", .{});
                active = true;
                try af.file.writeAll(&.{2}, 0);
            },
            .stageSub => {
                af = try root_dir.createAtomicFile("sub/dest", .{});
                active = true;
                try af.file.writeAll(&.{2}, 0);
            },
            .link => af.link() catch |err| switch (err) {
                error.PathAlreadyExists => reply = @errorName(err),
                else => return err,
            },
            .replace => af.replace() catch |err| switch (err) {
                error.IsDir => reply = @errorName(err),
                else => return err,
            },
            .cancelTask => {
                if (!was_canceled) {
                    cancel_handle.requestCancel();
                    was_canceled = true;
                } else {
                    zio.recancel();
                }
            },
            .dispose => {
                af.deinit();
                active = false;
            },
            .clearCancel => zio.checkCancel() catch {},
        }

        const canceled = observeCanceled();
        const dest, const staged = blk: {
            zio.beginShield();
            defer zio.endShield();
            break :blk .{ try observeDest(sub_dir), try observeStaged(root_dir, sub_dir) };
        };
        const file_open = if (active) af.file_open else false;
        const owned_dir = if (active) af.close_dir_on_deinit else false;

        rec.step(@tagName(op), reply, &.{
            dest,
            @intFromBool(staged),
            @intFromBool(file_open),
            @intFromBool(owned_dir),
            @intFromBool(canceled),
        });
    }
}

fn record(rec: *Recorder, rt: *zio.Runtime, name: []const u8, ops: []const Op) !void {
    var tmp = try zio.createTempDir(.{});
    defer tmp.deinit();
    const root_dir = tmp.dir;
    // Both `stage` (on `sub_dir`, "dest") and `stageSub` (on `root_dir`, "sub/dest")
    // target the exact same physical directory and destination file.
    try root_dir.createDir("sub", 0o755);
    const sub_dir = try root_dir.openDir("sub", .{ .iterate = true });
    defer sub_dir.close();

    rec.trace("atomic_file", name);
    var task = try rt.spawn(runOps, .{ rec, root_dir, sub_dir, ops });
    try task.join();
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        const rt = try zio.Runtime.init(gpa.allocator(), .{ .executors = .exact(1) });
        defer rt.deinit();
        try record(rec, rt, "direct_replace", &.{ .seed, .stage, .replace, .dispose });
        try record(rec, rt, "toctou_link_retry", &.{ .stage, .seed, .link, .unseed, .link, .dispose });
        try record(rec, rt, "subdir_failed_replace_canceled_abort", &.{
            .seedDir, .stageSub, .replace, .cancelTask, .dispose, .clearCancel, .unseed,
        });
        try record(rec, rt, "abort_existing_and_reuse", &.{
            .seed, .stage, .dispose, .stageSub, .replace, .dispose, .unseed, .stageSub, .link, .dispose,
        });
        try record(rec, rt, "link_preserve_and_retry_replace", &.{ .seed, .stage, .link, .replace, .dispose });
    }
    try recorder.checkLeaks(&gpa);
}
