// SPDX-License-Identifier: MIT
// Run each probe outside the preceding probe's runtime. Traces are buffered
// in memory and flushed to stdout (or argv[1]) after all probes complete so
// stderr remains free for leak reports and panic traces.

const std = @import("std");
const Recorder = @import("recorder.zig").Recorder;

pub fn main(init: std.process.Init) !void {
    var rec = try Recorder.init(init);
    try @import("async_notify.zig").run(&rec);
    try @import("atomic_file.zig").run(&rec);
    try @import("broadcast_channel.zig").run(&rec);
    try @import("channel.zig").run(&rec);
    try @import("completion_queue.zig").run(&rec);
    try @import("rwlock.zig").run(&rec);
    try @import("semaphore.zig").run(&rec);
    try @import("task_cancel.zig").run(&rec);
    try @import("task_group.zig").run(&rec);
    try rec.flush();
}
