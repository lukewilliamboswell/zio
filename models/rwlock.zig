// SPDX-License-Identifier: MIT

const std = @import("std");
const zio = @import("zio");
const recorder = @import("recorder.zig");
const Recorder = recorder.Recorder;

// Mirror RwLock's bit-packed state word: [readers | queued_writers | is_writing].
const Count = @Int(.unsigned, @divFloor(@bitSizeOf(usize) - 1, 2));
const is_writing: usize = 1;
const writer_bit: usize = 1 << 1;
const reader_bit: usize = 1 << (1 + @bitSizeOf(Count));
const writer_shift: std.math.Log2Int(usize) = @intCast(@ctz(writer_bit));
const reader_shift: std.math.Log2Int(usize) = @intCast(@ctz(reader_bit));
const writer_mask: usize = @as(usize, std.math.maxInt(Count)) << writer_shift;
const reader_mask: usize = @as(usize, std.math.maxInt(Count)) << reader_shift;

const max_yields: usize = 1000;

const Probe = struct {
    rec: *Recorder,
    lock: zio.RwLock = .init,
    blocked_readers: usize = 0,

    fn stateWord(self: *Probe) usize {
        return @atomicLoad(usize, &self.lock.state, .acquire);
    }

    fn permits(self: *Probe) usize {
        self.lock.semaphore.mutex.lockUncancelable();
        defer self.lock.semaphore.mutex.unlock();
        return self.lock.semaphore.permits;
    }

    fn observe(self: *Probe, action: []const u8, result: []const u8) void {
        const state = self.stateWord();
        const readers = (state & reader_mask) >> reader_shift;
        const queued_writers = (state & writer_mask) >> writer_shift;
        const writing = state & is_writing;
        self.rec.step(action, result, &.{
            @intCast(readers),
            @intCast(queued_writers),
            @intCast(writing),
            @intCast(self.permits()),
            @intCast(self.blocked_readers),
        });
    }

    fn tryRead(self: *Probe) void {
        self.observe("tryRead", if (self.lock.tryLockShared()) "Acquired" else "Busy");
    }

    fn tryWrite(self: *Probe) void {
        self.observe("tryWrite", if (self.lock.tryLock()) "Acquired" else "Busy");
    }

    fn lockSharedUncontended(self: *Probe, uncancelable: bool) !void {
        if (uncancelable) {
            self.lock.lockSharedUncancelable();
        } else {
            try self.lock.lockShared();
        }
        self.observe("lockShared", "Acquired");
    }

    fn lockWriteUncontended(self: *Probe, uncancelable: bool) !void {
        if (uncancelable) {
            self.lock.lockUncancelable();
        } else {
            try self.lock.lock();
        }
        self.observe("lockWrite", "Acquired");
    }

    fn releaseReader(self: *Probe) void {
        self.lock.unlockShared();
        self.observe("releaseReader", "Released");
    }

    fn releaseWriter(self: *Probe) void {
        self.lock.unlock();
        self.observe("releaseWriter", "Released");
    }
};

const WriterTask = struct {
    uncancelable: bool = false,
    acquired: bool = false,
    park_recorded: bool = false,
    cancel_requested: bool = false,
    suppress_observe: bool = false,
    resume_action: []const u8 = "resumeWriter",
    cancel_action: []const u8 = "cancelWriter",
    gate: zio.Event = .init,

    fn run(self: *WriterTask, probe: *Probe) void {
        if (self.uncancelable) {
            probe.lock.lockUncancelable();
        } else {
            probe.lock.lock() catch |err| {
                if (!self.suppress_observe) {
                    probe.observe(self.cancel_action, @errorName(err));
                }
                return;
            };
        }
        self.acquired = true;
        if (self.park_recorded and !self.suppress_observe) {
            const action = if (self.cancel_requested) self.cancel_action else self.resume_action;
            probe.observe(action, "Acquired");
        }
        self.gate.wait() catch {};
        probe.lock.unlock();
        if (!self.suppress_observe) {
            probe.observe("releaseWriter", "Released");
        }
    }

    fn spawn(self: *WriterTask, probe: *Probe) !zio.JoinHandle(void) {
        return try zio.spawn(WriterTask.run, .{ self, probe });
    }

    fn waitParkedOnSemaphore(self: *WriterTask, probe: *Probe, park_action: []const u8) !bool {
        for (0..max_yields) |_| {
            if (self.acquired) {
                if (!self.park_recorded) probe.observe(park_action, "Acquired");
                return false;
            }
            const state = probe.stateWord();
            if ((state & writer_mask) == 0 and (state & is_writing) != 0 and
                probe.lock.semaphore.cond.wait_queue.hasWaiters())
            {
                self.park_recorded = true;
                probe.observe(park_action, "Parked");
                return true;
            }
            try zio.yield();
        }
        probe.observe(park_action, "TimedOut");
        return false;
    }

    fn waitParkedOnMutex(self: *WriterTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.acquired) {
                probe.observe("parkSecondWriter", "Acquired");
                return false;
            }
            const state = probe.stateWord();
            if ((state & writer_mask) != 0 and probe.lock.mutex.queue.hasWaiters()) {
                self.park_recorded = true;
                probe.observe("parkSecondWriter", "Parked");
                return true;
            }
            try zio.yield();
        }
        probe.observe("parkSecondWriter", "TimedOut");
        return false;
    }

    fn waitAcquired(self: *WriterTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.acquired) return true;
            try zio.yield();
        }
        probe.observe(self.resume_action, "TimedOut");
        return false;
    }

    fn release(self: *WriterTask, handle: *zio.JoinHandle(void)) void {
        self.gate.set();
        handle.join();
    }

    fn cancel(self: *WriterTask, handle: *zio.JoinHandle(void)) void {
        self.cancel_requested = true;
        handle.cancel();
    }

    fn abort(self: *WriterTask, handle: *zio.JoinHandle(void)) void {
        self.suppress_observe = true;
        self.gate.set();
        handle.cancel();
    }
};

const ReaderTask = struct {
    uncancelable: bool = false,
    started: bool = false,
    acquired: bool = false,
    park_recorded: bool = false,
    suppress_observe: bool = false,
    gate: zio.Event = .init,

    fn run(self: *ReaderTask, probe: *Probe) void {
        self.started = true;
        if (self.uncancelable) {
            probe.lock.lockSharedUncancelable();
        } else {
            probe.lock.lockShared() catch |err| {
                if (self.park_recorded) probe.blocked_readers -= 1;
                if (!self.suppress_observe) {
                    probe.observe("cancelReader", @errorName(err));
                }
                return;
            };
        }
        if (self.park_recorded) probe.blocked_readers -= 1;
        self.acquired = true;
        if (self.park_recorded and !self.suppress_observe) {
            probe.observe("resumeReader", "Acquired");
        }
        self.gate.wait() catch {};
        probe.lock.unlockShared();
        if (!self.suppress_observe) {
            probe.observe("releaseReader", "Released");
        }
    }

    fn spawn(self: *ReaderTask, probe: *Probe) !zio.JoinHandle(void) {
        return try zio.spawn(ReaderTask.run, .{ self, probe });
    }

    fn waitParked(self: *ReaderTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.acquired) {
                probe.observe("lockShared", "Acquired");
                return false;
            }
            if (self.started and probe.lock.mutex.queue.hasWaiters()) {
                self.park_recorded = true;
                probe.blocked_readers += 1;
                probe.observe("lockShared", "Parked");
                return true;
            }
            try zio.yield();
        }
        probe.observe("lockShared", "TimedOut");
        return false;
    }

    fn waitAcquired(self: *ReaderTask, probe: *Probe) !bool {
        for (0..max_yields) |_| {
            if (self.acquired) return true;
            try zio.yield();
        }
        probe.observe("resumeReader", "TimedOut");
        return false;
    }

    fn release(self: *ReaderTask, handle: *zio.JoinHandle(void)) void {
        self.gate.set();
        handle.join();
    }

    fn cancel(_: *ReaderTask, handle: *zio.JoinHandle(void)) void {
        handle.cancel();
    }

    fn abort(self: *ReaderTask, handle: *zio.JoinHandle(void)) void {
        self.suppress_observe = true;
        self.gate.set();
        handle.cancel();
    }
};

fn uncontendedAndBlockingReader(rec: *Recorder) !void {
    rec.trace("rwlock", "uncontended_and_blocking_reader");
    var probe: Probe = .{ .rec = rec };

    try probe.lockWriteUncontended(false);
    probe.tryRead();
    probe.tryWrite();

    {
        var r1: ReaderTask = .{};
        var r1_handle = try r1.spawn(&probe);
        errdefer r1.abort(&r1_handle);
        if (!try r1.waitParked(&probe)) {
            r1.abort(&r1_handle);
            probe.lock.unlock();
            return;
        }
        r1.cancel(&r1_handle);
    }

    {
        var r2: ReaderTask = .{};
        var r2_handle = try r2.spawn(&probe);
        var r2_done = false;
        defer if (!r2_done) r2.abort(&r2_handle);

        if (!try r2.waitParked(&probe)) {
            probe.lock.unlock();
            return;
        }
        probe.releaseWriter();
        if (!try r2.waitAcquired(&probe)) return;
        probe.tryWrite();
        r2.release(&r2_handle);
        r2_done = true;
    }

    try probe.lockSharedUncontended(false);
    probe.releaseReader();

    probe.tryWrite();
    probe.releaseWriter();
}

fn twoWritersAndReaderCancel(rec: *Recorder) !void {
    rec.trace("rwlock", "two_writers_and_reader_cancel");
    var probe: Probe = .{ .rec = rec };

    probe.tryRead();
    probe.tryRead();
    probe.tryWrite();

    var w1: WriterTask = .{};
    var w1_handle = try w1.spawn(&probe);
    var w1_done = false;
    defer if (!w1_done) w1.abort(&w1_handle);

    if (!try w1.waitParkedOnSemaphore(&probe, "lockWrite")) {
        probe.lock.unlockShared();
        probe.lock.unlockShared();
        return;
    }

    {
        var w2: WriterTask = .{ .cancel_action = "cancelSecondWriter" };
        var w2_handle = try w2.spawn(&probe);
        var w2_done = false;
        defer if (!w2_done) w2.abort(&w2_handle);

        if (!try w2.waitParkedOnMutex(&probe)) {
            probe.lock.unlockShared();
            probe.lock.unlockShared();
            return;
        }
        probe.tryRead();
        w2.cancel(&w2_handle);
        w2_done = true;
    }

    {
        var r1: ReaderTask = .{};
        var r1_handle = try r1.spawn(&probe);
        var r1_done = false;
        defer if (!r1_done) r1.abort(&r1_handle);

        if (!try r1.waitParked(&probe)) {
            probe.lock.unlockShared();
            probe.lock.unlockShared();
            return;
        }
        r1.cancel(&r1_handle);
        r1_done = true;
    }

    probe.releaseReader();
    probe.tryRead();
    probe.releaseReader();

    if (!try w1.waitAcquired(&probe)) return;
    probe.tryRead();
    probe.tryWrite();
    w1.release(&w1_handle);
    w1_done = true;
}

fn cancelBeforeAndAfterRelease(rec: *Recorder) !void {
    rec.trace("rwlock", "cancel_before_and_after_release");
    var probe: Probe = .{ .rec = rec };

    // Cancel a draining writer before the final reader releases.
    probe.tryRead();
    probe.tryRead();
    {
        var w1: WriterTask = .{};
        var w1_handle = try w1.spawn(&probe);
        var w1_done = false;
        defer if (!w1_done) w1.abort(&w1_handle);

        if (!try w1.waitParkedOnSemaphore(&probe, "lockWrite")) {
            probe.lock.unlockShared();
            probe.lock.unlockShared();
            return;
        }
        probe.releaseReader();
        w1.cancel(&w1_handle);
        w1_done = true;
    }
    probe.releaseReader();

    // Cancel a draining writer after the final reader posts a permit, then hold
    // a read lock and verify a second blocking writer still parks.
    probe.tryRead();
    {
        var w2: WriterTask = .{};
        var w2_handle = try w2.spawn(&probe);
        var w2_done = false;
        defer if (!w2_done) w2.abort(&w2_handle);

        if (!try w2.waitParkedOnSemaphore(&probe, "lockWrite")) {
            probe.lock.unlockShared();
            return;
        }
        probe.releaseReader();
        w2.cancel(&w2_handle);
        w2_done = true;
    }

    probe.tryRead();
    {
        var w3: WriterTask = .{};
        var w3_handle = try w3.spawn(&probe);
        var w3_done = false;
        defer if (!w3_done) w3.abort(&w3_handle);

        if (!try w3.waitParkedOnSemaphore(&probe, "lockWrite")) {
            probe.lock.unlockShared();
            return;
        }
        probe.tryRead();
        probe.releaseReader();
        if (!try w3.waitAcquired(&probe)) return;
        probe.tryRead();
        probe.tryWrite();
        w3.release(&w3_handle);
        w3_done = true;
    }
}

fn writerHandoffAndUncancelable(rec: *Recorder) !void {
    rec.trace("rwlock", "writer_handoff_and_uncancelable");
    var probe: Probe = .{ .rec = rec };

    // Writer-to-writer handoff with no readers, exercising lockUncancelable.
    try probe.lockWriteUncontended(true);
    {
        var w2: WriterTask = .{
            .uncancelable = true,
            .resume_action = "resumeSecondWriter",
        };
        var w2_handle = try w2.spawn(&probe);
        var w2_done = false;
        defer if (!w2_done) {
            w2.suppress_observe = true;
            w2.gate.set();
            w2_handle.join();
        };

        if (!try w2.waitParkedOnMutex(&probe)) {
            probe.lock.unlock();
            return;
        }
        probe.releaseWriter();
        if (!try w2.waitAcquired(&probe)) return;
        probe.tryRead();
        w2.release(&w2_handle);
        w2_done = true;
    }

    // First writer cancels while a second writer is queued on mutex and a
    // reader is active; second writer claims mutex and parks on semaphore while
    // a contended lockSharedUncancelable reader queues behind it.
    try probe.lockSharedUncontended(true);
    {
        var w3: WriterTask = .{};
        var w3_handle = try w3.spawn(&probe);
        var w3_done = false;
        defer if (!w3_done) w3.abort(&w3_handle);

        if (!try w3.waitParkedOnSemaphore(&probe, "lockWrite")) {
            probe.lock.unlockShared();
            return;
        }

        var w4: WriterTask = .{
            .uncancelable = true,
            .resume_action = "resumeSecondWriter",
        };
        var w4_handle = try w4.spawn(&probe);
        var w4_done = false;
        defer if (!w4_done) {
            w4.suppress_observe = true;
            w4.gate.set();
            if (!w4.acquired) probe.lock.semaphore.post();
            w4_handle.join();
        };

        if (!try w4.waitParkedOnMutex(&probe)) {
            w3.abort(&w3_handle);
            w3_done = true;
            probe.lock.unlockShared();
            return;
        }

        w3.cancel(&w3_handle);
        w3_done = true;

        if (!try w4.waitParkedOnSemaphore(&probe, "resumeSecondWriter")) {
            probe.lock.unlockShared();
            return;
        }
        w4.resume_action = "resumeWriter";

        var r_unc: ReaderTask = .{ .uncancelable = true };
        var r_handle = try r_unc.spawn(&probe);
        var r_done = false;
        defer if (!r_done) {
            r_unc.suppress_observe = true;
            r_unc.gate.set();
            r_handle.join();
        };

        if (!try r_unc.waitParked(&probe)) {
            probe.lock.unlockShared();
            w4.suppress_observe = true;
            w4.gate.set();
            if (!w4.acquired) probe.lock.semaphore.post();
            w4_handle.join();
            w4_done = true;
            return;
        }

        probe.releaseReader();
        if (!try w4.waitAcquired(&probe)) {
            w4.suppress_observe = true;
            w4.gate.set();
            probe.lock.semaphore.post();
            w4_handle.join();
            w4_done = true;
            return;
        }
        w4.release(&w4_handle);
        w4_done = true;

        if (!try r_unc.waitAcquired(&probe)) return;
        r_unc.release(&r_handle);
        r_done = true;
    }
}

pub fn run(rec: *Recorder) !void {
    var gpa = rec.safeAllocator();
    {
        errdefer _ = gpa.deinit();
        // One cooperative executor keeps snapshots stable between suspension points.
        const rt = try zio.Runtime.init(gpa.allocator(), .{ .executors = .exact(1) });
        defer rt.deinit();

        try uncontendedAndBlockingReader(rec);
        try twoWritersAndReaderCancel(rec);
        try cancelBeforeAndAfterRelease(rec);
        try writerHandoffAndUncancelable(rec);
    }
    try recorder.checkLeaks(&gpa);
}
