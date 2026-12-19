// SPDX-License-Identifier: MIT
//! Host tool for the models build step. Zig builds each probe separately.
const std = @import("std");
const trace = @import("trace.zig");
const mutations = @import("mutations.zig");
const cases = mutations.cases;
const spec_cases = mutations.spec_cases;
const settings = @import("settings");
const mem = std.mem;
const print = std.debug.print;
const Dir = std.Io.Dir;
const Str = []const u8;

fn hasAnchoredPhrase(haystack: Str, needle: Str) bool {
    var pos: usize = 0;
    while (mem.find(u8, haystack[pos..], needle)) |rel| {
        const idx = pos + rel;
        const before_ok = idx == 0 or std.ascii.isWhitespace(haystack[idx - 1]);
        const after_idx = idx + needle.len;
        const after_ok = after_idx == haystack.len or std.ascii.isWhitespace(haystack[after_idx]);
        if (before_ok and after_ok) return true;
        pos = idx + 1;
    }
    return false;
}

fn hasCompilerError(report: Str) bool {
    return mem.find(u8, report, "QNT0") != null or
        mem.find(u8, report, "QNT1") != null or
        mem.find(u8, report, "QNT2") != null or
        mem.find(u8, report, "QNT4") != null;
}

const Checker = struct {
    arena: mem.Allocator,
    io: std.Io,
    quint: Str,
    models: Str,
    output: Str,

    fn fmt(c: Checker, comptime format: Str, args: anytype) Str {
        return std.fmt.allocPrint(c.arena, format, args) catch @panic("OOM");
    }

    fn runIn(c: Checker, argv: []const Str, cwd: std.process.Child.Cwd, seconds: i64) !std.process.RunResult {
        return std.process.run(c.arena, c.io, .{
            .argv = argv,
            .cwd = cwd,
            .timeout = .{ .deadline = .fromNow(c.io, .{ .raw = .fromSeconds(seconds), .clock = .awake }) },
            .stdout_limit = .limited(16 << 20),
            .stderr_limit = .limited(16 << 20),
        }) catch |err| {
            print("Could not run {s}: {t}\n", .{ argv[0], err });
            return err;
        };
    }

    fn run(c: Checker, argv: []const Str, seconds: i64) !std.process.RunResult {
        return c.runIn(argv, .inherit, seconds);
    }

    fn requireSuccess(child: std.process.RunResult) !void {
        if (!child.term.success()) {
            print("{s}{s}Child process {f}\n", .{ child.stdout, child.stderr, child.term });
            return error.CommandFailed;
        }
    }

    fn requireViolation(c: Checker, child: std.process.RunResult) !void {
        const report = try mem.concat(c.arena, u8, &.{ child.stdout, child.stderr });
        if (child.term != .exited or child.term.exited != 1 or
            mem.find(u8, report, "[violation]") == null or hasCompilerError(report))
        {
            print("{s}Child process {f}\n", .{ report, child.term });
            return error.SpecMutationSurvived;
        }
    }

    fn capture(c: Checker, exe: Str) !Str {
        const child = try c.run(&.{exe}, 30);
        try requireSuccess(child);
        return child.stdout;
    }

    fn verifySteps(model: Str) u32 {
        if (settings.steps > 0) return settings.steps;
        if (mem.eql(u8, model, "completion_queue")) return 6;
        if (mem.eql(u8, model, "semaphore")) return 7;
        if (mem.eql(u8, model, "broadcast_channel") or mem.eql(u8, model, "channel")) return 8;
        return 10;
    }

    fn explore(c: Checker, model: Str) !void {
        const cwd = Dir.cwd();
        const path = c.fmt("{s}/{s}.qnt", .{ c.models, model });
        const sim = try c.run(&.{
            c.quint,
            "run",
            path,
            "--backend=typescript",
            "--invariant=allInvariants",
            "--max-steps=20",
            c.fmt("--max-samples={d}", .{settings.samples}),
            c.fmt("--seed=0x{x}", .{settings.seed}),
            "--verbosity=1",
        }, 300);
        try requireSuccess(sim);
        if (settings.verify) {
            // Quint runs a persistent Apalache server whose `_apalache-out/server/`
            // lives under the cwd of the first `quint verify` call. Keep one stable
            // working directory under `zig-out/models/apalache` so subsequent calls
            // never lose the server's log directory.
            const verify_dir = c.fmt("{s}/apalache", .{c.output});
            try cwd.createDirPath(c.io, verify_dir);
            var abs_buf: [std.fs.max_path_bytes]u8 = undefined;
            const abs_len = try cwd.realPathFile(c.io, path, &abs_buf);
            const abs_path = abs_buf[0..abs_len];
            const max_steps = verifySteps(model);
            const verify = try c.runIn(&.{
                c.quint,
                "verify",
                abs_path,
                "--invariant=allInvariants",
                c.fmt("--max-steps={d}", .{max_steps}),
                "--verbosity=1",
            }, .{ .path = verify_dir }, 300);
            try requireSuccess(verify);
            if (mem.find(u8, verify.stdout, "[ok]") == null) {
                print("{s}{s}", .{ verify.stdout, verify.stderr });
                return error.UnconfirmedVerification;
            }
            print("  verified through {d} steps\n", .{max_steps});
        }
    }

    const Mode = enum { record, replay, corrupt, mutation };

    fn validate(c: Checker, model: Str, scenarios: trace.Scenarios, mode: Mode) !void {
        const cwd = Dir.cwd();
        const out = if (mode == .corrupt) c.fmt("{s}/corrupt", .{c.output}) else c.output;
        try cwd.createDirPath(c.io, out);
        const file = c.fmt("{s}.qnt", .{model});
        const source = try cwd.readFileAlloc(c.io, c.fmt("{s}/{s}", .{ c.models, file }), c.arena, .limited(1 << 20));
        const text = try trace.render(c.arena, model, source, scenarios, mode == .record);
        try cwd.writeFile(c.io, .{ .sub_path = c.fmt("{s}/{s}", .{ out, file }), .data = source });
        const path = c.fmt("{s}/observed_{s}.qnt", .{ out, model });
        try cwd.writeFile(c.io, .{ .sub_path = path, .data = text });

        // In negative modes restrict to generated trace tests so imported witness
        // tests cannot affect failure or QNT508 counts. Only a rejected observation
        // counts as a detected mutation, never a compiler error, crash or timeout.
        const negative = mode == .corrupt or mode == .mutation;
        const test_run = if (negative)
            try c.run(&.{ c.quint, "test", path, "--backend=typescript", "--match=^trace_" }, 60)
        else
            try c.run(&.{ c.quint, "test", path, "--backend=typescript" }, 60);
        const report = try mem.concat(c.arena, u8, &.{ test_run.stdout, test_run.stderr });
        if (!negative) try requireSuccess(test_run);
        var failed: usize = 0;
        for (scenarios.keys()) |name| {
            if (hasAnchoredPhrase(report, c.fmt("trace_{s}Test failed", .{name}))) {
                failed += 1;
            } else if (!hasAnchoredPhrase(report, c.fmt("trace_{s}Test passed", .{name}))) {
                print("{s}", .{report});
                return error.MissingTest;
            }
        }
        if (negative) {
            if (test_run.term != .exited or test_run.term.exited != 1 or failed == 0 or
                (mode == .corrupt and failed != scenarios.count()) or
                mem.count(u8, report, "QNT508") < failed or hasCompilerError(report))
            {
                print("{s}", .{report});
                return error.ExpectedObservationMismatch;
            }
        }
    }

    fn checkSpecMutations(c: Checker) !void {
        const cwd = Dir.cwd();
        for (spec_cases, 0..) |sc, index| {
            const src_path = c.fmt("{s}/{s}.qnt", .{ c.models, sc.model });
            const source = try cwd.readFileAlloc(c.io, src_path, c.arena, .limited(1 << 20));
            if (mem.count(u8, source, sc.before) != 1) {
                print("{s}: expected exactly one spec mutation target for '{s}'\n", .{ src_path, sc.fault });
                return error.InvalidMutationTarget;
            }
            const mutated = try mem.replaceOwned(u8, c.arena, source, sc.before, sc.after);
            const mut_dir = c.fmt("{s}/spec_mut/{s}_{d}", .{ c.output, sc.model, index });
            try cwd.createDirPath(c.io, mut_dir);
            const mut_file = c.fmt("{s}.qnt", .{sc.model});
            const mut_path = c.fmt("{s}/{s}", .{ mut_dir, mut_file });
            try cwd.writeFile(c.io, .{ .sub_path = mut_path, .data = mutated });

            const sim = try c.run(&.{
                c.quint,
                "run",
                mut_path,
                "--backend=typescript",
                "--invariant=allInvariants",
                "--max-steps=20",
                c.fmt("--max-samples={d}", .{settings.samples}),
                c.fmt("--seed=0x{x}", .{settings.seed}),
                "--verbosity=1",
            }, 300);
            try c.requireViolation(sim);

            if (settings.verify) {
                const mut_steps = @min(verifySteps(sc.model), 5);
                const verify_dir = c.fmt("{s}/apalache", .{c.output});
                try cwd.createDirPath(c.io, verify_dir);
                var abs_buf: [std.fs.max_path_bytes]u8 = undefined;
                const abs_len = try cwd.realPathFile(c.io, mut_path, &abs_buf);
                const abs_path = abs_buf[0..abs_len];
                const verify = try c.runIn(&.{
                    c.quint,
                    "verify",
                    abs_path,
                    "--invariant=allInvariants",
                    c.fmt("--max-steps={d}", .{mut_steps}),
                    "--verbosity=1",
                }, .{ .path = verify_dir }, 300);
                try c.requireViolation(verify);
            }
            print("{s}: rejected spec mutation '{s}'\n", .{ sc.model, sc.fault });
        }
    }

    fn check(c: Checker, mode: Mode, input: Str) !void {
        const cwd = Dir.cwd();
        const log = if (mode == .replay)
            try cwd.readFileAlloc(c.io, input, c.arena, .limited(16 << 20))
        else blk: {
            const data = try c.capture(input);
            try cwd.createDirPath(c.io, c.output);
            try cwd.writeFile(c.io, .{ .sub_path = c.fmt("{s}/traces.log", .{c.output}), .data = data });
            break :blk data;
        };
        const recording = try trace.parse(c.arena, log);
        if (mode == .record) {
            const dir = try cwd.openDir(c.io, c.models, .{ .iterate = true });
            defer dir.close(c.io);
            var it = dir.iterate();
            while (try it.next(c.io)) |entry| {
                const name = mem.cutSuffix(u8, entry.name, ".qnt") orelse continue;
                if (!recording.contains(name)) {
                    print("No traces recorded for {s}\n", .{name});
                    return error.MissingModel;
                }
            }
            for (cases) |case| {
                if (!recording.contains(case.model)) {
                    print("Unknown model in mutations.cases: {s}\n", .{case.model});
                    return error.UnknownMutationModel;
                }
            }
            for (spec_cases) |sc| {
                if (!recording.contains(sc.model)) {
                    print("Unknown model in mutations.spec_cases: {s}\n", .{sc.model});
                    return error.UnknownMutationModel;
                }
            }
        }
        var count: usize = 0;
        var steps: usize = 0;
        var corrupted: usize = 0;
        for (recording.keys(), recording.values()) |model, scenarios| {
            if (mode == .replay) {
                print("{s}: {d} traces (replay)\n", .{ model, scenarios.count() });
            } else {
                print("{s}: {d} traces, {d} simulations\n", .{ model, scenarios.count(), settings.samples });
            }
            try c.validate(model, scenarios, mode);
            if (mode != .replay) try c.explore(model);
            if (settings.mutate) {
                for (cases) |case| {
                    if (mem.eql(u8, case.model, model)) break;
                } else return error.MissingMutation;
                for (spec_cases) |sc| {
                    if (mem.eql(u8, sc.model, model)) break;
                } else return error.MissingSpecMutation;
                const variants = try trace.corrupt(c.arena, scenarios);
                try c.validate(model, variants, .corrupt);
                corrupted += variants.count();
            }
            count += scenarios.count();
            for (scenarios.values()) |scenario| steps += scenario.items.len;
        }
        if (settings.mutate) try c.checkSpecMutations();
        print("Validated {d} traces ({d} steps) across {d} models.\n", .{ count, steps, recording.count() });
        if (settings.mutate) {
            print("Rejected {d} corrupted traces and {d} spec mutations.\n", .{ corrupted, spec_cases.len });
        }
    }
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (mem.eql(u8, args[1], "patch")) {
        const case = cases[try std.fmt.parseInt(usize, args[2], 10)];
        const cwd = Dir.cwd();
        const source = try cwd.readFileAlloc(init.io, args[3], arena, .limited(16 << 20));
        if (mem.count(u8, source, case.before) != 1) {
            print("{s}: expected exactly one mutation target for {s}\n", .{ case.path, case.fault });
            return error.InvalidMutationTarget;
        }
        const edited = try mem.replaceOwned(u8, arena, source, case.before, case.after);
        return cwd.writeFile(init.io, .{ .sub_path = args[4], .data = edited });
    }
    const c: Checker = .{ .arena = arena, .io = init.io, .quint = args[2], .models = args[3], .output = args[4] };
    if (mem.eql(u8, args[1], "mutation")) {
        const case = cases[try std.fmt.parseInt(usize, args[6], 10)];
        const recording = try trace.parse(arena, try c.capture(args[5]));
        try c.validate(case.model, recording.get(case.model) orelse return error.MissingModel, .mutation);
        print("{s}: rejected mutation '{s}'\n", .{ case.model, case.fault });
    } else {
        try c.check(if (mem.eql(u8, args[1], "replay")) .replay else .record, args[5]);
    }
}
