// SPDX-License-Identifier: MIT
const std = @import("std");

pub fn add(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    zio: *std.Build.Module,
    zio_options: *std.Build.Step.Options,
) void {
    const traces = b.addExecutable(.{
        .name = "model-traces",
        .root_module = b.createModule(.{
            .root_source_file = b.path("models/traces.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zio", .module = zio }},
        }),
    });
    const trace_step = b.step("model-traces", "Build the Quint trace recorder");
    trace_step.dependOn(&b.addInstallArtifact(traces, .{}).step);

    const fuzzer = b.addExecutable(.{
        .name = "model-fuzz",
        .root_module = b.createModule(.{
            .root_source_file = b.path("models/fuzz.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zio", .module = zio }},
        }),
    });
    const fuzz_build_step = b.step("model-fuzz", "Build the stateful ZIO fuzzer");
    fuzz_build_step.dependOn(&b.addInstallArtifact(fuzzer, .{}).step);

    const fuzz_iters = b.option(usize, "fuzz-iters", "Number of stateful fuzz sessions") orelse 200;
    const fuzz_steps = b.option(usize, "fuzz-steps", "Opcode steps per stateful fuzz session") orelse 48;
    const fuzz_seed = b.option([]const u8, "fuzz-seed", "Seed for stateful fuzzing") orelse "0x210";
    const fuzz_target = b.option([]const u8, "fuzz-target", "Target primitive for stateful fuzzing") orelse "all";
    const fuzz_run = b.addRunArtifact(fuzzer);
    fuzz_run.has_side_effects = true;
    fuzz_run.addArgs(&.{
        "--iters",
        b.fmt("{d}", .{fuzz_iters}),
        "--steps",
        b.fmt("{d}", .{fuzz_steps}),
        "--seed",
        fuzz_seed,
        "--target",
        fuzz_target,
    });
    const fuzz_step = b.step("fuzz", "Run the stateful ZIO fuzzer");
    fuzz_step.dependOn(&fuzz_run.step);

    const models = b.step("models", "Validate ZIO traces and simulate the Quint models");
    const verify = b.option(bool, "verify", "Verify models with Apalache") orelse false;
    const mutate = b.option(bool, "mutate", "Check corrupted traces and isolated ZIO mutations") orelse false;
    const replay = b.option(std.Build.LazyPath, "trace", "Replay a saved model trace instead of recording");
    const samples = b.option(u32, "samples", "Simulation runs per model") orelse 500;
    const steps = b.option(u32, "steps", "Override Apalache verification depth (0 uses per-model defaults)") orelse 0;
    const seed_text = b.option([]const u8, "model-seed", "Seed for Quint simulations") orelse "0x210";
    const seed = std.fmt.parseInt(u64, seed_text, 0) catch {
        models.dependOn(&b.addFail("Invalid Quint seed. Use a decimal or 0x-prefixed integer.").step);
        return;
    };
    if (samples == 0) {
        models.dependOn(&b.addFail("Samples must be positive.").step);
        return;
    }
    if (mutate and replay != null) {
        models.dependOn(&b.addFail("Choose either -Dmutate or -Dtrace.").step);
        return;
    }

    const checker = b.addExecutable(.{
        .name = "check-models",
        .root_module = b.createModule(.{
            .root_source_file = b.path("models/check.zig"),
            .target = b.graph.host,
        }),
    });
    const settings = b.addOptions();
    settings.addOption(bool, "verify", verify);
    settings.addOption(bool, "mutate", mutate);
    settings.addOption(u32, "steps", steps);
    settings.addOption(u32, "samples", samples);
    settings.addOption(u64, "seed", seed);
    checker.root_module.addOptions("settings", settings);

    const parser_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("models/trace.zig"),
            .target = b.graph.host,
        }),
    });
    const quint = b.findProgramLazy(.{ .names = &.{"quint"} });
    const check = b.addRunArtifact(checker);
    check.step.dependOn(&b.addRunArtifact(parser_tests).step);
    check.has_side_effects = true;
    check.addArg(if (replay != null) "replay" else "record");
    check.addFileArg(quint);
    check.addDirectoryArg2(b.path("models"), .{});
    check.addDirectoryArg2(b.graph.path(.install_prefix, "models"), .{});
    if (replay) |log| check.addFileArg(log) else check.addArtifactArg(traces);
    models.dependOn(&check.step);
    if (!mutate) return;

    addMutations(b, optimize, checker, quint, zio_options, &check.step, models);
}

fn addMutations(
    b: *std.Build,
    optimize: std.builtin.OptimizeMode,
    checker: *std.Build.Step.Compile,
    quint: std.Build.LazyPath,
    zio_options: *std.Build.Step.Options,
    baseline: *std.Build.Step,
    models: *std.Build.Step,
) void {
    // Include the src/ prefix in the exclusion below, so e.g. src/fs.zig
    // cannot accidentally exclude src/os/fs.zig as well.
    const original = b.addWriteFiles();
    _ = original.addCopyDirectory(b.path("src"), "src", .{});
    var previous = baseline;
    for (@import("mutations.zig").cases, 0..) |case, index| {
        const id = b.fmt("{d}", .{index});
        const patch = b.addRunArtifact(checker);
        patch.addArgs(&.{ "patch", id });
        patch.addFileArg(b.path(case.path));
        const patched = patch.addOutputFileArg("patched.zig");
        const tree = b.addWriteFiles();
        _ = tree.addCopyDirectory(original.getDirectory(), "", .{ .exclude_extensions = &.{case.path} });
        _ = tree.addCopyFile(patched, case.path);
        const zio = b.createModule(.{
            .root_source_file = tree.getDirectory().path(b, "src/zio.zig"),
            .target = b.graph.host,
            .optimize = optimize,
            .link_libc = true,
        });
        zio.addOptions("zio_build_options", zio_options);
        _ = tree.addCopyFile(b.path(b.fmt("models/{s}.zig", .{case.model})), "probe.zig");
        _ = tree.addCopyFile(b.path("models/recorder.zig"), "recorder.zig");
        const probe = b.addExecutable(.{
            .name = b.fmt("mutant-{s}-{s}", .{ case.model, id }),
            .root_module = b.createModule(.{
                .root_source_file = tree.add("main.zig",
                    \\const std = @import("std");
                    \\const Recorder = @import("recorder.zig").Recorder;
                    \\pub fn main(init: std.process.Init) !void {
                    \\    var rec = try Recorder.init(init);
                    \\    try @import("probe.zig").run(&rec);
                    \\    try rec.flush();
                    \\}
                    \\
                ),
                .target = b.graph.host,
                .optimize = optimize,
                .imports = &.{.{ .name = "zio", .module = zio }},
            }),
        });
        // Bound peak compiler memory and stop at the first surviving mutation.
        probe.step.dependOn(previous);
        const run = b.addRunArtifact(checker);
        run.has_side_effects = true;
        run.setName(b.fmt("Detect mutation: {s}", .{case.fault}));
        run.addArg("mutation");
        run.addFileArg(quint);
        run.addDirectoryArg2(b.path("models"), .{});
        run.addDirectoryArg2(b.tmpPath(), .{});
        run.addArtifactArg(probe);
        run.addArg(id);
        previous = &run.step;
    }
    models.dependOn(previous);
}
