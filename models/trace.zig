// SPDX-License-Identifier: MIT
//! Parse probe logs and turn each scenario into a deterministic Quint test.
//! All allocations belong to the caller's arena. Observations borrow the log.

const std = @import("std");
const Allocator = std.mem.Allocator;
const mem = std.mem;
const Str = []const u8;
const Observation = struct { action: Str, result: Str, snapshot: Str };
const Steps = std.ArrayList(Observation);
pub const Scenarios = std.StringArrayHashMapUnmanaged(Steps);
pub const Recording = std.StringArrayHashMapUnmanaged(Scenarios);

fn isIdentStart(c: u8) bool {
    return std.ascii.isAlphabetic(c) or c == '_';
}

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

fn identifier(s: Str) !Str {
    if (s.len == 0 or !isIdentStart(s[0])) return error.InvalidIdentifier;
    for (s[1..]) |c| if (!isIdentChar(c)) return error.InvalidIdentifier;
    return s;
}

pub fn parse(arena: Allocator, log: Str) !Recording {
    var recording: Recording = .empty;
    var steps: ?*Steps = null;
    var lines = mem.tokenizeAny(u8, log, "\r\n");
    while (lines.next()) |line| {
        var fields = mem.tokenizeScalar(u8, line, ' ');
        const tag = fields.next() orelse return error.InvalidTrace;
        const first = try identifier(fields.next() orelse return error.InvalidTrace);
        const second = try identifier(fields.next() orelse return error.InvalidTrace);
        if (mem.eql(u8, tag, "TRACE")) {
            if (fields.next() != null) return error.InvalidTrace;
            if (steps != null and steps.?.items.len == 0) return error.EmptyScenario;
            const group = try recording.getOrPut(arena, first);
            if (!group.found_existing) group.value_ptr.* = .empty;
            const scenario = try group.value_ptr.getOrPut(arena, second);
            if (scenario.found_existing) return error.DuplicateScenario;
            scenario.value_ptr.* = .empty;
            steps = scenario.value_ptr;
        } else if (mem.eql(u8, tag, "STEP")) {
            const current = steps orelse return error.MissingHeader;
            // Only emit integers, never arbitrary expressions from a saved log.
            var snapshot: std.Io.Writer.Allocating = .init(arena);
            while (fields.next()) |field| {
                const value = try std.fmt.parseInt(i64, field, 10);
                if (snapshot.written().len != 0) try snapshot.writer.writeAll(", ");
                try snapshot.writer.print("{d}", .{value});
            }
            if (snapshot.written().len == 0) return error.MissingSnapshot;
            try current.append(arena, .{ .action = first, .result = second, .snapshot = snapshot.written() });
        } else return error.InvalidTrace;
    }
    if (steps == null or steps.?.items.len == 0) return error.EmptyScenario;
    return recording;
}

fn stripLineComments(arena: Allocator, source: Str) !Str {
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(arena, source.len);
    var i: usize = 0;
    var in_string = false;
    while (i < source.len) {
        const c = source[i];
        if (in_string) {
            try out.append(arena, c);
            if (c == '\\' and i + 1 < source.len) {
                i += 1;
                try out.append(arena, source[i]);
            } else if (c == '"') {
                in_string = false;
            }
            i += 1;
        } else if (c == '"') {
            in_string = true;
            try out.append(arena, c);
            i += 1;
        } else if (c == '/' and i + 1 < source.len and source[i + 1] == '/') {
            i += 2;
            while (i < source.len and source[i] != '\n') i += 1;
        } else {
            try out.append(arena, c);
            i += 1;
        }
    }
    return out.items;
}

fn containsKeyword(clean: Str, keyword: Str) bool {
    var i: usize = 0;
    var in_string = false;
    while (i < clean.len) {
        const c = clean[i];
        if (in_string) {
            if (c == '\\' and i + 1 < clean.len) {
                i += 2;
                continue;
            }
            if (c == '"') in_string = false;
            i += 1;
            continue;
        }
        if (c == '"') {
            in_string = true;
            i += 1;
            continue;
        }
        if (isIdentChar(c)) {
            const start = i;
            while (i < clean.len and isIdentChar(clean[i])) i += 1;
            if (mem.eql(u8, clean[start..i], keyword)) return true;
        } else {
            i += 1;
        }
    }
    return false;
}

fn skipWhitespace(s: Str, start: usize) usize {
    var i = start;
    while (i < s.len and std.ascii.isWhitespace(s[i])) i += 1;
    return i;
}

fn matchWord(s: Str, start: usize, word: Str) ?usize {
    if (start + word.len > s.len) return null;
    if (!mem.eql(u8, s[start .. start + word.len], word)) return null;
    const end = start + word.len;
    if (end < s.len and isIdentChar(s[end])) return null;
    return end;
}

fn findStepBody(clean: Str) !Str {
    var i: usize = 0;
    var in_string = false;
    while (i < clean.len) {
        const c = clean[i];
        if (in_string) {
            if (c == '\\' and i + 1 < clean.len) {
                i += 2;
                continue;
            }
            if (c == '"') in_string = false;
            i += 1;
            continue;
        }
        if (c == '"') {
            in_string = true;
            i += 1;
            continue;
        }
        if (isIdentChar(c)) {
            const start = i;
            while (i < clean.len and isIdentChar(clean[i])) i += 1;
            if (!mem.eql(u8, clean[start..i], "action")) continue;

            var p = skipWhitespace(clean, i);
            p = matchWord(clean, p, "step") orelse continue;
            p = skipWhitespace(clean, p);
            if (p >= clean.len or clean[p] != '=') continue;
            p = skipWhitespace(clean, p + 1);
            p = matchWord(clean, p, "any") orelse continue;
            p = skipWhitespace(clean, p);
            if (p >= clean.len or clean[p] != '{') continue;

            const body_start = p + 1;
            var j = body_start;
            while (j < clean.len) : (j += 1) {
                if (clean[j] == '{') return error.InvalidStep;
                if (clean[j] == '}') return clean[body_start..j];
            }
            return error.MissingStep;
        }
        i += 1;
    }
    return error.MissingStep;
}

// Restrict actions to named alternatives of step. A log must not be able to
// reset the model with init or invoke an arbitrary helper between observations.
pub fn render(arena: Allocator, model: Str, source: Str, scenarios: Scenarios, require_coverage: bool) !Str {
    const clean = try stripLineComments(arena, source);
    if (containsKeyword(clean, "nondet") or containsKeyword(clean, "oneOf")) {
        return error.NondeterministicModel;
    }
    const body = try findStepBody(clean);
    var actions: std.StringArrayHashMapUnmanaged(bool) = .empty;
    var names = mem.tokenizeAny(u8, body, ", \r\n\t");
    while (names.next()) |name| {
        const id = try identifier(name);
        if (mem.eql(u8, id, "init")) return error.InitInStep;
        try actions.put(arena, id, false);
    }
    if (actions.count() == 0) return error.MissingStep;

    var text: std.Io.Writer.Allocating = .init(arena);
    const w = &text.writer;
    try w.print("module observed_{s} {{\n  import {s}.* from \"./{s}\"\n", .{ model, model, model });
    for (scenarios.keys(), scenarios.values()) |name, steps| {
        try w.print("  run trace_{s}Test = init.expect(allInvariants)\n", .{name});
        for (steps.items, 1..) |obs, i| {
            const seen = actions.getPtr(obs.action) orelse {
                std.debug.print("{s}/{s} step {d}: unknown action {s}\n", .{ model, name, i, obs.action });
                return error.UnknownAction;
            };
            seen.* = true;
            try w.print("    .then({s}).expect(result == \"{s}\" and snapshot == [{s}] and allInvariants)\n", .{
                obs.action, obs.result, obs.snapshot,
            });
        }
    }
    if (require_coverage) {
        for (actions.keys(), actions.values()) |action, seen| {
            if (!seen) {
                std.debug.print("{s}: no observations for {s}\n", .{ model, action });
                return error.UnobservedAction;
            }
        }
    }
    try w.writeAll("}\n");
    return text.written();
}

fn findAlternative(scenarios: Scenarios, current: Str, comptime is_result: bool) !Str {
    for (scenarios.values()) |t| {
        for (t.items) |obs| {
            const other = if (is_result) obs.result else obs.snapshot;
            if (!mem.eql(u8, current, other)) return other;
        }
    }
    return error.NoAlternativeObservation;
}

fn perturbFirstSnapshotElem(arena: Allocator, snapshot: Str) !Str {
    if (mem.cut(u8, snapshot, ", ")) |parts| {
        const first = try std.fmt.parseInt(i64, parts[0], 10);
        return std.fmt.allocPrint(arena, "{d}, {s}", .{ try std.math.add(i64, first, 1), parts[1] });
    }
    const only = try std.fmt.parseInt(i64, snapshot, 10);
    return std.fmt.allocPrint(arena, "{d}", .{try std.math.add(i64, only, 1)});
}

// Preserve the action history and perturb observations at multiple points to
// confirm Quint catches result, snapshot, mid-trace and single-element drift.
pub fn corrupt(arena: Allocator, scenarios: Scenarios) !Scenarios {
    const original = scenarios.values()[0].items;
    const last_idx = original.len - 1;
    var variants: Scenarios = .empty;

    {
        var steps: Steps = .empty;
        try steps.appendSlice(arena, original);
        steps.items[last_idx].result = try findAlternative(scenarios, steps.items[last_idx].result, true);
        try variants.put(arena, "wrong_result_last", steps);
    }
    {
        var steps: Steps = .empty;
        try steps.appendSlice(arena, original);
        steps.items[last_idx].snapshot = try findAlternative(scenarios, steps.items[last_idx].snapshot, false);
        try variants.put(arena, "wrong_snapshot_last", steps);
    }
    if (original.len >= 2) {
        const mid_idx = original.len / 2 - 1;
        var steps: Steps = .empty;
        try steps.appendSlice(arena, original);
        steps.items[mid_idx].result = try findAlternative(scenarios, steps.items[mid_idx].result, true);
        try variants.put(arena, "wrong_result_mid", steps);
    }
    {
        var steps: Steps = .empty;
        try steps.appendSlice(arena, original);
        steps.items[last_idx].snapshot = try perturbFirstSnapshotElem(arena, steps.items[last_idx].snapshot);
        try variants.put(arena, "wrong_snapshot_elem", steps);
    }
    return variants;
}

test "reject malformed logs before generating Quint" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const a = pool.allocator();
    try std.testing.expectError(error.EmptyScenario, parse(a, "TRACE m empty"));
    try std.testing.expectError(error.MissingHeader, parse(a, "STEP take Closed 1"));
    try std.testing.expectError(error.DuplicateScenario, parse(a, "TRACE m s\nSTEP take Closed 1\nTRACE m s"));
    try std.testing.expectError(error.InvalidIdentifier, parse(a, "TRACE m s\nSTEP init.then(foo) Ok 1"));
    try std.testing.expectError(error.InvalidCharacter, parse(a, "TRACE m s\nSTEP take Ok 1]"));
    try std.testing.expectError(error.InvalidIdentifier, parse(a, "TRACE 1m s\nSTEP take Ok 1"));
    try std.testing.expectError(error.InvalidIdentifier, parse(a, "TRACE m 2s\nSTEP take Ok 1"));
    try std.testing.expectError(error.InvalidIdentifier, parse(a, "TRACE m s\nSTEP 3take Ok 1"));
    try std.testing.expectError(error.InvalidIdentifier, parse(a, "TRACE m s\nSTEP take 4Ok 1"));
}

test "render strips comments, handles multiline step, and enforces safety checks" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const a = pool.allocator();
    const log = try parse(a, "TRACE m s\nSTEP send Sent 0 1\nSTEP take Received 1 0");
    const traces = log.get("m").?;

    // Commented-out fake step and commented nondet/oneOf must be ignored;
    // multiline step with inline comments must parse cleanly.
    const commented =
        \\// action step = any { bogus }
        \\// nondet x = oneOf(Set(1, 2))
        \\val nondetFlag = false
        \\val my_oneOf = 1
        \\action
        \\  step
        \\  =
        \\  any
        \\  {
        \\    // first action
        \\    send,
        \\    take, // second action
        \\  }
    ;
    const text = try render(a, "m", commented, traces, true);
    try std.testing.expect(mem.find(u8, text, "then(send).expect(result == \"Sent\" and snapshot == [0, 1]") != null);
    try std.testing.expect(mem.find(u8, text, "then(take).expect(result == \"Received\" and snapshot == [1, 0]") != null);

    // Reject nested braces in step body.
    try std.testing.expectError(
        error.InvalidStep,
        render(a, "m", "action step = any { send, { take } }", traces, false),
    );
    // Reject init listed inside step.
    try std.testing.expectError(
        error.InitInStep,
        render(a, "m", "action step = any { init, send, take }", traces, false),
    );
    // Reject nondeterministic models using nondet or oneOf.
    try std.testing.expectError(
        error.NondeterministicModel,
        render(a, "m", "action send = { nondet x = Set(1, 2).oneOf()\n true }\naction step = any { send, take }", traces, false),
    );
    try std.testing.expectError(
        error.NondeterministicModel,
        render(a, "m", "action send = oneOf(Set(1, 2))\naction step = any { send, take }", traces, false),
    );
}

test "trace mutations keep the original log and cover all four corruption modes" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const a = pool.allocator();
    const log = try parse(a, "TRACE m s\nSTEP send Sent 0 1\nSTEP take Received 1 0\nSTEP send Full 2 0");
    const traces = log.get("m").?;
    const variants = try corrupt(a, traces);
    try std.testing.expectEqual(@as(usize, 4), variants.count());
    const model = "action step = any { send, take }";
    const text = try render(a, "m", model, variants, true);

    try std.testing.expect(mem.find(u8, text, "run trace_wrong_result_lastTest") != null);
    try std.testing.expect(mem.find(u8, text, "run trace_wrong_snapshot_lastTest") != null);
    try std.testing.expect(mem.find(u8, text, "run trace_wrong_result_midTest") != null);
    try std.testing.expect(mem.find(u8, text, "run trace_wrong_snapshot_elemTest") != null);

    // wrong_result_last: final step result changed from Full to Sent.
    try std.testing.expectEqualStrings("Sent", variants.get("wrong_result_last").?.items[2].result);
    try std.testing.expectEqualStrings("2, 0", variants.get("wrong_result_last").?.items[2].snapshot);
    // wrong_snapshot_last: final step snapshot changed from "2, 0" to "0, 1".
    try std.testing.expectEqualStrings("Full", variants.get("wrong_snapshot_last").?.items[2].result);
    try std.testing.expectEqualStrings("0, 1", variants.get("wrong_snapshot_last").?.items[2].snapshot);
    // wrong_result_mid: step (3 / 2 - 1 = 0) result changed from Sent to Received.
    try std.testing.expectEqualStrings("Received", variants.get("wrong_result_mid").?.items[0].result);
    try std.testing.expectEqualStrings("Full", variants.get("wrong_result_mid").?.items[2].result);
    // wrong_snapshot_elem: first integer of final snapshot perturbed by +1 ("2, 0" -> "3, 0").
    try std.testing.expectEqualStrings("3, 0", variants.get("wrong_snapshot_elem").?.items[2].snapshot);

    // Single-element snapshot perturbation ("0" -> "1").
    try std.testing.expectEqualStrings("1", try perturbFirstSnapshotElem(a, "0"));

    // Original recording remains untouched.
    try std.testing.expectEqualStrings("Sent", traces.values()[0].items[0].result);
    try std.testing.expectEqualStrings("Full", traces.values()[0].items[2].result);
    try std.testing.expectEqualStrings("2, 0", traces.values()[0].items[2].snapshot);
}
