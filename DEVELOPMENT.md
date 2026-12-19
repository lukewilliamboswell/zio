# Developing ZIO

## Zig and the optional Nix shell

Use Zig 0.17.1 for development and keep changes compatible with Zig 0.17.0.
Run `zig env` to find the standard library source. See `src/os/` for
replacements for APIs removed from `std.posix`, `std.Thread`, `std.fs` and
`std.net`.

Run `nix develop` from the repository root on macOS (Apple Silicon or x86_64)
or on x86_64 or aarch64 Linux. The flake provides Zig 0.17.1 and Quint 0.33.1.
Quint includes the Apalache model checker and its Java runtime.

The regular Zig build and tests run without Nix or Quint.

## Code organization

The blocking API calls the event loop, which uses OS-specific wrappers.

- `src/os/` wraps libc, WinAPI and system calls.
- `src/ev/` implements the event loop and its backends, including epoll, kqueue and io_uring.
- `src/coro/` handles coroutine context switching and stack management.
- `src/runtime.zig` implements the task scheduler and other runtime internals.
- The rest of `src/` implements the higher-level APIs and the `std.Io` vtable.

## Testing

Run `./check.sh` to format the code and run unit tests. Before opening a PR,
run `./check.sh --full` to also build the examples and run the standalone
and stderr smoke tests.

| Command | Purpose |
| --- | --- |
| `./check.sh --filter "test name"` | Run tests matching a name. |
| `./check.sh --target x86_64-windows --wine` | Cross-compile for Windows and run under Wine. |
| `./check.sh --target riscv64-linux --qemu` | Cross-compile for RISC-V Linux and run under QEMU. |
| `./check.sh --debug-cancel` | Report tasks that park after swallowing `error.Canceled` and test that diagnostic. |

If tests hang, run `./check.sh --verbose --no-log-capture --timeout <seconds>`
without piping the output. The runner prints each test name before it starts.
The timeout excludes compilation.

### Model checking and stateful fuzzing

With Zig and Quint on your path, run `zig build models` to record ZIO traces,
validate them against the models and simulate each model. For the full local
check, including bounded verification and mutation testing, run

```sh
zig build models -Dverify -Dmutate
zig build fuzz
```

See [the model guide](models/README.md) for coverage, assumptions, stateful
fuzzing (`model-fuzz`) and instructions for replaying a failure.

## Cancellation

If an operation completes as it gets canceled and you can discard the result
cheaply, return `error.Canceled`. If the result owns resources such as file
descriptors or allocations, call `recancel()` and return the result. The next
cancellation point will report the cancellation.

## LLM usage

You can use LLMs for code changes. Design the solution yourself and be
prepared to explain it. You must understand every line you submit.
We silently close LLM-generated PRs when the author clearly doesn't
understand the code.

## Release process

1. Update docs/changelog.md - change [Unreleased] to [X.Y.Z] with current date
2. Update version in build.zig.zon
3. Update README.md and docs/getting-started.md to reference vX.Y.Z in `zig fetch --save` command
4. Commit files with message "Release vX.Y.Z"
5. Tag the commit with vX.Y.Z
6. Push commit and tags: `git push && git push --tags`
7. Create GitHub release with the changelog section as notes. GitHub renders the changelog's
   wrapped list items badly, so join each item onto a single line:
   ```bash
   awk '/^## \[X.Y.Z\]/{f=1;next} /^## \[/{f=0} f' docs/changelog.md \
     | awk '/^  +[^ ]/ && buf!="" {sub(/^ +/,""); buf=buf" "$0; next} {if(s)print buf; buf=$0; s=1} END{if(s)print buf}' \
     | gh release create vX.Y.Z --title "vX.Y.Z" --notes-file -
   ```
