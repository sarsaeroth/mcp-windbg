# Patches for mcp-windbg

- **Working copy:** `~/Agentic-RE/mcp-windbg` (git submodule)
- **Base commit:** `4f3305094d0b8f947c844d7cc8d7914aa1ad2b1b`
- **Upstream:** https://github.com/sarsaeroth/mcp-windbg

## Applying

```bash
cd ~/mcp-windbg
git checkout 4f3305094d0b8f947c844d7cc8d7914aa1ad2b1b
git am diff/*.patch
```

Verified: applies to a clean checkout at the base commit and reproduces the
working tree exactly (0 differing files), with 22 tests passing.

## Contents

Takes the server from **9 tools to 29**. The original nine could open a dump,
connect to an already-running `cdb -server`, or attach to a kernel target, and
everything else went through `run_cdb_command` as raw text.

| # | Patch | Adds |
|---|---|---|
| 0001 | launch and attach | `open_cdb_launch`, `open_cdb_attach` |
| 0002 | typed breakpoints | `set_breakpoint` (bp/bu/**ba**), `list_breakpoints`, `clear_breakpoint` |
| 0003 | memory and dumping | `read_memory`, `write_memory`, `search_memory`, `disassemble`, `dump_process` |
| 0004 | typed triage | `get_modules`, `get_threads`, `get_stack`, `get_registers`, `list_handles`, `get_peb_teb`, `list_vad`, `analyze_crash` |
| 0005 | live control | `execution_control`, `hide_debugger` |

## The three that closed real holes

- **0001** — there was no way to start a program under the debugger or attach
  to a pid. The most common case, "I have a binary, debug it", required
  standing up a debug server by hand first.
- **0002** — `ba` hardware breakpoints. They do not modify memory, so
  self-checksumming code cannot see them, and they can fire on **read**. That
  catches code which reads an instruction without executing it, such as
  recovering a syscall number from a stub it never calls.
- **0003** — `dump_process`. Nothing could extract an unpacked payload from a
  live process. A packer decrypts in memory and that image never touches disk.

## Testing

`src/mcp_windbg/tests/test_build_debugger_args.py` (new) covers command
construction for every attach mode, all three breakpoint kinds, and the memory
formats. These are pure functions in `debug_session`, so they run anywhere.

The existing suites cannot run off-Windows at all — `conftest.py` imports the
package, which imports `winreg`. That is pre-existing, not introduced here,
but it is why the new tests were written as pure builders.
