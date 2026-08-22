import os
import traceback
import glob
import winreg
import asyncio
import logging
import threading
import uuid
from typing import Dict, Optional
from contextlib import asynccontextmanager

from .cdb_session import CDBSession
from .debug_session import (
    build_breakpoint_command,
    build_read_memory_command,
    build_search_memory_command,
)
from .kd_session import KDSession
from .filter_script import FilterScript, load_filter_script
from .prompts import load_prompt

from mcp.shared.exceptions import McpError
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.types import (
    ErrorData,
    TextContent,
    Tool,
    Prompt,
    PromptArgument,
    PromptMessage,
    GetPromptResult,
    INVALID_PARAMS,
    INTERNAL_ERROR,
)
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

# --- Per-tool-call timeout defaults (seconds) --------------------------------
# A tool's effective timeout is: the call's `timeout_seconds` if given, else the
# larger of the tool default below and the server-wide `--timeout` floor. These
# defaults reflect how long each operation realistically takes:
#   - a dump's !analyze -v can run for a while,
#   - a KDNET memory read can be slow, especially on a flaky link.
CDB_DUMP_OPEN_TIMEOUT = 180
CDB_REMOTE_OPEN_TIMEOUT = 60
CDB_LAUNCH_TIMEOUT = 90
CDB_ATTACH_TIMEOUT = 60
KD_OPEN_TIMEOUT = 60
CDB_COMMAND_TIMEOUT = 60
KD_COMMAND_TIMEOUT = 120


# Debugger output is unbounded. 'lm v' on a large process, 'u' over a big
# range, or !analyze -v on a complex dump can each emit megabytes, and a caller
# working within a context window cannot use that. Output is truncated with a
# marker rather than cut silently, so a short answer is never mistaken for the
# whole story.
MAX_TOOL_OUTPUT = int(os.environ.get("MCP_WINDBG_MAX_OUTPUT", "200000"))


def _cap(text: str) -> str:
    """Truncate long output, keeping both ends and saying what was dropped."""
    if len(text) <= MAX_TOOL_OUTPUT:
        return text
    half = MAX_TOOL_OUTPUT // 2
    dropped = len(text) - MAX_TOOL_OUTPUT
    return (text[:half]
            + f"\n\n... [{dropped} characters omitted. Raise MCP_WINDBG_MAX_OUTPUT, "
              f"or narrow the command - a range on 'u', a module on 'lm', a pid.] ...\n\n"
            + text[-half:])


def _effective_timeout(per_call: Optional[int], tool_default: int, server_timeout: int) -> int:
    """Resolve a call's timeout: explicit override, else max(default, floor)."""
    if per_call and per_call > 0:
        return per_call
    return max(tool_default, server_timeout)


# --- Session registry --------------------------------------------------------
# Every open_* tool creates a session and returns an opaque session_id; every
# other tool addresses a session by that id. A record tracks the live session
# object, its kind ("cdb" or "kd"), and a human label for messages.
_sessions: Dict[str, dict] = {}


def _new_session_id(kind: str) -> str:
    return f"{kind}-{uuid.uuid4().hex[:8]}"


def _register_session(session, kind: str, label: str) -> str:
    session_id = _new_session_id(kind)
    # A debugger session is a single stdin/stdout pipe driven by a marker
    # protocol. Two commands interleaved on it produce garbled or misattributed
    # output, so each session gets a lock; commands to the SAME session
    # serialise, commands to different sessions do not.
    _sessions[session_id] = {"session": session, "kind": kind, "label": label,
                             "lock": threading.Lock()}
    return session_id


# Tools that must reach a session even while it is busy. Everything else
# serialises on the session lock.
LOCK_EXEMPT = {"send_ctrl_break", "close_cdb_session", "close_kd_session"}


def _session_lock(session_id: str):
    """The lock guarding one session's pipe, or None for an unknown id."""
    record = _sessions.get(session_id)
    return record["lock"] if record else None


def _require_session(session_id: str, kind: str):
    """Return the session for ``session_id``, or raise a helpful McpError.

    Enforces that the session is of the expected kind so ``run_cdb_command`` on a
    kernel session (or vice versa) fails clearly instead of misbehaving.
    """
    record = _sessions.get(session_id)
    if record is None:
        raise McpError(ErrorData(
            code=INVALID_PARAMS,
            message=(
                f"Unknown session_id {session_id!r}. Open a session first - the "
                f"open_* tools return a session_id to use here."
            ),
        ))
    if record["kind"] != kind:
        actual = record["kind"]
        raise McpError(ErrorData(
            code=INVALID_PARAMS,
            message=(
                f"session_id {session_id!r} is a {actual} session, not {kind}. "
                f"Use run_{actual}_command / close_{actual}_session for it."
            ),
        ))
    return record["session"]


def _close_session(session_id: str, kind: str) -> bool:
    """Shut down and forget a session; returns False if id/kind did not match."""
    record = _sessions.get(session_id)
    if record is None or record["kind"] != kind:
        return False
    try:
        record["session"].shutdown()
    except Exception:
        pass
    finally:
        _sessions.pop(session_id, None)
    return True


def get_local_dumps_path() -> Optional[str]:
    """Get the local dumps path from the Windows registry."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps"
        ) as key:
            dump_folder, _ = winreg.QueryValueEx(key, "DumpFolder")
            if os.path.exists(dump_folder) and os.path.isdir(dump_folder):
                return dump_folder
    except (OSError, WindowsError):
        # Registry key might not exist or other issues
        pass

    # Default Windows dump location
    default_path = os.path.join(os.environ.get("LOCALAPPDATA", ""), "CrashDumps")
    if os.path.exists(default_path) and os.path.isdir(default_path):
        return default_path

    return None


# --- Tool parameter models ---------------------------------------------------

class ListDumps(BaseModel):
    """Parameters for listing crash dumps in a directory."""
    directory_path: Optional[str] = Field(
        default=None,
        description="Directory to search for dump files. Defaults to the configured dump path from the registry."
    )
    recursive: bool = Field(default=False, description="Search subdirectories recursively.")


class OpenCdbDump(BaseModel):
    """Parameters for opening a crash dump (user mode, cdb.exe)."""
    dump_path: str = Field(description="Path to the Windows crash dump file")
    symbols_path: Optional[str] = Field(default=None, description="Additional symbol search path for PDB resolution.")
    include_stack_trace: bool = Field(default=False, description="Include a stack trace (kb) in the initial analysis.")
    include_modules: bool = Field(default=False, description="Include loaded modules (lm) in the initial analysis.")
    include_threads: bool = Field(default=False, description="Include threads (~) in the initial analysis.")
    timeout_seconds: Optional[int] = Field(default=None, description="Override the timeout (seconds) for opening/analyzing this dump.")


class OpenCdbRemote(BaseModel):
    """Parameters for attaching to a user-mode remote debug server (-remote)."""
    connection_string: str = Field(description="Remote debug-server string, e.g. 'tcp:Port=5005,Server=192.168.0.100'")
    symbols_path: Optional[str] = Field(default=None, description="Additional symbol search path for PDB resolution.")
    include_stack_trace: bool = Field(default=False, description="Include a stack trace (kb) in the initial output.")
    include_modules: bool = Field(default=False, description="Include loaded modules (lm) in the initial output.")
    include_threads: bool = Field(default=False, description="Include threads (~) in the initial output.")
    timeout_seconds: Optional[int] = Field(default=None, description="Override the connect timeout (seconds).")


class OpenCdbLaunch(BaseModel):
    target_path: str = Field(description="Full path to the executable to start under the debugger.")
    target_args: Optional[list[str]] = Field(
        default=None, description="Arguments passed to the target, not to the debugger.")
    initial_break: bool = Field(
        default=True,
        description=(
            "Stop at the initial breakpoint before any of the target's own code "
            "runs. Keep this True to set breakpoints on a sample before it "
            "executes; set False to let it run immediately."))
    follow_children: bool = Field(
        default=True,
        description=(
            "Debug child processes too (-o). Needed for launchers and droppers, "
            "which do their real work in a child."))
    symbols_path: Optional[str] = Field(default=None, description="Extra symbol search path.")
    timeout_seconds: Optional[int] = Field(default=None, description="Override the tool timeout.")


class OpenCdbAttach(BaseModel):
    pid: int = Field(description="Process id to attach to.")
    noninvasive: bool = Field(
        default=False,
        description=(
            "Attach without suspending or controlling the target (-pv). Use when "
            "the process must keep running and its timing must not change; the "
            "session is then read-only."))
    follow_children: bool = Field(default=True, description="Debug child processes too (-o).")
    symbols_path: Optional[str] = Field(default=None, description="Extra symbol search path.")
    timeout_seconds: Optional[int] = Field(default=None, description="Override the tool timeout.")


class SetBreakpoint(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    location: str = Field(
        description=(
            "Where to break: a symbol (kernel32!CreateFileW), a module-qualified "
            "offset (evil+0x1234), or an address (0x401000)."))
    kind: str = Field(
        default="software",
        description=(
            "software  - bp, an int3 patched into the instruction stream. Cheap and "
            "unlimited, but it MODIFIES memory, so code that checksums itself will "
            "notice.\n"
            "deferred  - bu, resolved when the module loads. Use when the target "
            "has not loaded the module yet, e.g. a payload mapped later.\n"
            "hardware  - ba, a debug-register breakpoint. Limited to 4, but does not "
            "modify memory and can fire on READ or WRITE as well as execute."))
    access: str = Field(
        default="execute",
        description=(
            "For hardware breakpoints only: execute, read, write, or io.\n"
            "'read' is the one that catches code which READS an instruction without "
            "running it - how syscall-number harvesting reads a stub it never calls."))
    size: int = Field(
        default=1, description="For hardware breakpoints: watched size in bytes (1, 2, 4 or 8).")
    condition: Optional[str] = Field(
        default=None,
        description=(
            "Optional expression; execution stops only when it is true, e.g. "
            "'poi(esp+4) == 0x10'. Everything else is resumed automatically."))
    one_shot: bool = Field(default=False, description="Remove the breakpoint after it fires once.")
    timeout_seconds: Optional[int] = Field(default=None)


class ListBreakpoints(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    timeout_seconds: Optional[int] = Field(default=None)


class ClearBreakpoint(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    breakpoint_id: str = Field(
        default="*",
        description="Breakpoint number from list_breakpoints, or '*' for all of them.")
    enable: Optional[bool] = Field(
        default=None,
        description=(
            "Instead of clearing, disable (False) or enable (True) the breakpoint, "
            "keeping it in the list."))
    timeout_seconds: Optional[int] = Field(default=None)


class ReadMemory(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    address: str = Field(description="Address or expression, e.g. 0x401000, @rsp, evil+0x20.")
    count: int = Field(default=32, description="How many units to show.")
    format: str = Field(
        default="bytes",
        description=(
            "bytes | words | dwords | qwords | ascii | unicode | pointers.\n"
            "'pointers' (dps) resolves each pointer-sized value to a symbol, which "
            "turns a raw stack or vtable into something readable in one step."))
    timeout_seconds: Optional[int] = Field(default=None)


class WriteMemory(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    address: str = Field(description="Address to write to.")
    hex_bytes: str = Field(description="Bytes as hex, e.g. '90 90 90' or '909090'.")
    timeout_seconds: Optional[int] = Field(default=None)


class SearchMemory(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    pattern: str = Field(description="Bytes as hex ('48 8B 05'), or a string when pattern_type is ascii/unicode.")
    pattern_type: str = Field(
        default="bytes",
        description=(
            "bytes | ascii | unicode | dwords. Search the unicode form for API and "
            "path strings - most Windows strings are UTF-16, so an ascii search "
            "misses them."))
    start: str = Field(default="0", description="Start address.")
    length: str = Field(default="?", description="Range length; '?' searches all committed memory.")
    timeout_seconds: Optional[int] = Field(default=None)


class Disassemble(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    address: str = Field(default="@$ip", description="Address, symbol, or @$ip for the current instruction.")
    count: int = Field(default=16, description="Instruction count. Ignored when whole_function is set.")
    whole_function: bool = Field(
        default=False, description="Disassemble the entire containing function (uf) instead of a count.")
    timeout_seconds: Optional[int] = Field(default=None)


class DumpProcess(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    output_path: str = Field(description="Where to write the dump, in the GUEST filesystem.")
    full: bool = Field(
        default=True,
        description=(
            "Full dump (/ma) including all memory. This is what captures an unpacked "
            "or injected payload; a mini dump will not contain it."))
    timeout_seconds: Optional[int] = Field(default=None)


class TriageQuery(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    filter: Optional[str] = Field(
        default=None,
        description=(
            "Optional argument for the underlying command, e.g. a module name for "
            "get_modules, or a process address for list_vad."))
    verbose: bool = Field(default=False, description="Ask the command for its detailed form.")
    timeout_seconds: Optional[int] = Field(default=None)


class ExecutionControl(BaseModel):
    session_id: str = Field(description="Session id from an open_* tool.")
    action: str = Field(
        description=(
            "go        - resume until a breakpoint or exception\n"
            "step_into - one instruction, entering calls (t)\n"
            "step_over - one instruction, stepping over calls (p)\n"
            "step_out  - run until the current function returns (gu)\n"
            "run_to    - resume until 'target' is reached, without a permanent breakpoint"))
    target: Optional[str] = Field(
        default=None, description="Address or symbol; required for run_to.")
    count: int = Field(default=1, description="Repeat count for step_into / step_over.")
    timeout_seconds: Optional[int] = Field(default=None)


class HideDebugger(BaseModel):
    session_id: str = Field(description="Session id from a live session.")
    checks: Optional[list[str]] = Field(
        default=None,
        description=(
            "Which flags to clear; all of them when omitted.\n"
            "being_debugged  - PEB.BeingDebugged, what IsDebuggerPresent reads\n"
            "nt_global_flag  - PEB.NtGlobalFlag, set to 0x70 when a debugger created the process\n"
            "heap_flags      - the heap Flags/ForceFlags a debugger perturbs"))
    verify_only: bool = Field(
        default=False, description="Report the current values without changing them.")
    timeout_seconds: Optional[int] = Field(default=None)


class OpenKdSession(BaseModel):
    """Parameters for attaching to a kernel target (-k, kd.exe)."""
    connection_string: str = Field(description="Kernel connection string: KDNET 'net:port=50000,key=1.2.3.4', named pipe 'com:pipe,port=\\\\.\\pipe\\com_1,baud=115200', or serial 'com:port=COM1,baud=115200'.")
    symbols_path: Optional[str] = Field(default=None, description="Additional symbol search path for PDB resolution.")
    include_stack_trace: bool = Field(default=False, description="Include a stack trace (kb) in the initial output.")
    include_modules: bool = Field(default=False, description="Include loaded modules (lm) in the initial output.")
    include_threads: bool = Field(default=False, description="Include threads (~) in the initial output.")
    timeout_seconds: Optional[int] = Field(default=None, description="Override the connect/break-in timeout (seconds).")


class RunCdbCommand(BaseModel):
    """Parameters for running a command on a user-mode (cdb) session."""
    session_id: str = Field(description="A cdb session_id returned by open_cdb_dump or open_cdb_remote.")
    command: str = Field(description="WinDbg/CDB command to execute (e.g. 'kb', 'lm', '!analyze -v').")
    timeout_seconds: Optional[int] = Field(default=None, description="Override the command timeout (seconds).")


class RunKdCommand(BaseModel):
    """Parameters for running a command on a kernel (kd) session."""
    session_id: str = Field(description="A kd session_id returned by open_kd_session.")
    command: str = Field(description="Kernel debugger command to execute (e.g. '!process 0 0', 'vertarget', '!analyze -v').")
    timeout_seconds: Optional[int] = Field(default=None, description="Override the command timeout (seconds).")


class CloseCdbSession(BaseModel):
    """Parameters for closing a user-mode (cdb) session."""
    session_id: str = Field(description="The cdb session_id to close.")


class CloseKdSession(BaseModel):
    """Parameters for closing a kernel (kd) session."""
    session_id: str = Field(description="The kd session_id to close.")
    resume: bool = Field(default=True, description="Resume the target machine on close (send 'g' so it runs again). Set false to intentionally leave it halted at the break - note that freezes the whole machine until a debugger resumes it.")


class SendCtrlBreak(BaseModel):
    """Parameters for breaking into a running session."""
    session_id: str = Field(description="A live session_id (cdb remote or kd) to break into.")


def _combine_symbols(per_call: Optional[str], server_default: Optional[str]) -> Optional[str]:
    """Combine per-call and server-default symbol paths."""
    if per_call and server_default:
        return f"{per_call};{server_default}"
    return per_call or server_default


def _optional_sections(session, args, timeout: int) -> list[str]:
    """Render the include_* sections shared by the open_* tools."""
    sections = []
    if args.include_stack_trace:
        stack = session.send_command("kb", timeout=timeout)
        sections.append("### Stack Trace\n```\n" + "\n".join(stack) + "\n```\n\n")
    if args.include_modules:
        modules = session.send_command("lm", timeout=timeout)
        sections.append("### Loaded Modules\n```\n" + "\n".join(modules) + "\n```\n\n")
    if args.include_threads:
        threads = session.send_command("~", timeout=timeout)
        sections.append("### Threads\n```\n" + "\n".join(threads) + "\n```\n\n")
    return sections


async def serve(
    cdb_path: Optional[str] = None,
    kd_path: Optional[str] = None,
    symbols_path: Optional[str] = None,
    filter_script: Optional[str] = None,
    timeout: int = 60,
    verbose: bool = False,
    auto_dump_dir_symbols: bool = True,
) -> None:
    """Run the WinDbg MCP server with stdio transport."""
    content_filter = load_filter_script(filter_script) if filter_script else None
    server = _create_server(cdb_path, kd_path, symbols_path, timeout, verbose, content_filter, "stdio", auto_dump_dir_symbols)

    options = server.create_initialization_options()
    async with stdio_server() as (read_stream, write_stream):
        # raise_exceptions=False (the SDK default) keeps the server alive on a
        # malformed stdin line: the transport forwards the parse error and the
        # message loop logs it instead of crashing the process. See issue #45.
        await server.run(read_stream, write_stream, options)


async def serve_http(  # pragma: no cover - HTTP transport cannot flush coverage on Windows teardown (verified e2e in http_transport.yaml)
    host: str = "127.0.0.1",
    port: int = 8000,
    cdb_path: Optional[str] = None,
    kd_path: Optional[str] = None,
    symbols_path: Optional[str] = None,
    filter_script: Optional[str] = None,
    timeout: int = 60,
    verbose: bool = False,
    auto_dump_dir_symbols: bool = True,
) -> None:
    """Run the WinDbg MCP server with Streamable HTTP transport."""
    from starlette.applications import Starlette
    from starlette.routing import Mount
    from starlette.types import Receive, Scope, Send
    import uvicorn

    content_filter = load_filter_script(filter_script) if filter_script else None
    server = _create_server(cdb_path, kd_path, symbols_path, timeout, verbose, content_filter, "streamable-http", auto_dump_dir_symbols)

    # Create the session manager
    session_manager = StreamableHTTPSessionManager(
        app=server,
        json_response=True,
    )

    # ASGI handler for streamable HTTP connections
    async def handle_streamable_http(scope: Scope, receive: Receive, send: Send) -> None:
        await session_manager.handle_request(scope, receive, send)

    @asynccontextmanager
    async def lifespan(app: Starlette):
        async with session_manager.run():
            yield

    app = Starlette(
        debug=verbose,
        routes=[
            Mount("/mcp", app=handle_streamable_http),
        ],
        lifespan=lifespan,
    )

    logger.info(f"Starting MCP WinDbg server with streamable-http transport on {host}:{port}")
    print(f"MCP WinDbg server running on http://{host}:{port}")
    print(f"  MCP endpoint: http://{host}:{port}/mcp")

    config = uvicorn.Config(app, host=host, port=port, log_level="info" if verbose else "warning")
    server_instance = uvicorn.Server(config)
    await server_instance.serve()


def _create_server(
    cdb_path: Optional[str] = None,
    kd_path: Optional[str] = None,
    symbols_path: Optional[str] = None,
    timeout: int = 60,
    verbose: bool = False,
    content_filter: Optional[FilterScript] = None,
    transport: str = "stdio",
    auto_dump_dir_symbols: bool = True,
) -> Server:
    """Create and configure the MCP server with all tools and prompts."""
    server = Server("mcp-windbg")

    def filter_tool_arguments(tool_name: str, arguments: dict | None, call_id: str) -> dict:
        if arguments is None:
            arguments = {}
        if content_filter is None:
            return arguments
        return content_filter.process_input(tool_name, arguments, transport, call_id) or {}

    def filter_tool_content(tool_name: str, content: list[TextContent], call_id: str) -> list[TextContent]:
        if content_filter is not None:
            content = content_filter.process_output(tool_name, content, transport, call_id)
        # Capped last, so the limit applies to whatever the filter produced -
        # a filter can rewrite text and is not required to shrink it.
        for item in content:
            if isinstance(item, TextContent) and isinstance(item.text, str):
                item.text = _cap(item.text)
        return content

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return [
            Tool(
                name="list_dumps",
                description="""
                List Windows crash dump files in a directory.
                Helps discover dumps to analyze with open_cdb_dump.
                """,
                inputSchema=ListDumps.model_json_schema(),
            ),
            Tool(
                name="open_cdb_dump",
                description="""
                Open and triage a Windows crash dump with cdb.exe (user mode).
                Runs .lastevent and !analyze -v (optionally kb/lm/~) and returns a session_id.
                Use that session_id with run_cdb_command and close_cdb_session.
                """,
                inputSchema=OpenCdbDump.model_json_schema(),
            ),
            Tool(
                name="open_cdb_remote",
                description="""
                Attach to a user-mode remote debug server (-remote) with cdb.exe, e.g. one started
                with 'cdb -server tcp:port=5005 <program>'. Returns a session_id for run_cdb_command
                / send_ctrl_break / close_cdb_session. For kernel targets use open_kd_session instead.
                """,
                inputSchema=OpenCdbRemote.model_json_schema(),
            ),
            Tool(
                name="open_cdb_launch",
                description="""
                Start a program under the debugger and stop before it runs any of its own code.
                This is how you debug a sample you have on disk: previously the only live option
                was connecting to a 'cdb -server' someone had already started by hand.
                Child processes are followed by default (-o), which launchers and droppers need.
                Returns a session_id for the breakpoint, memory, execution and triage tools.
                """,
                inputSchema=OpenCdbLaunch.model_json_schema(),
            ),
            Tool(
                name="open_cdb_attach",
                description="""
                Attach the debugger to an already-running process by pid. Use for a process that
                is already live, or one spawned by something else you are watching.
                Set noninvasive to inspect without suspending or controlling it, when the target's
                timing must not change. Returns a session_id.
                """,
                inputSchema=OpenCdbAttach.model_json_schema(),
            ),
            Tool(
                name="set_breakpoint",
                description="""
                Set a breakpoint on a live session. Software (bp), deferred (bu, resolves when the
                module loads) or hardware (ba). Hardware breakpoints can fire on READ or WRITE as
                well as execute, and unlike software breakpoints they do not modify memory, so
                self-checksumming code cannot see them.
                """,
                inputSchema=SetBreakpoint.model_json_schema(),
            ),
            Tool(
                name="list_breakpoints",
                description="List the breakpoints on a session, with their ids, addresses and state.",
                inputSchema=ListBreakpoints.model_json_schema(),
            ),
            Tool(
                name="clear_breakpoint",
                description="""
                Remove a breakpoint by id, or all of them with '*'. Pass enable=false to disable
                one without losing it, or enable=true to switch it back on.
                """,
                inputSchema=ClearBreakpoint.model_json_schema(),
            ),
            Tool(
                name="read_memory",
                description="""
                Read guest memory in a chosen format. 'pointers' resolves each pointer-sized value
                to a symbol, which makes a raw stack or vtable readable in one step.
                """,
                inputSchema=ReadMemory.model_json_schema(),
            ),
            Tool(
                name="write_memory",
                description="""
                Write bytes to guest memory. Used to patch a check out of the way, NOP a call, or
                clear a flag the target reads.
                """,
                inputSchema=WriteMemory.model_json_schema(),
            ),
            Tool(
                name="search_memory",
                description="""
                Search memory for a byte pattern or string. Search the unicode form for API and
                path strings: most Windows strings are UTF-16, so an ascii search silently misses
                them.
                """,
                inputSchema=SearchMemory.model_json_schema(),
            ),
            Tool(
                name="disassemble",
                description="Disassemble at an address or symbol, or the whole containing function.",
                inputSchema=Disassemble.model_json_schema(),
            ),
            Tool(
                name="dump_process",
                description="""
                Write a dump of the debugged process to a file in the guest. With full=true (/ma)
                the dump contains all memory, which is what captures an unpacked or injected
                payload - the decrypted image only exists in memory, so this is how it reaches
                disk for static analysis.
                """,
                inputSchema=DumpProcess.model_json_schema(),
            ),
            Tool(
                name="get_modules",
                description="Loaded modules with base addresses and paths (lm). Pass a name in 'filter' to narrow it.",
                inputSchema=TriageQuery.model_json_schema(),
            ),
            Tool(
                name="get_threads",
                description="Threads in the target, with the current one marked (~).",
                inputSchema=TriageQuery.model_json_schema(),
            ),
            Tool(
                name="get_stack",
                description="""
                Call stack for the current thread (k). Verbose adds arguments and frame pointers (kb).
                Pass '*' in filter for every thread's stack (~*k), which is how you find the thread
                doing the work when the current one is idle.
                """,
                inputSchema=TriageQuery.model_json_schema(),
            ),
            Tool(
                name="get_registers",
                description="CPU registers (r). Verbose includes the segment and floating point sets.",
                inputSchema=TriageQuery.model_json_schema(),
            ),
            Tool(
                name="list_handles",
                description="""
                Open handles (!handle). The named objects a sample holds - mutexes, files, registry
                keys, sections - are among the most durable host IOCs it produces.
                """,
                inputSchema=TriageQuery.model_json_schema(),
            ),
            Tool(
                name="get_peb_teb",
                description="""
                Process and thread environment blocks (!peb / !teb). Shows the command line, image
                path, loaded module lists and the debugger-visible flags.
                """,
                inputSchema=TriageQuery.model_json_schema(),
            ),
            Tool(
                name="list_vad",
                description="""
                Virtual address descriptors (!vad). Private, committed, executable regions with no
                backing file are where injected and freshly unpacked code lives.
                """,
                inputSchema=TriageQuery.model_json_schema(),
            ),
            Tool(
                name="analyze_crash",
                description="Run !analyze -v on the current state. Works on a live session, not only a dump.",
                inputSchema=TriageQuery.model_json_schema(),
            ),
            Tool(
                name="execution_control",
                description="""
                Drive a live target: go, step into, step over, step out, or run to an address.
                send_ctrl_break can already interrupt a running target, but until now nothing
                could resume or single-step it afterwards, so a broken-into session was stuck.

                Returns the new instruction pointer and the surrounding disassembly, so each step
                shows where the target actually ended up.
                """,
                inputSchema=ExecutionControl.model_json_schema(),
            ),
            Tool(
                name="hide_debugger",
                description="""
                Clear the process flags that give the debugger away: PEB.BeingDebugged,
                PEB.NtGlobalFlag and the heap flags.

                These are one-shot memory writes, not API hooks, which is why they still work
                against code that issues syscalls directly and bypasses ntdll hooking entirely.

                What this does NOT defeat: NtQueryInformationProcess(ProcessDebugPort) and
                friends ask the kernel, which answers truthfully because a debug port really is
                attached. No user-mode patching hides that; only debugging from outside the guest
                does. Use verify_only first to see what the target would currently observe.
                """,
                inputSchema=HideDebugger.model_json_schema(),
            ),
            Tool(
                name="open_kd_session",
                description="""
                Attach to a kernel target with kd.exe (-k). Waits for the target to connect, breaks in,
                and returns a session_id for run_kd_command / send_ctrl_break / close_kd_session.
                Connection strings: KDNET 'net:port=50000,key=1.2.3.4', named pipe
                'com:pipe,port=\\\\.\\pipe\\com_1,baud=115200,reconnect,resets=0', or serial 'com:port=COM1,baud=115200'.
                """,
                inputSchema=OpenKdSession.model_json_schema(),
            ),
            Tool(
                name="run_cdb_command",
                description="""
                Run a WinDbg/CDB command on a user-mode session (from open_cdb_dump or open_cdb_remote),
                addressed by session_id. Optional timeout_seconds overrides the default.
                """,
                inputSchema=RunCdbCommand.model_json_schema(),
            ),
            Tool(
                name="run_kd_command",
                description="""
                Run a command on a kernel session (from open_kd_session), addressed by session_id.
                Optional timeout_seconds overrides the default (kernel memory reads can be slow).
                """,
                inputSchema=RunKdCommand.model_json_schema(),
            ),
            Tool(
                name="close_cdb_session",
                description="""
                Close a user-mode (cdb) session and release its resources, addressed by session_id.
                """,
                inputSchema=CloseCdbSession.model_json_schema(),
            ),
            Tool(
                name="close_kd_session",
                description="""
                Close a kernel (kd) session and release its resources, addressed by session_id.
                """,
                inputSchema=CloseKdSession.model_json_schema(),
            ),
            Tool(
                name="send_ctrl_break",
                description="""
                Break into a running live session (cdb remote or kd), addressed by session_id.
                Useful to interrupt a running target so commands work again.
                """,
                inputSchema=SendCtrlBreak.model_json_schema(),
            ),
        ]

    @server.call_tool()
    async def call_tool(name, arguments: dict) -> list[TextContent]:
        """Dispatch a tool call without blocking the event loop.

        Every debugger operation here is synchronous: send_command writes to
        cdb's stdin and blocks reading its stdout until a marker comes back.
        Run inline in this coroutine, that stalls the whole server for the
        duration of the command - so a 'g' that has not returned prevents the
        server from servicing anything else, including the send_ctrl_break
        meant to interrupt it. The one tool that requires concurrency was the
        one guaranteed not to have it.

        The work therefore runs on a worker thread. Sessions are not
        thread-safe, so the blocking section holds that session's lock:
        commands to one session stay serialised, commands to different
        sessions proceed in parallel.
        """
        call_id = uuid.uuid4().hex
        arguments = filter_tool_arguments(name, arguments, call_id)
        return await asyncio.to_thread(_dispatch_tool, name, arguments, call_id)

    def _dispatch_tool(name, arguments: dict, call_id: str) -> list[TextContent]:
        """Synchronous tool dispatch. Runs on a worker thread."""
        try:
            # Serialise per session. Tools that open a session, or take no
            # session, are not covered - there is nothing to contend with yet.
            #
            # LOCK_EXEMPT is the important part. send_ctrl_break exists to
            # interrupt a command that is currently running, so making it wait
            # for that command's lock would deadlock it against the very thing
            # it is meant to stop. The close tools are exempt for the same
            # reason: terminating the debugger is how you recover a session
            # wedged in a command that will not return, and that must not
            # queue behind it.
            session_id = arguments.get("session_id") if isinstance(arguments, dict) else None
            lock = None
            if session_id and name not in LOCK_EXEMPT:
                lock = _session_lock(session_id)
            if lock is not None:
                with lock:
                    return _dispatch_tool_inner(name, arguments, call_id)
            return _dispatch_tool_inner(name, arguments, call_id)
        except McpError:
            raise
        except Exception as e:
            logger.error(f"Error in tool {name}: {e}\n{traceback.format_exc()}")
            raise McpError(ErrorData(code=INTERNAL_ERROR, message=f"{name} failed: {e}"))

    def _dispatch_tool_inner(name, arguments: dict, call_id: str) -> list[TextContent]:
        try:
            if name == "list_dumps":
                return filter_tool_content(name, _handle_list_dumps(arguments), call_id)

            if name == "open_cdb_dump":
                return filter_tool_content(name, _handle_open_cdb_dump(
                    arguments, cdb_path, symbols_path, timeout, verbose, auto_dump_dir_symbols
                ), call_id)

            if name == "open_cdb_remote":
                return filter_tool_content(name, _handle_open_cdb_remote(
                    arguments, cdb_path, symbols_path, timeout, verbose
                ), call_id)

            if name == "open_cdb_launch":
                return filter_tool_content(name, _handle_open_cdb_launch(
                    arguments, cdb_path, symbols_path, timeout, verbose
                ), call_id)

            if name == "open_cdb_attach":
                return filter_tool_content(name, _handle_open_cdb_attach(
                    arguments, cdb_path, symbols_path, timeout, verbose
                ), call_id)

            if name == "open_kd_session":
                return filter_tool_content(name, _handle_open_kd_session(
                    arguments, kd_path, symbols_path, timeout, verbose
                ), call_id)

            if name == "hide_debugger":
                return filter_tool_content(name, _handle_hide_debugger(arguments, timeout), call_id)

            if name == "execution_control":
                return filter_tool_content(name, _handle_execution_control(arguments, timeout), call_id)

            if name in _TRIAGE:
                return filter_tool_content(name, _handle_triage(name, arguments, timeout), call_id)

            if name == "read_memory":
                return filter_tool_content(name, _handle_read_memory(arguments, timeout), call_id)

            if name == "write_memory":
                return filter_tool_content(name, _handle_write_memory(arguments, timeout), call_id)

            if name == "search_memory":
                return filter_tool_content(name, _handle_search_memory(arguments, timeout), call_id)

            if name == "disassemble":
                return filter_tool_content(name, _handle_disassemble(arguments, timeout), call_id)

            if name == "dump_process":
                return filter_tool_content(name, _handle_dump_process(arguments, timeout), call_id)

            if name == "set_breakpoint":
                return filter_tool_content(name, _handle_set_breakpoint(arguments, timeout), call_id)

            if name == "list_breakpoints":
                return filter_tool_content(name, _handle_list_breakpoints(arguments, timeout), call_id)

            if name == "clear_breakpoint":
                return filter_tool_content(name, _handle_clear_breakpoint(arguments, timeout), call_id)

            if name == "run_cdb_command":
                return filter_tool_content(name, _handle_run_command(
                    RunCdbCommand(**arguments), "cdb", CDB_COMMAND_TIMEOUT, timeout
                ), call_id)

            if name == "run_kd_command":
                return filter_tool_content(name, _handle_run_command(
                    RunKdCommand(**arguments), "kd", KD_COMMAND_TIMEOUT, timeout
                ), call_id)

            if name == "close_cdb_session":
                return filter_tool_content(name, _handle_close(CloseCdbSession(**arguments).session_id, "cdb"), call_id)

            if name == "close_kd_session":
                close_args = CloseKdSession(**arguments)
                record = _sessions.get(close_args.session_id)
                if record and record["kind"] == "kd":
                    record["session"].resume_on_close = close_args.resume
                return filter_tool_content(name, _handle_close(close_args.session_id, "kd"), call_id)

            if name == "send_ctrl_break":
                return filter_tool_content(name, _handle_send_ctrl_break(SendCtrlBreak(**arguments).session_id), call_id)

            raise McpError(ErrorData(code=INVALID_PARAMS, message=f"Unknown tool: {name}"))

        except McpError:
            raise
        except Exception as e:
            traceback_str = traceback.format_exc()
            raise McpError(ErrorData(
                code=INTERNAL_ERROR,
                message=f"Error executing tool {name}: {str(e)}\n{traceback_str}"
            ))

    # -- Tool handlers --------------------------------------------------------

    def _handle_list_dumps(arguments: dict) -> list[TextContent]:
        args = ListDumps(**arguments)
        directory = args.directory_path or get_local_dumps_path()
        if directory is None:
            raise McpError(ErrorData(
                code=INVALID_PARAMS,
                message="No directory path specified and no default dump path found in registry."
            ))
        if not os.path.exists(directory) or not os.path.isdir(directory):
            raise McpError(ErrorData(code=INVALID_PARAMS, message=f"Directory not found: {directory}"))

        pattern = os.path.join(directory, "**", "*.*dmp") if args.recursive else os.path.join(directory, "*.*dmp")
        dump_files = sorted(glob.glob(pattern, recursive=args.recursive))

        if not dump_files:
            return [TextContent(type="text", text=f"No crash dump files (*.*dmp) found in {directory}")]

        text = f"Found {len(dump_files)} crash dump file(s) in {directory}:\n\n"
        for i, dump_file in enumerate(dump_files):
            try:
                size_mb = round(os.path.getsize(dump_file) / (1024 * 1024), 2)
            except (OSError, IOError):
                size_mb = "unknown"
            text += f"{i+1}. {dump_file} ({size_mb} MB)\n"
        return [TextContent(type="text", text=text)]

    def _handle_open_cdb_dump(arguments, cdb_path, symbols_path, server_timeout, verbose, auto_dump_dir_symbols):
        # Missing dump_path: help the caller discover dumps (kept from the old tool).
        if not arguments.get("dump_path"):
            return _dump_discovery_help()

        args = OpenCdbDump(**arguments)
        effective = _effective_timeout(args.timeout_seconds, CDB_DUMP_OPEN_TIMEOUT, server_timeout)
        effective_symbols = _combine_symbols(args.symbols_path, symbols_path)
        try:
            session = CDBSession(
                dump_path=args.dump_path, cdb_path=cdb_path, symbols_path=effective_symbols,
                timeout=effective, verbose=verbose, auto_dump_dir_symbols=auto_dump_dir_symbols,
            )
        except Exception as e:
            raise McpError(ErrorData(code=INTERNAL_ERROR, message=f"Failed to open cdb dump session: {e}"))

        session_id = _register_session(session, "cdb", f"dump {args.dump_path}")
        results = [_session_header(session_id, "cdb", f"crash dump {args.dump_path}")]

        crash_info = session.send_command(".lastevent", timeout=effective)
        results.append("### Crash Information\n```\n" + "\n".join(crash_info) + "\n```\n\n")
        analysis = session.send_command("!analyze -v", timeout=effective)
        results.append("### Crash Analysis\n```\n" + "\n".join(analysis) + "\n```\n\n")
        results.extend(_optional_sections(session, args, effective))
        return [TextContent(type="text", text="".join(results))]

    def _handle_open_cdb_remote(arguments, cdb_path, symbols_path, server_timeout, verbose):
        args = OpenCdbRemote(**arguments)
        effective = _effective_timeout(args.timeout_seconds, CDB_REMOTE_OPEN_TIMEOUT, server_timeout)
        effective_symbols = _combine_symbols(args.symbols_path, symbols_path)
        try:
            session = CDBSession(
                remote_connection=args.connection_string, cdb_path=cdb_path,
                symbols_path=effective_symbols, timeout=effective, verbose=verbose,
            )
        except Exception as e:
            raise McpError(ErrorData(code=INTERNAL_ERROR, message=f"Failed to open cdb remote session: {e}"))

        session_id = _register_session(session, "cdb", f"remote {args.connection_string}")
        results = [_session_header(session_id, "cdb", f"remote target {args.connection_string}")]

        target_info = session.send_command("!peb", timeout=effective)
        results.append("### Target Process Information\n```\n" + "\n".join(target_info) + "\n```\n\n")
        registers = session.send_command("r", timeout=effective)
        results.append("### Current Registers\n```\n" + "\n".join(registers) + "\n```\n\n")
        results.extend(_optional_sections(session, args, effective))
        return [TextContent(type="text", text="".join(results))]

    def _handle_open_cdb_launch(arguments, cdb_path, symbols_path, server_timeout, verbose):
        args = OpenCdbLaunch(**arguments)
        effective = _effective_timeout(args.timeout_seconds, CDB_LAUNCH_TIMEOUT, server_timeout)
        effective_symbols = _combine_symbols(args.symbols_path, symbols_path)
        command = [args.target_path] + list(args.target_args or [])
        try:
            session = CDBSession(
                launch_command=command, cdb_path=cdb_path,
                symbols_path=effective_symbols, timeout=effective, verbose=verbose,
                follow_children=args.follow_children, initial_break=args.initial_break,
            )
        except Exception as e:
            raise McpError(ErrorData(code=INTERNAL_ERROR, message=f"Failed to launch target under cdb: {e}"))

        session_id = _register_session(session, "cdb", f"launch {args.target_path}")
        results = [_session_header(session_id, "cdb", f"launched {' '.join(command)}")]
        if args.initial_break:
            results.append(
                "The target is stopped at the initial breakpoint. Its own code has not run yet, "
                "so this is the point to set breakpoints before resuming.\n\n")
        modules = session.send_command("lm", timeout=effective)
        results.append("### Loaded Modules\n```\n" + "\n".join(modules) + "\n```\n\n")
        registers = session.send_command("r", timeout=effective)
        results.append("### Registers\n```\n" + "\n".join(registers) + "\n```\n\n")
        return [TextContent(type="text", text="".join(results))]

    def _handle_open_cdb_attach(arguments, cdb_path, symbols_path, server_timeout, verbose):
        args = OpenCdbAttach(**arguments)
        effective = _effective_timeout(args.timeout_seconds, CDB_ATTACH_TIMEOUT, server_timeout)
        effective_symbols = _combine_symbols(args.symbols_path, symbols_path)
        try:
            session = CDBSession(
                attach_pid=args.pid, cdb_path=cdb_path,
                symbols_path=effective_symbols, timeout=effective, verbose=verbose,
                follow_children=args.follow_children, noninvasive=args.noninvasive,
            )
        except Exception as e:
            raise McpError(ErrorData(code=INTERNAL_ERROR, message=f"Failed to attach to pid {args.pid}: {e}"))

        mode = "non-invasively " if args.noninvasive else ""
        session_id = _register_session(session, "cdb", f"attach pid {args.pid}")
        results = [_session_header(session_id, "cdb", f"{mode}attached to pid {args.pid}")]
        if args.noninvasive:
            results.append(
                "Non-invasive attach: the target is not suspended and cannot be controlled. "
                "Memory and state can be read; execution control and breakpoints cannot be used.\n\n")
        target_info = session.send_command("!peb", timeout=effective)
        results.append("### Target Process Information\n```\n" + "\n".join(target_info) + "\n```\n\n")
        return [TextContent(type="text", text="".join(results))]

    def _handle_set_breakpoint(arguments, server_timeout):
        args = SetBreakpoint(**arguments)
        session = _require_session(args.session_id, "cdb")
        effective = _effective_timeout(args.timeout_seconds, CDB_COMMAND_TIMEOUT, server_timeout)
        try:
            command = build_breakpoint_command(
                location=args.location, kind=args.kind, access=args.access,
                size=args.size, condition=args.condition, one_shot=args.one_shot,
            )
        except ValueError as e:
            raise McpError(ErrorData(code=INVALID_PARAMS, message=str(e)))

        output = session.send_command(command, timeout=effective)
        listing = session.send_command("bl", timeout=effective)
        body = (
            f"### Breakpoint set\n```\n{command}\n" + "\n".join(output) + "\n```\n\n"
            "### Current breakpoints\n```\n" + "\n".join(listing) + "\n```\n"
        )
        if args.kind == "hardware":
            body += (
                "\nHardware breakpoints use the CPU debug registers, so at most four can be "
                "active at once and they leave the instruction stream untouched.\n")
        return [TextContent(type="text", text=body)]

    def _handle_list_breakpoints(arguments, server_timeout):
        args = ListBreakpoints(**arguments)
        session = _require_session(args.session_id, "cdb")
        effective = _effective_timeout(args.timeout_seconds, CDB_COMMAND_TIMEOUT, server_timeout)
        listing = session.send_command("bl", timeout=effective)
        text = "\n".join(listing).strip()
        return [TextContent(type="text", text=(
            "### Breakpoints\n```\n" + (text or "(none set)") + "\n```\n"))]

    def _handle_clear_breakpoint(arguments, server_timeout):
        args = ClearBreakpoint(**arguments)
        session = _require_session(args.session_id, "cdb")
        effective = _effective_timeout(args.timeout_seconds, CDB_COMMAND_TIMEOUT, server_timeout)
        if args.enable is None:
            command = f"bc {args.breakpoint_id}"
            what = "cleared"
        else:
            command = f"{'be' if args.enable else 'bd'} {args.breakpoint_id}"
            what = "enabled" if args.enable else "disabled"
        session.send_command(command, timeout=effective)
        listing = session.send_command("bl", timeout=effective)
        text = "\n".join(listing).strip()
        return [TextContent(type="text", text=(
            f"Breakpoint {args.breakpoint_id} {what}.\n\n### Remaining\n```\n"
            + (text or "(none set)") + "\n```\n"))]

    def _memory_session(session_id, timeout_seconds, server_timeout):
        return (_require_session(session_id, "cdb"),
                _effective_timeout(timeout_seconds, CDB_COMMAND_TIMEOUT, server_timeout))

    def _handle_read_memory(arguments, server_timeout):
        args = ReadMemory(**arguments)
        session, effective = _memory_session(args.session_id, args.timeout_seconds, server_timeout)
        try:
            command = build_read_memory_command(args.address, args.count, args.format)
        except ValueError as e:
            raise McpError(ErrorData(code=INVALID_PARAMS, message=str(e)))
        out = session.send_command(command, timeout=effective)
        return [TextContent(type="text", text=f"```\n{command}\n" + "\n".join(out) + "\n```\n")]

    def _handle_write_memory(arguments, server_timeout):
        args = WriteMemory(**arguments)
        session, effective = _memory_session(args.session_id, args.timeout_seconds, server_timeout)
        raw = args.hex_bytes.replace(" ", "").replace("0x", "")
        if len(raw) % 2 or not all(c in "0123456789abcdefABCDEF" for c in raw):
            raise McpError(ErrorData(
                code=INVALID_PARAMS,
                message=f"hex_bytes must be whole hex bytes, got {args.hex_bytes!r}"))
        spaced = " ".join(raw[i:i + 2] for i in range(0, len(raw), 2))
        command = f"eb {args.address} {spaced}"
        out = session.send_command(command, timeout=effective)
        # Read it back: a write that silently failed on protected memory is
        # otherwise indistinguishable from one that worked.
        verify = session.send_command(
            build_read_memory_command(args.address, max(1, len(raw) // 2), "bytes"),
            timeout=effective)
        return [TextContent(type="text", text=(
            f"```\n{command}\n" + "\n".join(out) + "\n```\n\n"
            "### Read back\n```\n" + "\n".join(verify) + "\n```\n"))]

    def _handle_search_memory(arguments, server_timeout):
        args = SearchMemory(**arguments)
        session, effective = _memory_session(args.session_id, args.timeout_seconds, server_timeout)
        try:
            command = build_search_memory_command(
                args.pattern, args.start, args.length, args.pattern_type)
        except ValueError as e:
            raise McpError(ErrorData(code=INVALID_PARAMS, message=str(e)))
        out = session.send_command(command, timeout=effective)
        text = "\n".join(out).strip()
        return [TextContent(type="text", text=(
            f"```\n{command}\n" + (text or "(no matches)") + "\n```\n"))]

    def _handle_disassemble(arguments, server_timeout):
        args = Disassemble(**arguments)
        session, effective = _memory_session(args.session_id, args.timeout_seconds, server_timeout)
        command = f"uf {args.address}" if args.whole_function else f"u {args.address} L{args.count:x}"
        out = session.send_command(command, timeout=effective)
        return [TextContent(type="text", text=f"```\n{command}\n" + "\n".join(out) + "\n```\n")]

    def _handle_dump_process(arguments, server_timeout):
        args = DumpProcess(**arguments)
        session, effective = _memory_session(args.session_id, args.timeout_seconds, server_timeout)
        command = f".dump {'/ma' if args.full else '/m'} {args.output_path}"
        out = session.send_command(command, timeout=max(effective, 300))
        body = "\n".join(out)
        note = ""
        if args.full:
            note = ("\nFull dump: contains all process memory, so an unpacked or injected "
                    "payload is present in it even though it never existed on disk.\n")
        return [TextContent(type="text", text=(
            f"```\n{command}\n{body}\n```\n{note}\n"
            f"The dump is on the GUEST at {args.output_path}; retrieve it to analyse it here.\n"))]

    # tool name -> (plain command, verbose command, needs the filter appended)
    _TRIAGE = {
        "get_modules":   ("lm",       "lm v",       True),
        "get_threads":   ("~",        "~",          False),
        "get_stack":     ("k",        "kb",         False),
        "get_registers": ("r",        "r;rM 0x3f",  False),
        "list_handles":  ("!handle",  "!handle 0 f", True),
        "get_peb_teb":   ("!peb",     "!peb;!teb",  False),
        "list_vad":      ("!vad",     "!vad 0 1",   True),
        "analyze_crash": ("!analyze", "!analyze -v", False),
    }

    def _handle_triage(tool_name, arguments, server_timeout):
        args = TriageQuery(**arguments)
        session = _require_session(args.session_id, "cdb")
        effective = _effective_timeout(args.timeout_seconds, CDB_COMMAND_TIMEOUT, server_timeout)
        plain, detailed, takes_filter = _TRIAGE[tool_name]
        command = detailed if args.verbose else plain

        if args.filter:
            if tool_name == "get_stack" and args.filter == "*":
                # Every thread's stack: the thread doing the work is often not
                # the one that happens to be current.
                command = f"~*{command}"
            elif takes_filter:
                command = f"{command} {args.filter}"

        sections = []
        for part in command.split(";"):
            out = session.send_command(part.strip(), timeout=effective)
            sections.append(f"```\n{part.strip()}\n" + "\n".join(out) + "\n```\n")
        return [TextContent(type="text", text="\n".join(sections))]

    def _handle_execution_control(arguments, server_timeout):
        args = ExecutionControl(**arguments)
        session = _require_session(args.session_id, "cdb")
        effective = _effective_timeout(args.timeout_seconds, CDB_COMMAND_TIMEOUT, server_timeout)

        if not getattr(session, "is_live_session", False):
            raise McpError(ErrorData(
                code=INVALID_PARAMS,
                message=("This session is a crash dump, which is a static snapshot and cannot be "
                         "resumed or stepped. Use open_cdb_launch or open_cdb_attach for a live "
                         "target.")))

        count = max(1, args.count)
        if args.action == "go":
            command = "g"
        elif args.action == "step_into":
            command = f"t {count:x}" if count > 1 else "t"
        elif args.action == "step_over":
            command = f"p {count:x}" if count > 1 else "p"
        elif args.action == "step_out":
            command = "gu"
        elif args.action == "run_to":
            if not args.target:
                raise McpError(ErrorData(
                    code=INVALID_PARAMS, message="run_to requires 'target'"))
            # 'g <addr>' is a one-shot: it does not leave a breakpoint behind
            # for the target to find later.
            command = f"g {args.target}"
        else:
            raise McpError(ErrorData(
                code=INVALID_PARAMS,
                message=("action must be go, step_into, step_over, step_out or run_to, "
                         f"got {args.action!r}")))

        out = session.send_command(command, timeout=effective)
        sections = [f"```\n{command}\n" + "\n".join(out) + "\n```\n"]
        # Where did it stop? Without this each step returns little more than a
        # prompt, and the caller has to ask separately every time.
        try:
            where = session.send_command("r rip;u @$ip L6", timeout=effective)
            sections.append("### Stopped at\n```\n" + "\n".join(where) + "\n```\n")
        except Exception:  # noqa: BLE001 - a target that exited has no context
            sections.append("(no register context: the target may have exited)\n")
        return [TextContent(type="text", text="\n".join(sections))]

    # Offsets differ by bitness, so each entry carries both. x64 first.
    _PEB_FLAGS = {
        "being_debugged": ("PEB.BeingDebugged", "@$peb+0x02", "@$peb+0x02", 1),
        "nt_global_flag": ("PEB.NtGlobalFlag", "@$peb+0xbc", "@$peb+0x68", 4),
    }

    def _handle_hide_debugger(arguments, server_timeout):
        args = HideDebugger(**arguments)
        session = _require_session(args.session_id, "cdb")
        effective = _effective_timeout(args.timeout_seconds, CDB_COMMAND_TIMEOUT, server_timeout)

        if not getattr(session, "is_live_session", False):
            raise McpError(ErrorData(
                code=INVALID_PARAMS,
                message="A crash dump has no live PEB to patch; use a launched or attached session."))

        # Bitness decides the PEB layout, so ask before computing any offset.
        bitness = session.send_command("!peb", timeout=effective)
        is_wow64 = any("WOW64" in line or "Wow64" in line for line in bitness)
        selected = args.checks or list(_PEB_FLAGS) + ["heap_flags"]
        report = []

        for check in selected:
            if check == "heap_flags":
                continue
            entry = _PEB_FLAGS.get(check)
            if entry is None:
                raise McpError(ErrorData(
                    code=INVALID_PARAMS,
                    message=f"unknown check {check!r}; expected {sorted(_PEB_FLAGS)} or heap_flags"))
            label, off64, off32, width = entry
            offset = off32 if is_wow64 else off64
            reader = {1: "db", 4: "dd"}[width]
            before = session.send_command(f"{reader} {offset} L1", timeout=effective)
            line = f"- {label} at {offset}: {' '.join(before).strip()}"
            if not args.verify_only:
                writer = {1: "eb", 4: "ed"}[width]
                session.send_command(f"{writer} {offset} 0", timeout=effective)
                after = session.send_command(f"{reader} {offset} L1", timeout=effective)
                line += f" -> cleared, now {' '.join(after).strip()}"
            report.append(line)

        if "heap_flags" in selected:
            # The heap flags live off the PEB's ProcessHeap and vary by version,
            # so report rather than guess at an offset that may not apply.
            heap = session.send_command("!heap -p", timeout=effective)
            report.append("- heap flags (inspect; layout is version dependent):\n```\n"
                          + "\n".join(heap[:20]) + "\n```")

        verb = "Current values" if args.verify_only else "Patched"
        body = (f"### {verb}\n" + "\n".join(report) + "\n\n"
                "These are memory writes rather than API hooks, so they hold even against a "
                "target that issues syscalls directly and never calls a hookable ntdll stub.\n\n"
                "Not covered: NtQueryInformationProcess(ProcessDebugPort) and similar ask the "
                "kernel, which correctly reports that a debug port is attached. Nothing patched "
                "in user memory changes that answer.\n")
        return [TextContent(type="text", text=body)]

    def _handle_open_kd_session(arguments, kd_path, symbols_path, server_timeout, verbose):
        args = OpenKdSession(**arguments)
        effective = _effective_timeout(args.timeout_seconds, KD_OPEN_TIMEOUT, server_timeout)
        effective_symbols = _combine_symbols(args.symbols_path, symbols_path)
        try:
            session = KDSession(
                kernel_connection=args.connection_string, kd_path=kd_path,
                symbols_path=effective_symbols, timeout=effective, verbose=verbose,
            )
        except Exception as e:
            raise McpError(ErrorData(code=INTERNAL_ERROR, message=f"Failed to open kd session: {e}"))

        session_id = _register_session(session, "kd", f"kernel {args.connection_string}")
        results = [_session_header(session_id, "kd", f"kernel target {args.connection_string}")]

        target_info = session.send_command("vertarget", timeout=effective)
        results.append("### Kernel Target Information\n```\n" + "\n".join(target_info) + "\n```\n\n")
        registers = session.send_command("r", timeout=effective)
        results.append("### Current Registers\n```\n" + "\n".join(registers) + "\n```\n\n")
        results.extend(_optional_sections(session, args, effective))
        return [TextContent(type="text", text="".join(results))]

    def _handle_run_command(args, kind, tool_default, server_timeout) -> list[TextContent]:
        session = _require_session(args.session_id, kind)
        effective = _effective_timeout(args.timeout_seconds, tool_default, server_timeout)
        output = session.send_command(args.command, timeout=effective)
        text = f"Command: {args.command}\n\nOutput:\n```\n" + "\n".join(output) + "\n```"
        return [TextContent(type="text", text=text)]

    def _handle_close(session_id, kind) -> list[TextContent]:
        if _close_session(session_id, kind):
            return [TextContent(type="text", text=f"Successfully closed {kind} session {session_id}")]
        return [TextContent(type="text", text=f"No active {kind} session found for session_id {session_id}")]

    def _handle_send_ctrl_break(session_id) -> list[TextContent]:
        record = _sessions.get(session_id)
        if record is None:
            raise McpError(ErrorData(
                code=INVALID_PARAMS,
                message=f"Unknown session_id {session_id!r}. Open a session first."
            ))
        session = record["session"]
        if not getattr(session, "is_live_session", False):
            raise McpError(ErrorData(
                code=INVALID_PARAMS,
                message=f"session_id {session_id!r} is a dump session; there is no running target to break into."
            ))
        session.send_ctrl_break()
        return [TextContent(type="text", text=f"Sent CTRL+BREAK to session {session_id} ({record['label']}).")]

    def _session_header(session_id: str, kind: str, what: str) -> str:
        run_tool = f"run_{kind}_command"
        close_tool = f"close_{kind}_session"
        return (
            f"session_id: {session_id}\n\n"
            f"Opened {kind} session for {what}. Use session_id `{session_id}` with "
            f"{run_tool} and {close_tool}.\n\n"
        )

    def _dump_discovery_help() -> list[TextContent]:
        local_dumps_path = get_local_dumps_path()
        dumps_found_text = ""
        if local_dumps_path:
            dump_files = glob.glob(os.path.join(local_dumps_path, "*.*dmp"))
            if dump_files:
                dumps_found_text = f"\n\nI found {len(dump_files)} crash dump(s) in {local_dumps_path}:\n\n"
                for i, dump_file in enumerate(dump_files[:10]):
                    try:
                        size_mb = round(os.path.getsize(dump_file) / (1024 * 1024), 2)
                    except (OSError, IOError):
                        size_mb = "unknown"
                    dumps_found_text += f"{i+1}. {dump_file} ({size_mb} MB)\n"
                if len(dump_files) > 10:
                    dumps_found_text += f"\n... and {len(dump_files) - 10} more dump files.\n"
                dumps_found_text += "\nOpen one by passing its path as dump_path."
        return [TextContent(
            type="text",
            text=(f"Please provide a dump_path to open.{dumps_found_text}\n\n"
                  f"Use the 'list_dumps' tool to discover available crash dumps."),
        )]

    # One entry per <name>.prompt.md in prompts/. Each takes a single optional
    # argument; when the caller supplies it, it is pinned to the top of the prompt
    # text so the model starts with the target instead of asking for it.
    PROMPT_SPECS = {
        "dump-triage": {
            "title": "Crash Dump Triage Analysis",
            "description": "Comprehensive single crash dump analysis with detailed metadata extraction and structured reporting",
            "argument": "dump_path",
            "argument_description": "Path to the Windows crash dump file to analyze (optional - will prompt if not provided)",
            "label": "Dump file to analyze",
        },
        "remote-triage": {
            "title": "Live Target Investigation",
            "description": "Investigate a live user-mode target through a cdb debugging server: break in, orient, and track down a hang or crash",
            "argument": "connection_string",
            "argument_description": "The -remote connection string, e.g. tcp:Port=5005,Server=192.168.0.100 (optional - will prompt if not provided)",
            "label": "Target to connect to",
        },
        "kernel-triage": {
            "title": "Kernel Target Investigation",
            "description": "Investigate a live kernel target over a -k connection: orient, track down a bugcheck or hang, and release the machine",
            "argument": "connection_string",
            "argument_description": "The -k connection string, e.g. net:port=50000,key=1.2.3.4 (optional - will prompt if not provided)",
            "label": "Kernel target to connect to",
        },
    }

    @server.list_prompts()
    async def list_prompts() -> list[Prompt]:
        return [
            Prompt(
                name=name,
                title=spec["title"],
                description=spec["description"],
                arguments=[
                    PromptArgument(
                        name=spec["argument"],
                        description=spec["argument_description"],
                        required=False,
                    ),
                ],
            )
            for name, spec in PROMPT_SPECS.items()
        ]

    @server.get_prompt()
    async def get_prompt(name: str, arguments: dict | None) -> GetPromptResult:
        if arguments is None:
            arguments = {}

        spec = PROMPT_SPECS.get(name)
        if spec is None:
            raise McpError(ErrorData(
                code=INVALID_PARAMS,
                message=f"Unknown prompt: {name}"
            ))

        try:
            prompt_content = load_prompt(name)
        except FileNotFoundError as e:
            raise McpError(ErrorData(
                code=INTERNAL_ERROR,
                message=f"Prompt file not found: {e}"
            ))

        target = arguments.get(spec["argument"], "")
        if target:
            prompt_text = f"**{spec['label']}:** {target}\n\n{prompt_content}"
        else:
            prompt_text = prompt_content

        return GetPromptResult(
            description=spec["description"],
            messages=[
                PromptMessage(
                    role="user",
                    content=TextContent(
                        type="text",
                        text=prompt_text
                    ),
                ),
            ],
        )

    return server


# Clean up function to ensure all sessions are closed when the server exits
def cleanup_sessions():  # pragma: no cover - atexit handler, runs after coverage stops
    """Close all active sessions."""
    for record in _sessions.values():
        try:
            session = record.get("session")
            if session is not None:
                session.shutdown()
        except Exception:
            pass
    _sessions.clear()


# Register cleanup on module exit
import atexit
atexit.register(cleanup_sessions)
