"""Shared machinery for driving a CDB/KD debugger subprocess.

Both the user-mode debugger (``cdb.exe``, see :mod:`cdb_session`) and the kernel
debugger (``kd.exe``, see :mod:`kd_session`) talk to their process the same way:
launch it on a pipe, read its stdout on a background thread, and detect when a
command has finished by echoing a unique marker after it. That protocol lives
here once; the two session types only differ in how they are launched and how
they reach their first prompt.

Two robustness properties this base guarantees:

- **Per-command markers.** Every command echoes ``COMMAND_COMPLETED_MARKER_<n>``
  with a monotonic ``<n>``. The reader only completes on the marker the current
  command is waiting for, so a slow command whose output arrives late can never
  be mistaken for the next command's completion.
- **Cancel-on-timeout for live targets.** When a command on a live session
  (user-mode remote or kernel) outruns its timeout, the debugger is still busy
  executing it. We send CTRL+BREAK to break back in, drain to the pending
  marker, and only then report the timeout - leaving the session resynchronized
  instead of wedged.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
from typing import List, Optional

# Detects a CDB/KD prompt line such as ``0:000>`` or ``3: kd>``.
PROMPT_REGEX = re.compile(r"^\d+:.*>\s*$")

# Base text of the per-command completion marker; a monotonic sequence number is
# appended so each command waits for its own, distinct marker.
MARKER_BASE = "COMMAND_COMPLETED_MARKER"


BREAKPOINT_ACCESS = {"execute": "e", "read": "r", "write": "w", "io": "i"}
BREAKPOINT_KINDS = {"software": "bp", "deferred": "bu", "hardware": "ba"}


def build_breakpoint_command(
    location: str,
    kind: str = "software",
    access: str = "execute",
    size: int = 1,
    condition: Optional[str] = None,
    one_shot: bool = False,
) -> str:
    """Assemble a WinDbg breakpoint command.

    The three kinds are not interchangeable:

    - ``software`` (``bp``) patches an int3 into the instruction stream. Cheap
      and effectively unlimited, but it *modifies memory*, so code that
      checksums itself will notice.
    - ``deferred`` (``bu``) is resolved when the module appears, which is the
      only way to break on something not yet loaded.
    - ``hardware`` (``ba``) uses the CPU debug registers. Only four can be
      active, but nothing in memory changes and it can trigger on **read** or
      **write** as well as execute. The read case catches code that reads an
      instruction without running it.

    Raises:
        ValueError: unknown kind or access, or a size the hardware cannot watch.
    """
    verb = BREAKPOINT_KINDS.get(kind)
    if verb is None:
        raise ValueError(
            f"kind must be one of {sorted(BREAKPOINT_KINDS)}, got {kind!r}")

    one = " /1" if one_shot else ""
    if kind == "hardware":
        letter = BREAKPOINT_ACCESS.get(access)
        if letter is None:
            raise ValueError(
                f"access must be one of {sorted(BREAKPOINT_ACCESS)}, got {access!r}")
        if size not in (1, 2, 4, 8):
            raise ValueError(f"size must be 1, 2, 4 or 8, got {size}")
        command = f"{verb}{one} {letter}{size} {location}"
    else:
        command = f"{verb}{one} {location}"

    if condition:
        # Stop only when the condition holds; resume automatically otherwise.
        command += f' ".if ({condition}) {{}} .else {{gc}}"'
    return command


MEMORY_FORMATS = {
    "bytes": "db", "words": "dw", "dwords": "dd", "qwords": "dq",
    "ascii": "da", "unicode": "du", "pointers": "dps",
}


def build_read_memory_command(address: str, count: int = 32, fmt: str = "bytes") -> str:
    """Assemble a WinDbg memory display command.

    ``dps`` is worth knowing about: it prints pointer-sized values *and resolves
    each to a symbol*, which turns a raw stack or vtable into something
    readable in one step.
    """
    verb = MEMORY_FORMATS.get(fmt)
    if verb is None:
        raise ValueError(f"format must be one of {sorted(MEMORY_FORMATS)}, got {fmt!r}")
    if count <= 0:
        raise ValueError(f"count must be positive, got {count}")
    if fmt in ("ascii", "unicode"):
        # String displays run to the terminator; a length would be ignored.
        return f"{verb} {address}"
    return f"{verb} {address} L{count:x}"


def build_search_memory_command(
    pattern: str,
    start: str = "0",
    length: str = "?",
    pattern_type: str = "bytes",
) -> str:
    """Assemble a WinDbg memory search.

    ``pattern_type`` picks how the pattern is interpreted: raw ``bytes``
    ("48 8B 05"), an ``ascii`` string, or a ``unicode`` string. Searching for
    the UTF-16 form matters on Windows, where most API strings are wide.
    """
    flag = {"bytes": "-b", "ascii": "-a", "unicode": "-u", "dwords": "-d"}.get(pattern_type)
    if flag is None:
        raise ValueError(
            f"pattern_type must be bytes, ascii, unicode or dwords, got {pattern_type!r}")
    if pattern_type in ("ascii", "unicode"):
        pattern = f'"{pattern}"'
    return f"s {flag} {start} L{length} {pattern}"


class DebuggerError(Exception):
    """Raised for any debugger session failure (launch, timeout, I/O)."""


def build_debugger_args(
    debugger_path: str,
    dump_path: Optional[str] = None,
    remote_connection: Optional[str] = None,
    kernel_connection: Optional[str] = None,
    symbols_path: Optional[str] = None,
    additional_args: Optional[List[str]] = None,
    launch_command: Optional[List[str]] = None,
    attach_pid: Optional[int] = None,
    follow_children: bool = True,
    initial_break: bool = True,
    noninvasive: bool = False,
) -> List[str]:
    """Assemble the debugger command line for a session.

    Exactly one of ``dump_path``, ``remote_connection``, or ``kernel_connection``
    selects how the debugger attaches:

    - ``dump_path`` opens a crash dump with ``-z``.
    - ``remote_connection`` attaches a user-mode debugger *client* to an existing
      debug *server* with ``-remote`` (e.g. ``tcp:Port=5005,Server=host``).
    - ``kernel_connection`` attaches to a kernel target with ``-k`` (KDNET
      ``net:port=,key=``, named pipe ``com:pipe,port=\\\\.\\pipe\\name,...``, or
      serial ``com:port=COM1,baud=115200``).
    - ``launch_command`` starts a new process under the debugger.
    - ``attach_pid`` attaches to an already-running process with ``-p``.

    ``-remote`` and ``-k`` are different mechanisms: ``-remote`` cannot drive a
    kernel cable and ``-k`` cannot drive a user-mode debug server.

    Launch and attach options:

    - ``follow_children`` adds ``-o``, so child processes are debugged too. On by
      default because a launcher or dropper does its work in a child, and
      without it the debugger sits on a parent that has already exited.
    - ``initial_break`` keeps the initial breakpoint, which is what lets
      breakpoints be set before any of the target's own code runs. Clearing it
      adds ``-g``.
    - ``noninvasive`` uses ``-pv``, attaching without suspending the target and
      without the ability to control it. Useful for inspecting a process whose
      timing must not change.
    """
    args = [debugger_path]

    if dump_path:
        args.extend(["-z", dump_path])
    elif remote_connection:
        args.extend(["-remote", remote_connection])
    elif kernel_connection:
        args.extend(["-k", kernel_connection])
    elif attach_pid is not None:
        if noninvasive:
            args.append("-pv")
        args.extend(["-p", str(attach_pid)])

    if launch_command or attach_pid is not None:
        # -o is meaningless for a non-invasive attach: that session cannot
        # control the target, so it cannot debug a child either.
        if follow_children and not noninvasive:
            args.append("-o")
        if not initial_break:
            args.append("-g")

    if symbols_path:
        args.extend(["-y", symbols_path])

    if additional_args:
        args.extend(additional_args)

    # The target command line must come last: everything after it is passed to
    # the debuggee, not to the debugger.
    if launch_command:
        args.extend(launch_command)

    return args


def find_executable(paths: List[str], custom_path: Optional[str] = None) -> Optional[str]:
    """Return the first existing path (custom first, then the defaults)."""
    if custom_path and os.path.isfile(custom_path):
        return custom_path
    for path in paths:
        if os.path.isfile(path):
            return path
    return None


class DebuggerSession:
    """A debugger subprocess plus the marker protocol used to drive it.

    Subclasses set ``is_live_session`` and provide their launch arguments and a
    ``_startup`` that reaches the first prompt. Everything else - the reader
    thread, ``send_command``, timeout handling, and shutdown - is shared.
    """

    #: Whether this attaches to a running target (remote/kernel) rather than a
    #: static dump. Live sessions get their own process group (so CTRL+BREAK can
    #: break in) and are detached with CTRL+B instead of quit with ``q``.
    is_live_session: bool = False

    def __init__(
        self,
        *,
        debugger_path: str,
        launch_args: List[str],
        timeout: int,
        verbose: bool,
    ):
        self.debugger_path = debugger_path
        self.timeout = timeout
        self.verbose = verbose

        self.output_lines: List[str] = []
        self.lock = threading.Lock()
        self.ready_event = threading.Event()
        self._marker_seq = 0
        self._expected_marker: Optional[str] = None

        try:
            creationflags = 0
            if os.name == "nt" and self.is_live_session:
                creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
            self.process: Optional[subprocess.Popen] = subprocess.Popen(
                launch_args,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                creationflags=creationflags,
            )
        except Exception as e:  # pragma: no cover - Popen rarely fails once the exe is located
            raise DebuggerError(f"Failed to start debugger process: {e}")

        self.reader_thread = threading.Thread(target=self._read_output, daemon=True)
        self.reader_thread.start()

        self._startup()

    # -- Subclass hooks ---------------------------------------------------

    def _startup(self) -> None:
        """Reach the first usable prompt. Overridden by kernel sessions."""
        try:
            self._wait_for_prompt(self.timeout)
        except DebuggerError:
            self.shutdown()
            raise DebuggerError("Debugger initialization timed out")

    def _on_output_line(self, line: str) -> None:
        """Called (under ``self.lock``) for every output line. Kernel uses it
        to notice the ``Connected to target`` banner."""

    # -- Reader thread ----------------------------------------------------

    def _read_output(self) -> None:
        if not self.process or not self.process.stdout:
            return

        buffer: List[str] = []
        try:
            for line in self.process.stdout:
                line = line.rstrip()
                if self.verbose:
                    print(f"DBG > {line}")

                with self.lock:
                    buffer.append(line)
                    self._on_output_line(line)
                    if self._expected_marker and self._expected_marker in line:
                        # Drop the marker line itself before publishing.
                        if buffer and self._expected_marker in buffer[-1]:
                            buffer.pop()
                        self.output_lines = buffer
                        buffer = []
                        self._expected_marker = None
                        self.ready_event.set()
        except (IOError, ValueError) as e:
            if self.verbose:
                print(f"Debugger output reader error: {e}")

    # -- Command protocol -------------------------------------------------

    def _next_marker(self) -> str:
        self._marker_seq += 1
        return f"{MARKER_BASE}_{self._marker_seq}"

    def _wait_for_prompt(self, timeout: Optional[int] = None) -> None:
        """Send a bare marker and wait for it, proving the prompt is ready."""
        marker = self._next_marker()
        self.ready_event.clear()
        with self.lock:
            self._expected_marker = marker
        try:
            self.process.stdin.write(f".echo {marker}\n")
            self.process.stdin.flush()
        except (IOError, ValueError) as e:
            raise DebuggerError(f"Failed to communicate with debugger: {e}")

        if not self.ready_event.wait(timeout or self.timeout):
            raise DebuggerError("Timed out waiting for debugger prompt")

    def send_command(self, command: str, timeout: Optional[int] = None) -> List[str]:
        """Send a command and return its output lines.

        On a live session, a command that outruns ``timeout`` is aborted with
        CTRL+BREAK and the session is resynchronized before the timeout is
        reported, so the next command starts from a clean prompt.

        Raises:
            DebuggerError: if the process is gone, I/O fails, or the command
                times out.
        """
        if not self.process:
            raise DebuggerError("Debugger process is not running")

        marker = self._next_marker()
        self.ready_event.clear()
        with self.lock:
            self.output_lines = []
            self._expected_marker = marker

        try:
            self.process.stdin.write(f"{command}\n.echo {marker}\n")
            self.process.stdin.flush()
        except (IOError, ValueError) as e:
            raise DebuggerError(f"Failed to send command: {e}")

        cmd_timeout = timeout or self.timeout
        if not self.ready_event.wait(cmd_timeout):
            resynced = self._abort_running_command()
            detail = "" if resynced else " (session may need a manual break-in)"
            raise DebuggerError(
                f"Command timed out after {cmd_timeout} seconds: {command}{detail}"
            )

        with self.lock:
            result = self.output_lines.copy()
            self.output_lines = []
        return result

    def _abort_running_command(self) -> bool:
        """Break into a live target still running a timed-out command.

        Sends CTRL+BREAK, then waits briefly for the pending marker to arrive so
        the session lands back at a clean prompt. Returns True if it resynced.
        For a dump (not live) there is nothing to break into.
        """
        resynced = False
        if self.is_live_session and self.process and self.process.poll() is None:
            try:
                self.process.send_signal(signal.CTRL_BREAK_EVENT)
                # The queued marker runs once the target breaks in; wait for it.
                resynced = self.ready_event.wait(min(10, max(3, self.timeout)))
            except Exception:
                resynced = False
        with self.lock:
            self.output_lines = []
            self._expected_marker = None
        return resynced

    def send_ctrl_break(self) -> None:
        """Deliver CTRL+BREAK to break into a running target.

        Raises:
            DebuggerError: if the process is not running or the signal fails.
        """
        if not self.process or self.process.poll() is not None:
            raise DebuggerError("Debugger process is not running")
        try:
            self.process.send_signal(signal.CTRL_BREAK_EVENT)
        except Exception as e:
            raise DebuggerError(f"Failed to send CTRL+BREAK: {e}")

    # -- Teardown ---------------------------------------------------------

    def _release_target(self) -> None:
        """Tell the debugger to release the target before the process is dropped.

        - A dump session quits with ``q``.
        - A live user-mode remote detaches with CTRL+B, which resumes the target.

        Kernel sessions override this: CTRL+B does not resume a kernel target
        (only ``g`` does), so :class:`~mcp_windbg.kd_session.KDSession` handles it.
        """
        if self.is_live_session:
            self.process.stdin.write("\x02")  # CTRL+B detaches a user-mode remote
        else:
            self.process.stdin.write("q\n")
        self.process.stdin.flush()

    def shutdown(self) -> None:
        """Release the target, then terminate the debugger process."""
        try:
            if self.process and self.process.poll() is None:
                try:
                    self._release_target()
                    self.process.wait(timeout=2)
                except Exception:
                    pass

                if self.process.poll() is None:
                    self._terminate_process()
        except Exception as e:
            if self.verbose:
                print(f"Error during shutdown: {e}")
        finally:
            self.process = None

    def _terminate_process(self) -> None:
        """Kill the debugger process. On Windows use a tree kill: cdb.exe/kd.exe
        launched via the Microsoft Store execution aliases spawn a child that a
        plain terminate() leaves behind holding the target/connection."""
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(self.process.pid)],
                capture_output=True,
            )
        else:  # pragma: no cover - project is Windows-only
            self.process.terminate()
        try:
            self.process.wait(timeout=3)
        except Exception:
            pass

    def __enter__(self):  # pragma: no cover - convenience API, not used by the server
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):  # pragma: no cover
        self.shutdown()
