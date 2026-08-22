"""Command-line construction for every attach mode.

These are pure argument-assembly checks, so they run anywhere - unlike the
scenario suites, which need a real cdb.exe and therefore Windows.

The ordering assertions matter more than they look: anything after the target
on a cdb command line is passed to the debuggee rather than the debugger, so a
target that is not last silently swallows the debugger's own options.
"""

from __future__ import annotations

import pytest

from mcp_windbg.debug_session import build_debugger_args


def test_dump_mode():
    args = build_debugger_args("cdb.exe", dump_path=r"C:\d.dmp")
    assert args == ["cdb.exe", "-z", r"C:\d.dmp"]


def test_remote_mode():
    args = build_debugger_args("cdb.exe", remote_connection="tcp:Port=5005,Server=h")
    assert args == ["cdb.exe", "-remote", "tcp:Port=5005,Server=h"]


def test_kernel_mode():
    args = build_debugger_args("kd.exe", kernel_connection="com:port=COM1,baud=115200")
    assert args == ["kd.exe", "-k", "com:port=COM1,baud=115200"]


def test_launch_follows_children_and_keeps_initial_break_by_default():
    args = build_debugger_args("cdb.exe", launch_command=[r"C:\s\evil.exe", "--flag"])
    assert args == ["cdb.exe", "-o", r"C:\s\evil.exe", "--flag"]
    # No -g: the initial breakpoint is what lets breakpoints be set before the
    # target's own code runs.
    assert "-g" not in args


def test_launch_can_skip_the_initial_break():
    args = build_debugger_args(
        "cdb.exe", launch_command=[r"C:\s\evil.exe"], initial_break=False
    )
    assert "-g" in args


def test_launch_target_stays_last():
    args = build_debugger_args(
        "cdb.exe",
        launch_command=[r"C:\s\evil.exe", "-a"],
        symbols_path=r"C:\sym",
        additional_args=["-netsyms", "no"],
    )
    assert args[-2:] == [r"C:\s\evil.exe", "-a"]
    assert "-y" in args and "-netsyms" in args


def test_attach_by_pid():
    args = build_debugger_args("cdb.exe", attach_pid=1234)
    assert "-p" in args and "1234" in args
    assert "-pv" not in args


def test_noninvasive_attach_drops_follow_children():
    # -o cannot apply to a session that cannot control the target, so it is
    # omitted rather than passed and ignored.
    args = build_debugger_args("cdb.exe", attach_pid=1234, noninvasive=True)
    assert "-pv" in args
    assert "-o" not in args


def test_modes_are_independent():
    for kwargs in (
        {"dump_path": r"C:\d.dmp"},
        {"remote_connection": "tcp:Port=1,Server=h"},
        {"launch_command": [r"C:\a.exe"]},
        {"attach_pid": 7},
    ):
        args = build_debugger_args("cdb.exe", **kwargs)
        assert args[0] == "cdb.exe"
        assert len(args) > 1


# --- breakpoint command construction ----------------------------------------

from mcp_windbg.debug_session import build_breakpoint_command as bpc


def test_software_breakpoint():
    assert bpc("kernel32!CreateFileW") == "bp kernel32!CreateFileW"


def test_deferred_breakpoint_for_a_module_not_yet_loaded():
    assert bpc("evil!start", kind="deferred") == "bu evil!start"


def test_hardware_read_breakpoint():
    # The read case: catches code that reads an instruction without executing
    # it, which is how syscall numbers get harvested from a stub.
    assert bpc("ntdll!NtOpenProcess", kind="hardware", access="read", size=4) \
        == "ba r4 ntdll!NtOpenProcess"


def test_hardware_write_breakpoint_watches_a_region():
    assert bpc("0x401000", kind="hardware", access="write", size=8) == "ba w8 0x401000"


def test_one_shot_flag():
    assert bpc("0x401000", one_shot=True) == "bp /1 0x401000"
    assert bpc("0x401000", kind="hardware", one_shot=True) == "ba /1 e1 0x401000"


def test_condition_resumes_when_false():
    cmd = bpc("kernel32!CreateFileW", condition="poi(esp+4) == 0x10")
    assert cmd.endswith('".if (poi(esp+4) == 0x10) {} .else {gc}"')


def test_rejects_bad_kind_access_and_size():
    with pytest.raises(ValueError):
        bpc("x", kind="magic")
    with pytest.raises(ValueError):
        bpc("x", kind="hardware", access="sideways")
    with pytest.raises(ValueError):
        bpc("x", kind="hardware", size=3)
