"""Runs INSIDE the sandbox.

This module intentionally does the least possible before applying resource
limits to itself, and only ever prints a single JSON line to stdout -- that
line is the entire trust boundary between the sandboxed child and the parent
CLI process. Nothing else the child does (network access, parsing, crashes)
should ever be able to reach the parent directly.
"""

from __future__ import annotations

import json
import sys


def _apply_self_limits() -> None:
    """Impose limits on ourselves, regardless of whether an OS sandbox wraps us too.

    This is a second, independent layer of defense: even on platforms with no
    OS-level sandbox available, a compromised worker still can't fork new
    processes, run away with CPU, or exhaust memory.
    """
    try:
        import resource
    except ImportError:
        return  # not available on this platform; rely on the OS sandbox alone

    for limit, value in (
        (resource.RLIMIT_CPU, (10, 10)),
        (resource.RLIMIT_NPROC, (0, 0)),
    ):
        try:
            resource.setrlimit(limit, value)
        except (ValueError, OSError):
            pass
    try:
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ValueError, OSError):
        pass


def _cmd_fetch(url: str) -> dict:
    from airlock.extract import FetchError, browse

    try:
        page = browse(url)
    except FetchError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "url": page.url,
        "title": page.title,
        "text": page.text,
        "excerpt": page.excerpt,
    }


def _cmd_selftest() -> dict:
    import os
    import subprocess as sp
    from pathlib import Path

    checks: dict[str, bool] = {}

    # 1. Writing outside our working/scratch directory should be BLOCKED.
    forbidden_path = Path.home() / f".airlock-selftest-{os.getpid()}"
    try:
        forbidden_path.write_text("pwned")
        checks["blocks_writes_outside_scratch"] = False
        forbidden_path.unlink(missing_ok=True)
    except OSError:
        checks["blocks_writes_outside_scratch"] = True

    # 2. Writing inside our working/scratch directory should be ALLOWED.
    try:
        scratch_file = Path.cwd() / "selftest-write.tmp"
        scratch_file.write_text("ok")
        scratch_file.unlink()
        checks["allows_writes_in_scratch"] = True
    except OSError:
        checks["allows_writes_in_scratch"] = False

    # 3. Spawning an unrelated binary should be BLOCKED.
    try:
        sp.run(["/bin/echo", "pwned"], capture_output=True, timeout=2)
        checks["blocks_process_exec"] = False
    except (OSError, sp.SubprocessError):
        checks["blocks_process_exec"] = True

    # 4. Reading sensitive directories outside our allowed paths should be BLOCKED.
    ssh_dir = Path.home() / ".ssh"
    if not ssh_dir.exists():
        checks["blocks_reading_ssh_dir"] = None  # inconclusive: nothing to test
    else:
        try:
            list(ssh_dir.iterdir())
            checks["blocks_reading_ssh_dir"] = False
        except OSError:
            checks["blocks_reading_ssh_dir"] = True

    return {"ok": True, "checks": checks}


def main() -> None:
    _apply_self_limits()

    args = sys.argv[1:]
    if not args:
        print(json.dumps({"ok": False, "error": "no command given"}))
        return

    command, *rest = args
    if command == "fetch" and rest:
        result = _cmd_fetch(rest[0])
    elif command == "selftest":
        result = _cmd_selftest()
    else:
        result = {"ok": False, "error": f"unknown command: {command!r}"}

    print(json.dumps(result))


if __name__ == "__main__":
    main()
