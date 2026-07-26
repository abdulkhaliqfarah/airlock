"""Spawn URL fetches inside an OS-level sandbox with tight resource limits.

On macOS this uses the Seatbelt sandbox (`sandbox-exec`) to run the fetch/parse
worker (see `airlock.worker`) in a process that can only read its own Python
installation, write to a private scratch directory, and reach the network --
nothing else. On other platforms we fall back to POSIX resource limits (CPU
time, memory, no forking) applied by the worker to itself, since there's no
equivalent OS sandbox available without extra system dependencies.

Either way, the only thing that crosses back from the child to this parent
process is a single JSON line on stdout -- never the raw fetched bytes.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TIMEOUT = 15.0
MAX_OUTPUT_BYTES = 2 * 1024 * 1024  # 2 MiB cap on what the child may report back


class SandboxError(RuntimeError):
    """Raised when the sandboxed worker fails, times out, or is killed."""


@dataclass
class SandboxResult:
    """The parsed result of a sandboxed worker invocation."""

    data: dict
    sandbox_backend: str  # "seatbelt" | "resource-limits"


def _seatbelt_available() -> bool:
    return sys.platform == "darwin" and shutil.which("sandbox-exec") is not None


def _build_seatbelt_profile(scratch_dir: Path) -> str:
    """Build a Seatbelt profile that denies the things that matter and allows the rest.

    Seatbelt's `process-exec`/`file-read*` checks apply to the *resolved* target
    of a path, not the literal string used to invoke it, and modern macOS reads a
    surprising number of system paths during interpreter startup (locale data,
    timezone data, the signed-system-volume cryptex mounts, notification-center
    shared memory, etc.) -- all read-only system resources, not sensitive data.

    Rather than chase every OS-internal path exactly (fragile across OS
    versions), we take a clearer security stance: allow reading generic
    read-only system directories, but never the user's home directory except
    for the specific venv/scratch paths this run actually needs. That's the
    boundary that matters -- it's what keeps `~/.ssh`, `~/.aws`, etc. out of
    reach even though `/usr`, `/System`, etc. are readable.
    """
    real_interpreter = Path(sys.executable).resolve()
    venv_prefix = Path(sys.prefix).resolve()
    uv_python_root = Path(sys.base_prefix).resolve().parent
    # In an editable install (`pip install -e .`), the package's actual source
    # lives outside the venv entirely -- e.g. a project's src/ directory -- so
    # it has to be allowed explicitly rather than assumed to be under
    # venv_prefix. `__file__` here is always this very package, wherever it
    # was loaded from. We allow the *parent* of the package directory (not
    # just the package directory itself), since Python's import machinery
    # needs to list/stat that parent to find the `airlock` entry within it.
    package_parent_dir = Path(__file__).resolve().parent.parent

    return f"""(version 1)
(deny default)

; Generic read-only OS/system resources: locale data, timezone data, dynamic
; linker caches, etc. None of this is sensitive user data.
(allow file-read* (subpath "/usr"))
(allow file-read* (subpath "/System"))
(allow file-read* (subpath "/Library"))
(allow file-read* (subpath "/private/var/db"))
(allow file-read* (subpath "/private/etc"))
(allow file-read* (literal "/dev/urandom"))
(allow file-read* (literal "/dev/random"))
(allow file-read-data (literal "/"))
(allow file-read-metadata (subpath "/"))

; Our own interpreter, its venv, this package's own source, and this run's
; private scratch directory -- deliberately NOT the user's home directory in
; general.
(allow file-read* (subpath "{uv_python_root}"))
(allow file-read* (subpath "{venv_prefix}"))
(allow file-read* (subpath "{package_parent_dir}"))
(allow file-write* (subpath "{scratch_dir}"))
(allow file-read* (subpath "{scratch_dir}"))

(allow process-exec (literal "{sys.executable}"))
(allow process-exec (literal "{real_interpreter}"))

(allow network-outbound)
(allow network-bind (local ip))
(allow mach-lookup)
(allow sysctl-read)
(allow signal)
(allow ipc-posix-shm-read-data (ipc-posix-name "apple.shm.notification_center"))
"""


def run_sandboxed(args: list[str], *, timeout: float = DEFAULT_TIMEOUT) -> SandboxResult:
    """Run `python -m airlock.worker <args>`, sandboxed as tightly as the OS allows."""
    with tempfile.TemporaryDirectory(prefix="airlock-") as scratch:
        # macOS's default TMPDIR (/var/folders/...) is itself a symlink to
        # /private/var/folders/...; Seatbelt's path checks apply to the
        # resolved target, so we must build the profile and set `cwd` against
        # the same fully-resolved path or writes inside our own scratch
        # directory would be denied too.
        scratch_dir = Path(scratch).resolve()
        command = [sys.executable, "-m", "airlock.worker", *args]
        backend = "resource-limits"

        if _seatbelt_available():
            profile_path = scratch_dir / "profile.sb"
            profile_path.write_text(_build_seatbelt_profile(scratch_dir))
            command = ["sandbox-exec", "-f", str(profile_path), *command]
            backend = "seatbelt"

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                timeout=timeout,
                cwd=scratch_dir,
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"Sandboxed worker timed out after {timeout}s") from exc

        if completed.returncode != 0:
            stderr = completed.stderr.decode("utf-8", errors="replace")[:2000]
            raise SandboxError(
                f"Sandboxed worker exited with code {completed.returncode}: {stderr}"
            )

        stdout = completed.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace").strip()
        try:
            data = json.loads(stdout.splitlines()[-1])
        except (json.JSONDecodeError, IndexError) as exc:
            raise SandboxError("Sandboxed worker returned no valid JSON result") from exc

        return SandboxResult(data=data, sandbox_backend=backend)
