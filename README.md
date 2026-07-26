# airlock 🔒

*Fetch untrusted URLs inside an OS-sandboxed child process — zero trust, minimal attack surface.*

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Every "just fetch the URL and parse the HTML" tool trusts its HTML parser with
full access to your filesystem, your SSH keys, and your ability to spawn new
processes. `airlock` doesn't: it fetches and extracts content **inside a
separate, OS-sandboxed process**, and only a single sanitized JSON line ever
crosses back into the trusted parent.

## Why this exists

Browsing tools spend a lot of effort on rendering and almost none on the
question a security-first browser like **FreeDom** puts front and center:
what happens if the thing parsing untrusted input is itself compromised? Most
tools answer "nothing stops it." `airlock` is a small, focused answer to that
question applied to one operation — fetching and extracting a page — instead
of a whole browser.

## What's actually enforced

On macOS, `airlock` runs the fetch/parse worker under the **Seatbelt**
sandbox (`sandbox-exec`) with a deny-by-default profile that only allows:

- executing the current Python interpreter (nothing else)
- reading the Python installation itself
- reading and writing inside a private, per-run scratch directory
- outbound network access (needed to actually fetch pages)

Everything else — reading `~/.ssh`, writing anywhere outside the scratch
directory, spawning `/bin/sh` or any other binary — is denied by the OS
itself, not by application-level checks.

On other platforms there's no equivalent OS sandbox available without extra
system dependencies, so `airlock` falls back to POSIX resource limits
(`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NPROC=0`) applied by the worker to
itself. That still blocks spawning new processes and runaway CPU/memory use,
but it does **not** confine the filesystem. Run `airlock selftest` to see
exactly which protections are active on your machine — it actually attempts
each forbidden operation and reports whether it was blocked, rather than
just asserting it.

```
$ airlock selftest
╭──────────────────────────────────╮
│ Sandbox backend: seatbelt        │
╰──────────────────────────────────╯
  Blocks writes outside scratch dir: yes
  Allows writes inside scratch dir: yes
  Blocks spawning other processes: yes
  Blocks reading ~/.ssh: yes
```

## Install

```bash
git clone https://github.com/abdulkhaliqfarah/airlock.git
cd airlock
uv venv && source .venv/bin/activate
uv pip install -e .
```

## Usage

```bash
airlock fetch https://example.com/some-article   # sandboxed fetch + extract
airlock fetch https://example.com/article --json # structured output
airlock selftest                                  # prove the sandbox actually works
airlock show-profile                              # print the exact Seatbelt profile used
```

## How it works

1. **`sandbox.py`** — builds a per-run Seatbelt profile scoped to a fresh
   temp directory and spawns `python -m airlock.worker` under
   `sandbox-exec` (macOS), or plain `subprocess.run` elsewhere.
2. **`worker.py`** — runs *inside* the sandbox. The first thing it does,
   before importing anything else, is impose resource limits on itself.
   It only ever prints one JSON line to stdout.
3. **`extract.py`** — `httpx` fetches the page, `trafilatura` pulls out the
   readable content — all inside the sandboxed child.
4. **`cli.py`** — the trusted parent process. It never touches the raw
   HTML or the network directly; it only ever reads the one JSON line the
   child produced, with a timeout and an output-size cap.

## Development

```bash
uv pip install -e ".[dev]"
pytest
ruff check .
```

## License

MIT © Abdulkhaliq Farah — see [LICENSE](LICENSE).
