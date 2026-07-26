"""Command line interface for airlock."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel

from airlock.sandbox import (
    SandboxError,
    _build_seatbelt_profile,
    _seatbelt_available,
    run_sandboxed,
)

app = typer.Typer(
    name="airlock",
    help="Fetch untrusted URLs inside an OS-sandboxed child process.",
    no_args_is_help=True,
)
console = Console()

_CHECK_LABELS = {
    "blocks_writes_outside_scratch": "Blocks writes outside scratch dir",
    "allows_writes_in_scratch": "Allows writes inside scratch dir",
    "blocks_process_exec": "Blocks spawning other processes",
    "blocks_reading_ssh_dir": "Blocks reading ~/.ssh",
}


@app.command()
def fetch(
    url: str = typer.Argument(..., help="The URL to fetch, sandboxed."),
    json: bool = typer.Option(False, "--json", help="Print structured JSON instead of text."),
) -> None:
    """Fetch a URL inside the sandbox and print the sanitized result."""
    try:
        result = run_sandboxed(["fetch", url])
    except SandboxError as exc:
        console.print(f"[bold red]error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    data = result.data
    if json:
        console.print_json(data=data)
        return

    if not data.get("ok"):
        console.print(f"[bold red]error:[/bold red] {data.get('error')}")
        raise typer.Exit(code=1)

    console.print(f"[dim]sandbox backend: {result.sandbox_backend}[/dim]")
    console.rule(f"[bold]{data['title']}")
    console.print(data["text"])


@app.command()
def selftest() -> None:
    """Run the sandbox self-test and report which protections are actually active."""
    try:
        result = run_sandboxed(["selftest"])
    except SandboxError as exc:
        console.print(f"[bold red]error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(Panel(f"Sandbox backend: [bold]{result.sandbox_backend}[/bold]"))
    checks = result.data.get("checks", {})
    for key, label in _CHECK_LABELS.items():
        value = checks.get(key)
        symbol = {True: "[green]yes[/green]", False: "[red]NO[/red]"}.get(
            value, "[yellow]n/a[/yellow]"
        )
        console.print(f"  {label}: {symbol}")


@app.command("show-profile")
def show_profile() -> None:
    """Print the exact Seatbelt sandbox profile that would be used on this machine."""
    if not _seatbelt_available():
        console.print(
            "[yellow]No OS sandbox available on this platform \u2014 falling back to "
            "resource limits only.[/yellow]"
        )
        raise typer.Exit(code=0)

    console.print(_build_seatbelt_profile(Path("/tmp/airlock-example")))


if __name__ == "__main__":
    app()
