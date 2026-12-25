"""Typer CLI launcher for LocalProd."""

from __future__ import annotations

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel

from localprod import __version__
from localprod.api.app import create_app

app = typer.Typer(
    name="localprod",
    help="Lightweight local production parity tester for web frameworks.",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def main() -> None:
    """LocalProd command-line interface."""


@app.command()
def ui(
    host: str = typer.Option(
        "127.0.0.1",
        "--host",
        help="Loopback host interface to bind (default: 127.0.0.1).",
    ),
    port: int = typer.Option(
        8787,
        "--port",
        min=1,
        max=65535,
        help="TCP port for the Mission Control Web UI.",
    ),
) -> None:
    """Launch the LocalProd Mission Control Web UI on loopback."""
    if host not in {"127.0.0.1", "localhost"}:
        console.print(
            f"[bold red]Refusing non-loopback bind host '{host}'.[/bold red] "
            "Use 127.0.0.1 or localhost."
        )
        raise typer.Exit(code=2)

    url = f"http://{host}:{port}"
    console.print(
        Panel.fit(
            f"[bold cyan]LocalProd v{__version__}[/bold cyan]\n"
            f"Mission Control UI: [bold green]{url}[/bold green]\n"
            "[dim]Offline-first · Loopback-only · Press Ctrl+C to stop[/dim]",
            border_style="cyan",
        )
    )
    fastapi_app = create_app(host=host, port=port, persist_token=True)
    uvicorn.run(fastapi_app, host=host, port=port)
