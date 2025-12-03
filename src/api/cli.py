"""Command-line interface for RedFlow."""
from typing import List, Optional

import typer

from src.graph.runner import run_pentest

app = typer.Typer(
    name="redflow",
    help="AI-Orchestrated Pentesting Operator",
)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target IP, domain, or CIDR"),
    scope: Optional[List[str]] = typer.Option(
        None,
        "--scope",
        "-s",
        help="Allowed scope (can specify multiple). Defaults to target only.",
    ),
    auto_approve: bool = typer.Option(
        False,
        "--auto-approve",
        "-y",
        help="Auto-approve human gates (for testing)",
    ),
):
    """
    Run a penetration test against the target.
    """
    if scope is None:
        scope = [target]

    typer.echo(f"Starting pentest against: {target}")
    typer.echo(f"Scope: {scope}")
    typer.echo(f"Auto-approve: {auto_approve}")
    typer.echo("-" * 40)

    result = run_pentest(
        target=target,
        scope=scope,
        auto_approve=auto_approve,
    )

    typer.echo("-" * 40)
    typer.echo(f"Final phase: {result['phase']}")
    typer.echo(f"Findings: {len(result['findings'])}")
    typer.echo(f"Credentials: {len(result['credentials'])}")


@app.command()
def lab():
    """
    Show instructions for setting up the lab environment.
    """
    typer.echo("Lab Setup Instructions")
    typer.echo("=" * 40)
    typer.echo()
    typer.echo("1. Start the lab environment:")
    typer.echo("   docker-compose -f lab/docker-compose.yml up -d")
    typer.echo()
    typer.echo("2. Wait for services to be healthy:")
    typer.echo("   docker-compose -f lab/docker-compose.yml ps")
    typer.echo()
    typer.echo("3. Setup DVWA:")
    typer.echo("   - Open http://localhost:8080")
    typer.echo("   - Login: admin / password")
    typer.echo("   - Click 'Create / Reset Database'")
    typer.echo("   - Set Security Level to 'Low'")
    typer.echo()
    typer.echo("4. Run a test scan:")
    typer.echo("   python -m src scan 127.0.0.1 --auto-approve")


if __name__ == "__main__":
    app()
