#!/usr/bin/env python3
"""
OSINT Collector v2.0 — CLI Entry Point
Autor: Felipe Diassis | github.com/felipeds-cdc
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from osint.config import Config, OutputFormat
from osint.models import OSINTReport, Target, TargetType
from osint.runner import Runner
from osint.report.json_report import JSONReporter
from osint.report.markdown_report import MarkdownReporter
from osint.report.text_report import TextReporter
from osint.utils.validators import parse_target

app = typer.Typer(
    name="osint",
    help="OSINT Collector v2.0 — Reconhecimento passivo/ativo para ambientes autorizados.",
    add_completion=False,
    rich_markup_mode="rich",
)

console = Console(stderr=True)


BANNER = """
[cyan bold]
 ██████╗ ███████╗██╗███╗   ██╗████████╗     ██████╗ ██████╗ 
██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝    ██╔════╝██╔════╝ 
██║   ██║███████╗██║██╔██╗ ██║   ██║       ██║     ██║      
██║   ██║╚════██║██║██║╚██╗██║   ██║       ██║     ██║      
╚██████╔╝███████║██║██║ ╚████║   ██║       ╚██████╗╚██████╗ 
 ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝        ╚═════╝ ╚═════╝[/cyan bold]
[dim]         OSINT Collector v2.0 | github.com/felipeds-cdc[/dim]
[yellow]  ⚠  Use apenas em ambientes com autorização explícita.[/yellow]
[dim]     Lei 12.737/2012 | LGPD | Marco Civil da Internet[/dim]
"""


def version_callback(value: bool) -> None:
    if value:
        console.print("[cyan bold]OSINT Collector[/cyan bold] [green]v2.0.0[/green]")
        raise typer.Exit()


@app.command()
def scan(
    target: str = typer.Argument(..., help="Domínio, IP ou número de telefone alvo."),
    modules: Optional[str] = typer.Option(
        None,
        "--modules", "-m",
        help="Módulos a executar separados por vírgula. Ex: dns,ssl,emails\n"
             "Disponíveis: domain, dns, subdomains, http, emails, geoip, files, social, security, ssl, phone, username, shodan, crtsh",
    ),
    exclude: Optional[str] = typer.Option(
        None,
        "--exclude", "-e",
        help="Módulos a pular. Ex: shodan,social",
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output", "-o",
        help="Diretório de saída dos relatórios. Padrão: ./reports/",
    ),
    fmt: Optional[str] = typer.Option(
        "all",
        "--format", "-f",
        help="Formato do relatório: json | md | txt | all",
    ),
    wordlist: Optional[Path] = typer.Option(
        None,
        "--wordlist", "-w",
        help="Wordlist para força bruta de subdomínios.",
    ),
    threads: int = typer.Option(
        100,
        "--threads", "-t",
        help="Número de threads para operações paralelas.",
        min=1,
        max=500,
    ),
    timeout: int = typer.Option(
        10,
        "--timeout",
        help="Timeout em segundos por requisição.",
        min=1,
        max=60,
    ),
    shodan_key: Optional[str] = typer.Option(
        None,
        "--shodan-key",
        envvar="SHODAN_API_KEY",
        help="API key do Shodan (ou via env SHODAN_API_KEY).",
        show_default=False,
    ),
    hibp_key: Optional[str] = typer.Option(
        None,
        "--hibp-key",
        envvar="HIBP_API_KEY",
        help="API key do HaveIBeenPwned (ou via env HIBP_API_KEY).",
        show_default=False,
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suprime output no terminal."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Output detalhado com debug."),
    no_banner: bool = typer.Option(False, "--no-banner", help="Suprime o banner de abertura."),
    version: Optional[bool] = typer.Option(
        None, "--version", "-V", callback=version_callback, is_eager=True
    ),
) -> None:
    """
    Executa reconhecimento OSINT completo sobre um alvo autorizado.

    [bold]Exemplos:[/bold]

      osint scan exemplo.com

      osint scan exemplo.com --modules dns,ssl,emails --format json

      osint scan 192.168.1.1 --modules geoip,shodan --shodan-key XXXX

      osint scan +5511999999999 --modules phone

      osint scan exemplo.com --exclude shodan,social --output ./pentest/recon/
    """
    if not no_banner and not quiet:
        console.print(BANNER)

    # Resolve output dir
    out_dir = output or Path("./reports")
    out_dir.mkdir(parents=True, exist_ok=True)

    # Parse formato
    try:
        output_format = OutputFormat(fmt.lower())
    except ValueError:
        console.print(f"[red]Formato inválido: {fmt}. Use: json | md | txt | all[/red]")
        raise typer.Exit(1)

    # Parse target
    try:
        parsed_target = parse_target(target)
    except ValueError as exc:
        console.print(f"[red]Alvo inválido: {exc}[/red]")
        raise typer.Exit(1)

    # Build config
    config = Config(
        modules=modules.split(",") if modules else None,
        exclude=exclude.split(",") if exclude else [],
        output_dir=out_dir,
        output_format=output_format,
        wordlist=wordlist,
        threads=threads,
        timeout=timeout,
        shodan_key=shodan_key,
        hibp_key=hibp_key,
        quiet=quiet,
        verbose=verbose,
    )

    # Run
    runner = Runner(config=config, console=console)
    try:
        report: OSINTReport = asyncio.run(runner.run(parsed_target))
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrompido pelo usuário.[/yellow]")
        raise typer.Exit(0)

    # Save reports
    reporters = {
        OutputFormat.JSON: JSONReporter,
        OutputFormat.MD: MarkdownReporter,
        OutputFormat.TXT: TextReporter,
    }

    saved: list[Path] = []

    if output_format == OutputFormat.ALL:
        for rep_cls in reporters.values():
            path = rep_cls(report, out_dir).save()
            saved.append(path)
    else:
        path = reporters[output_format](report, out_dir).save()
        saved.append(path)

    if not quiet:
        console.print("\n[bold green]Relatórios salvos:[/bold green]")
        for p in saved:
            console.print(f"  [cyan]→[/cyan] {p}")


@app.command()
def phone(
    number: str = typer.Argument(..., help="Número no formato E.164. Ex: +5511999999999"),
    fmt: str = typer.Option("txt", "--format", "-f"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """Analisa um número de telefone (operadora, região, timezone, tipo)."""
    target = Target(value=number, type=TargetType.PHONE)
    out_dir = output or Path("./reports")
    out_dir.mkdir(parents=True, exist_ok=True)

    config = Config(
        modules=["phone"],
        output_dir=out_dir,
        output_format=OutputFormat(fmt),
        quiet=quiet,
    )
    runner = Runner(config=config, console=console)
    report = asyncio.run(runner.run(target))
    TextReporter(report, out_dir).save()


@app.command()
def username(
    handle: str = typer.Argument(..., help="Username a pesquisar nas redes sociais."),
    fmt: str = typer.Option("txt", "--format", "-f"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """Busca um username em múltiplas plataformas sociais."""
    target = Target(value=handle, type=TargetType.USERNAME)
    out_dir = output or Path("./reports")
    out_dir.mkdir(parents=True, exist_ok=True)

    config = Config(
        modules=["username"],
        output_dir=out_dir,
        output_format=OutputFormat(fmt),
        quiet=quiet,
    )
    runner = Runner(config=config, console=console)
    report = asyncio.run(runner.run(target))
    TextReporter(report, out_dir).save()


def main() -> None:
    app()


if __name__ == "__main__":
    main()
