"""
osint/runner.py — Orquestrador assíncrono de módulos
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from osint.config import Config
from osint.models import OSINTReport, Target, TargetType

# Importações dos módulos
from osint.modules.domain    import run as run_domain
from osint.modules.dns       import run as run_dns
from osint.modules.subdomains import run as run_subdomains
from osint.modules.http      import run as run_http
from osint.modules.emails    import run as run_emails
from osint.modules.geoip     import run as run_geoip
from osint.modules.files     import run as run_files
from osint.modules.social    import run as run_social
from osint.modules.security  import run as run_security
from osint.modules.ssl       import run as run_ssl
from osint.modules.phone     import run as run_phone
from osint.modules.username  import run as run_username
from osint.modules.shodan    import run as run_shodan
from osint.modules.crtsh     import run as run_crtsh

# Mapa módulo → função
MODULE_MAP: dict[str, Any] = {
    "domain":     run_domain,
    "dns":        run_dns,
    "subdomains": run_subdomains,
    "http":       run_http,
    "emails":     run_emails,
    "geoip":      run_geoip,
    "files":      run_files,
    "social":     run_social,
    "security":   run_security,
    "ssl":        run_ssl,
    "phone":      run_phone,
    "username":   run_username,
    "shodan":     run_shodan,
    "crtsh":      run_crtsh,
}

# Módulos que dependem de outros (rodam em sequência)
# domain → geoip, http, ssl, security, emails (precisam do IP resolvido)
# O restante pode rodar em paralelo após domain
SEQUENTIAL_FIRST = ["domain"]
PARALLEL_AFTER   = [
    "dns", "subdomains", "http", "emails",
    "geoip", "files", "social", "security",
    "ssl", "crtsh", "shodan",
]
INDEPENDENT      = ["phone", "username"]


class Runner:
    def __init__(self, config: Config, console: Console) -> None:
        self.config  = config
        self.console = console

    async def run(self, target: Target) -> OSINTReport:
        report  = OSINTReport(target=target)
        modules = self.config.resolve_modules(target.type.value)

        if not self.config.quiet:
            self._print_target_info(target, modules)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=self.console,
            transient=True,
            disable=self.config.quiet,
        ) as progress:
            task = progress.add_task("[cyan]Coletando...", total=len(modules))

            # 1. Módulos independentes (phone, username)
            indep = [m for m in modules if m in INDEPENDENT]
            await self._run_group(indep, target, report, progress, task)

            # 2. Módulos de domínio primeiro (resolvem IP base)
            seq = [m for m in modules if m in SEQUENTIAL_FIRST]
            await self._run_group(seq, target, report, progress, task)

            # 3. Paralelo: todos os módulos restantes
            par = [m for m in modules if m in PARALLEL_AFTER and m not in seq]
            await self._run_parallel(par, target, report, progress, task)

        report.finished_at = datetime.now()
        report.modules_run = modules

        if not self.config.quiet:
            self._print_summary(report)

        return report

    async def _run_group(
        self,
        modules: list[str],
        target: Target,
        report: OSINTReport,
        progress: Progress,
        task: Any,
    ) -> None:
        for mod_name in modules:
            await self._exec_module(mod_name, target, report)
            progress.advance(task)

    async def _run_parallel(
        self,
        modules: list[str],
        target: Target,
        report: OSINTReport,
        progress: Progress,
        task: Any,
    ) -> None:
        semaphore = asyncio.Semaphore(min(self.config.threads, len(modules) or 1))

        async def bounded(mod_name: str) -> None:
            async with semaphore:
                await self._exec_module(mod_name, target, report)
                progress.advance(task)

        await asyncio.gather(*[bounded(m) for m in modules], return_exceptions=True)

    async def _exec_module(
        self,
        mod_name: str,
        target: Target,
        report: OSINTReport,
    ) -> None:
        func = MODULE_MAP.get(mod_name)
        if not func:
            return
        try:
            result = await func(target=target, config=self.config, report=report)
            if result is not None:
                setattr(report, mod_name, result)
        except Exception as exc:
            if self.config.verbose:
                self.console.print(f"[red][{mod_name}] Erro: {exc}[/red]")

    def _print_target_info(self, target: Target, modules: list[str]) -> None:
        table = Table(box=None, show_header=False, padding=(0, 2))
        table.add_column(style="dim")
        table.add_column(style="cyan bold")
        table.add_row("Alvo",    target.value)
        table.add_row("Tipo",    target.type.value)
        table.add_row("Módulos", ", ".join(modules))
        table.add_row("Output",  str(self.config.output_dir))
        self.console.print(table)
        self.console.print()

    def _print_summary(self, report: OSINTReport) -> None:
        dur = report.duration_seconds()
        self.console.print(
            f"\n[bold green]✓ Concluído em {dur:.1f}s[/bold green] "
            f"— {len(report.modules_run)} módulo(s) executado(s)"
        )
