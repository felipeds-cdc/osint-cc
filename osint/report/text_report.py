"""
osint/report/text_report.py — Relatório texto formatado com Rich
"""

from __future__ import annotations

from pathlib import Path

from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from osint.models import OSINTReport


class TextReporter:
    def __init__(self, report: OSINTReport, output_dir: Path) -> None:
        self.report     = report
        self.output_dir = output_dir

    def save(self) -> Path:
        ts       = self.report.started_at.strftime("%Y%m%d_%H%M%S")
        target   = self.report.target.value.replace("/", "_")
        filename = f"osint_{target}_{ts}.txt"
        path     = self.output_dir / filename

        console = Console(record=True, width=90)
        self._render(console)
        path.write_text(console.export_text(), encoding="utf-8")
        return path

    def print_to_console(self, console: Console) -> None:
        self._render(console)

    def _render(self, console: Console) -> None:
        r = self.report

        console.print(Panel(
            f"[bold cyan]OSINT Collector v2.0[/bold cyan]\n"
            f"Alvo: [bold]{r.target.value}[/bold] ({r.target.type.value})\n"
            f"Duração: {f'{r.duration_seconds():.1f}s' if r.duration_seconds() else 'N/A'} | "
            f"Módulos: {', '.join(r.modules_run)}",
            title="Relatório de Reconhecimento",
            border_style="cyan",
        ))

        # Domínio
        if r.domain and r.domain.ip:
            t = Table(title="Domínio", show_header=False, box=None)
            t.add_column(style="dim", width=20)
            t.add_column(style="green")
            t.add_row("Domínio", r.domain.domain)
            t.add_row("IP", r.domain.ip)
            t.add_row("Reverse DNS", r.domain.reverse_dns or "N/A")
            for k, v in list(r.domain.whois.items())[:6]:
                t.add_row(k, str(v)[:60])
            console.print(t)

        # DNS
        if r.dns and r.dns.records:
            t = Table(title="DNS", show_header=True)
            t.add_column("Tipo",    style="cyan",  width=8)
            t.add_column("Registro", style="green")
            for rtype, records in r.dns.records.items():
                for rec in records:
                    t.add_row(rtype, rec)
            console.print(t)

        # Subdomínios
        if r.subdomains and r.subdomains.found:
            t = Table(title=f"Subdomínios ({r.subdomains.total} encontrados)")
            t.add_column("Host",  style="green")
            t.add_column("IP",    style="cyan")
            for s in r.subdomains.found[:50]:
                t.add_row(s["host"], s["ip"])
            console.print(t)

        # crt.sh
        if r.crtsh and r.crtsh.subdomains:
            console.print(Panel(
                "\n".join(f"[green]{s}[/green]" for s in r.crtsh.subdomains[:30]),
                title=f"CT Logs — crt.sh ({r.crtsh.total} entradas)",
            ))

        # HTTP
        if r.http and r.http.url:
            h = r.http
            t = Table(title="HTTP", show_header=False, box=None)
            t.add_column(style="dim", width=22)
            t.add_column(style="green")
            t.add_row("URL",         h.url or "N/A")
            t.add_row("Status",      str(h.status_code or "N/A"))
            t.add_row("Servidor",    h.server or "N/A")
            t.add_row("Tecnologias", ", ".join(h.technologies) if h.technologies else "N/A")
            console.print(t)
            if h.security_headers:
                st = Table(title="Security Headers")
                st.add_column("Header",  style="cyan")
                st.add_column("Status")
                for header, val in h.security_headers.items():
                    icon = "[green]✓[/green]" if val != "AUSENTE" else "[red]✗ AUSENTE[/red]"
                    st.add_row(header, icon)
                console.print(st)

        # SSL
        if r.ssl and r.ssl.subject:
            s = r.ssl
            t = Table(title="SSL/TLS", show_header=False, box=None)
            t.add_column(style="dim", width=18)
            t.add_column(style="green")
            t.add_row("Subject",     s.subject or "N/A")
            t.add_row("Emissor",     s.issuer  or "N/A")
            t.add_row("Válido até",  s.valid_until or "N/A")
            t.add_row("Dias restantes", str(s.days_left or "N/A"))
            t.add_row("TLS",         s.version or "N/A")
            t.add_row("Cipher",      s.cipher  or "N/A")
            exp_txt = "[red]EXPIRADO[/red]" if s.expired else "[green]Válido[/green]"
            t.add_row("Status",      exp_txt)
            console.print(t)

        # Segurança
        if r.security:
            s = r.security
            score_color = {0: "green", 1: "yellow", 2: "red"}.get(s.score, "white")
            score_label = {0: "Baixa", 1: "Moderada", 2: "Alta"}.get(s.score, "N/A")
            lines = [f"[{score_color}]Score de exposição: {score_label}[/{score_color}]"]
            for issue in s.issues:
                lines.append(f"[yellow]⚠[/yellow] {issue}")
            console.print(Panel("\n".join(lines), title="Análise de Segurança"))

        # GeoIP
        if r.geoip and r.geoip.ip:
            g = r.geoip
            t = Table(title="Geolocalização", show_header=False, box=None)
            t.add_column(style="dim", width=14)
            t.add_column(style="green")
            t.add_row("IP",       g.ip or "N/A")
            t.add_row("Cidade",   g.city or "N/A")
            t.add_row("País",     f"{g.country} ({g.country_code})" if g.country else "N/A")
            t.add_row("Org/ASN",  g.org or "N/A")
            t.add_row("Timezone", g.timezone or "N/A")
            if g.maps_url:
                t.add_row("Maps", g.maps_url)
            if g.infrastructure:
                t.add_row("Infra", f"[yellow]{g.infrastructure}[/yellow]")
            console.print(t)

        # Arquivos expostos
        if r.files and r.files.exposed:
            t = Table(title=f"Arquivos Expostos ({len(r.files.exposed)})")
            t.add_column("URL",    style="red")
            t.add_column("Emails encontrados", style="yellow")
            for f in r.files.exposed:
                t.add_row(f.url, ", ".join(f.emails) or "—")
            console.print(t)

        # Shodan
        if r.shodan and (r.shodan.ports or r.shodan.vulns):
            s = r.shodan
            lines = [f"Org: {s.org or 'N/A'} | OS: {s.os or 'N/A'}"]
            if s.ports:
                lines.append(f"Portas: {', '.join(map(str, s.ports))}")
            if s.vulns:
                for v in s.vulns:
                    lines.append(f"[red]CVE: {v}[/red]")
            console.print(Panel("\n".join(lines), title="Shodan"))

        # Phone
        if r.phone and r.phone.is_possible:
            p = r.phone
            t = Table(title="Telefone", show_header=False, box=None)
            t.add_column(style="dim", width=22)
            t.add_column(style="green")
            t.add_row("E.164",      p.formatted_e164 or "N/A")
            t.add_row("Internacional", p.formatted_intl or "N/A")
            t.add_row("País",        f"{p.location} ({p.region_code})")
            t.add_row("Operadora",   p.carrier or "N/A")
            t.add_row("Timezone",    p.timezone or "N/A")
            t.add_row("Tipo",        p.number_type or "N/A")
            t.add_row("Válido",      "[green]Sim[/green]" if p.is_valid else "[red]Não[/red]")
            console.print(t)

        # Username
        if r.username:
            u = r.username
            if u.found:
                t = Table(title=f"Username: @{u.username} ({len(u.found)} encontrados)")
                t.add_column("Plataforma", style="cyan")
                t.add_column("URL",        style="green")
                for platform, url in u.found.items():
                    t.add_row(platform, url)
                console.print(t)

        # Emails
        if r.emails and (r.emails.whois_emails or r.emails.found_in_files):
            all_emails = list(set(r.emails.whois_emails + r.emails.found_in_files))
            console.print(Panel(
                "\n".join(f"[green]{e}[/green]" for e in all_emails),
                title=f"Emails Coletados ({len(all_emails)})",
            ))

        console.print(
            "\n[dim]⚠  Lei 12.737/2012 | LGPD — Use apenas em ambientes autorizados[/dim]\n"
        )
