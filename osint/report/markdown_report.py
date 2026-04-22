"""
osint/report/markdown_report.py — Exporta relatório em Markdown (estilo pentest)
"""

from __future__ import annotations

from pathlib import Path

from osint.models import OSINTReport, SecurityResult


class MarkdownReporter:
    def __init__(self, report: OSINTReport, output_dir: Path) -> None:
        self.report     = report
        self.output_dir = output_dir

    def save(self) -> Path:
        ts       = self.report.started_at.strftime("%Y%m%d_%H%M%S")
        target   = self.report.target.value.replace("/", "_")
        filename = f"osint_{target}_{ts}.md"
        path     = self.output_dir / filename
        path.write_text(self._render(), encoding="utf-8")
        return path

    def _render(self) -> str:
        r   = self.report
        dur = r.duration_seconds()
        lines: list[str] = []

        # Header
        lines += [
            "# OSINT Collector v2.0 — Relatório de Reconhecimento",
            "",
            f"> **Gerado por:** OSINT Collector v2.0 | github.com/felipeds-cdc  ",
            f"> **Alvo:** `{r.target.value}` ({r.target.type.value})  ",
            f"> **Início:** {r.started_at.strftime('%Y-%m-%d %H:%M:%S')}  ",
            f"> **Duração:** {f'{dur:.1f}s' if dur else 'N/A'}  ",
            f"> **Módulos executados:** {', '.join(r.modules_run)}  ",
            "",
            "> ⚠️ **CONFIDENCIAL** — Use apenas em ambientes com autorização explícita.  ",
            "> Lei 12.737/2012 | LGPD | Marco Civil da Internet",
            "",
            "---",
            "",
            "## Índice",
            "",
        ]

        sections = self._sections()
        for i, (title, _) in enumerate(sections, 1):
            anchor = title.lower().replace(" ", "-").replace("/", "")
            lines.append(f"{i}. [{title}](#{anchor})")
        lines += ["", "---", ""]

        for title, content in sections:
            lines += [f"## {title}", "", content, "", "---", ""]

        lines += [
            "## Aviso Legal",
            "",
            "Este relatório foi gerado automaticamente pela ferramenta **OSINT Collector v2.0**.",
            "As informações contidas são de caráter educacional e devem ser utilizadas",
            "exclusivamente em ambientes com autorização prévia e explícita do proprietário.",
            "",
            "**Legislação aplicável:**",
            "- Lei nº 12.737/2012 (Lei Carolina Dieckmann)",
            "- Lei nº 13.709/2018 (LGPD)",
            "- Lei nº 12.965/2014 (Marco Civil da Internet)",
            "- Art. 171 do Código Penal Brasileiro (Estelionato)",
            "",
        ]

        return "\n".join(lines)

    def _sections(self) -> list[tuple[str, str]]:
        r = self.report
        out: list[tuple[str, str]] = []

        # Domínio
        if r.domain:
            d  = r.domain
            md = [
                f"| Campo | Valor |",
                f"|-------|-------|",
                f"| Domínio | `{d.domain}` |",
                f"| IP | `{d.ip or 'N/A'}` |",
                f"| Reverse DNS | `{d.reverse_dns or 'N/A'}` |",
            ]
            if d.whois:
                md += ["", "**WHOIS:**", ""]
                for k, v in d.whois.items():
                    md.append(f"- **{k}:** {v}")
            out.append(("Informações do Domínio", "\n".join(md)))

        # DNS
        if r.dns and r.dns.records:
            md = []
            for rtype, records in r.dns.records.items():
                md.append(f"**{rtype}:**")
                for rec in records:
                    md.append(f"  - `{rec}`")
                md.append("")
            out.append(("Enumeração DNS", "\n".join(md)))

        # Subdomínios
        if r.subdomains and r.subdomains.found:
            md = [f"**Total encontrado:** {r.subdomains.total}", ""]
            md += ["| Subdomínio | IP |", "|------------|-----|"]
            for s in r.subdomains.found[:100]:
                md.append(f"| `{s['host']}` | `{s['ip']}` |")
            if r.subdomains.total > 100:
                md.append(f"\n_... e mais {r.subdomains.total - 100} subdomínios (ver JSON)_")
            out.append(("Subdomínios", "\n".join(md)))

        # crt.sh
        if r.crtsh and r.crtsh.subdomains:
            md = [f"**Total via CT Logs:** {r.crtsh.total}", ""]
            for s in r.crtsh.subdomains[:80]:
                md.append(f"- `{s}`")
            if r.crtsh.total > 80:
                md.append(f"\n_... e mais {r.crtsh.total - 80} (ver JSON)_")
            out.append(("Certificate Transparency (crt.sh)", "\n".join(md)))

        # HTTP
        if r.http:
            h  = r.http
            md = [
                f"| Campo | Valor |",
                f"|-------|-------|",
                f"| URL | `{h.url}` |",
                f"| Status | `{h.status_code}` |",
                f"| Servidor | `{h.server or 'N/A'}` |",
            ]
            if h.technologies:
                md += ["", f"**Tecnologias detectadas:** {', '.join(h.technologies)}", ""]
            if h.redirect_chain:
                md += ["", "**Redirect chain:**"]
                for u in h.redirect_chain:
                    md.append(f"  - `{u}`")
                md.append("")
            if h.security_headers:
                md += ["", "**Security Headers:**", "", "| Header | Status |", "|--------|--------|"]
                for header, val in h.security_headers.items():
                    icon = "✅" if val != "AUSENTE" else "❌"
                    md.append(f"| `{header}` | {icon} {val[:60] if val != 'AUSENTE' else '**AUSENTE**'} |")
            if h.cookie_issues:
                md += ["", "**Problemas em cookies:**"]
                for issue in h.cookie_issues:
                    md.append(f"- ⚠️ {issue}")
            out.append(("Headers HTTP e Tecnologias", "\n".join(md)))

        # SSL
        if r.ssl:
            s  = r.ssl
            md = [
                f"| Campo | Valor |",
                f"|-------|-------|",
                f"| Subject | `{s.subject or 'N/A'}` |",
                f"| Emissor | `{s.issuer or 'N/A'}` |",
                f"| Válido até | `{s.valid_until or 'N/A'}` |",
                f"| Dias restantes | `{s.days_left or 'N/A'}` |",
                f"| TLS Version | `{s.version or 'N/A'}` |",
                f"| Cipher | `{s.cipher or 'N/A'}` |",
                f"| Self-signed | {'⚠️ Sim' if s.self_signed else 'Não'} |",
                f"| Expirado | {'❌ Sim' if s.expired else '✅ Não'} |",
            ]
            if s.san_names:
                md += ["", "**SAN Names:**"]
                for name in s.san_names[:20]:
                    md.append(f"- `{name}`")
            out.append(("Certificado SSL/TLS", "\n".join(md)))

        # Emails
        if r.emails:
            e  = r.emails
            md = []
            if e.whois_emails:
                md += ["**Emails no WHOIS:**"]
                for email in e.whois_emails:
                    md.append(f"- `{email}`")
                md.append("")
            if e.found_in_files:
                md += ["**Emails em arquivos expostos:**"]
                for email in e.found_in_files:
                    md.append(f"- `{email}`")
                md.append("")
            if e.patterns:
                md += ["**Padrões corporativos prováveis:**"]
                for p in e.patterns[:10]:
                    md.append(f"- `{p}`")
            out.append(("Emails e Contatos", "\n".join(md)))

        # GeoIP
        if r.geoip:
            g  = r.geoip
            md = [
                f"| Campo | Valor |",
                f"|-------|-------|",
                f"| IP | `{g.ip}` |",
                f"| Cidade | {g.city or 'N/A'} |",
                f"| Região | {g.region or 'N/A'} |",
                f"| País | {g.country or 'N/A'} |",
                f"| Org/ASN | `{g.org or 'N/A'}` |",
                f"| Timezone | {g.timezone or 'N/A'} |",
            ]
            if g.maps_url:
                md += ["", f"[📍 Ver no Google Maps]({g.maps_url})"]
            if g.infrastructure:
                md += ["", f"⚠️ **Infraestrutura detectada:** {g.infrastructure}"]
            out.append(("Geolocalização e ASN", "\n".join(md)))

        # Arquivos expostos
        if r.files and r.files.exposed:
            md = [f"**Total de arquivos expostos:** {len(r.files.exposed)}", ""]
            for f in r.files.exposed:
                md.append(f"- ❗ [`{f.url}`]({f.url}) — {f.size or '?'} bytes")
                for email in f.emails:
                    md.append(f"  - Email: `{email}`")
            out.append(("Arquivos Sensíveis Expostos", "\n".join(md)))

        # Segurança
        if r.security:
            s  = r.security
            score_label = {0: "🟢 Baixa", 1: "🟡 Moderada", 2: "🔴 Alta"}.get(s.score, "N/A")
            md = [
                f"**Score de exposição:** {score_label}",
                "",
                f"| Check | Status |",
                f"|-------|--------|",
                f"| SPF | {'✅ Configurado' if s.spf else '❌ Ausente'} |",
                f"| DMARC | {'✅ Configurado' if s.dmarc else '❌ Ausente'} |",
                f"| DKIM | {'✅ Configurado' if s.dkim else '❌ Ausente'} |",
                f"| HTTPS | {'✅ Disponível' if s.https else '❌ Indisponível'} |",
            ]
            if s.issues:
                md += ["", "**Problemas identificados:**"]
                for issue in s.issues:
                    md.append(f"- ⚠️ {issue}")
            out.append(("Análise de Segurança", "\n".join(md)))

        # Redes sociais
        if r.social:
            md = ["**Perfis prováveis:**", ""]
            for platform, url in r.social.profiles.items():
                md.append(f"- [{platform}]({url})")
            md += ["", "**Google Dorks para investigação:**", ""]
            for dork in r.social.dorks:
                md.append(f"```\n{dork}\n```")
            out.append(("Redes Sociais e Dorks", "\n".join(md)))

        # Shodan
        if r.shodan and (r.shodan.ports or r.shodan.vulns):
            s  = r.shodan
            md = [
                f"| Campo | Valor |",
                f"|-------|-------|",
                f"| Org | {s.org or 'N/A'} |",
                f"| OS | {s.os or 'N/A'} |",
                f"| Portas abertas | {', '.join(map(str, s.ports)) or 'N/A'} |",
            ]
            if s.vulns:
                md += ["", "**CVEs detectados:**"]
                for cve in s.vulns:
                    md.append(f"- 🔴 `{cve}`")
            if s.banners:
                md += ["", "**Banners de serviço:**", ""]
                for b in s.banners[:5]:
                    md.append(f"- Porta `{b.get('port')}` — {b.get('product', 'N/A')} {b.get('version', '')}")
            out.append(("Shodan Intelligence", "\n".join(md)))

        # Phone
        if r.phone:
            p  = r.phone
            md = [
                f"| Campo | Valor |",
                f"|-------|-------|",
                f"| Número (E.164) | `{p.formatted_e164 or p.raw_number}` |",
                f"| Internacional | `{p.formatted_intl or 'N/A'}` |",
                f"| País | `{p.region_code or 'N/A'}` (código +{p.country_code}) |",
                f"| Localização | {p.location or 'N/A'} |",
                f"| Operadora | {p.carrier or 'N/A'} |",
                f"| Timezone | {p.timezone or 'N/A'} |",
                f"| Tipo | {p.number_type or 'N/A'} |",
                f"| Válido | {'✅' if p.is_valid else '❌'} |",
            ]
            out.append(("Análise de Telefone", "\n".join(md)))

        # Username
        if r.username:
            u  = r.username
            md = [f"**Username:** `{u.username}`", ""]
            if u.found:
                md += [f"**Encontrado em {len(u.found)} plataforma(s):**", ""]
                for platform, url in u.found.items():
                    md.append(f"- ✅ [{platform}]({url})")
            if u.not_found:
                md += ["", f"**Não encontrado em:** {', '.join(u.not_found)}"]
            out.append(("Username Tracker", "\n".join(md)))

        return out
