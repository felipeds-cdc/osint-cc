# OSINT Collector v2.0

> Ferramenta de reconhecimento passivo/ativo para profissionais de segurança ofensiva.  
> **Use apenas em ambientes com autorização explícita do proprietário do alvo.**

```
 ██████╗ ███████╗██╗███╗   ██╗████████╗     ██████╗ ██████╗
██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝    ██╔════╝██╔════╝
██║   ██║███████╗██║██╔██╗ ██║   ██║       ██║     ██║
██║   ██║╚════██║██║██║╚██╗██║   ██║       ██║     ██║
╚██████╔╝███████║██║██║ ╚████║   ██║       ╚██████╗╚██████╗
 ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝        ╚═════╝ ╚═════╝
         OSINT Collector v2.0 | github.com/felipeds-cdc
```

[![CI](https://github.com/felipeds-cdc/osint-collector/actions/workflows/ci.yml/badge.svg)](https://github.com/felipeds-cdc/osint-collector/actions)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

---

## Índice

1. [Visão Geral](#visão-geral)
2. [Fase do Pentest](#fase-do-pentest)
3. [Arquitetura](#arquitetura)
4. [Módulos](#módulos)
5. [Instalação](#instalação)
6. [Uso](#uso)
7. [Exemplos](#exemplos)
8. [Configuração de API Keys](#configuração-de-api-keys)
9. [Relatórios](#relatórios)
10. [Desenvolvimento](#desenvolvimento)
11. [Checklist de Melhorias](#checklist-de-melhorias)
12. [Aviso Legal](#aviso-legal)

---

## Visão Geral

O **OSINT Collector v2.0** evoluiu de um script monolítico para uma ferramenta instalável com arquitetura modular. As principais mudanças em relação ao v1.0:

| Dimensão | v1.0 (script) | v2.0 (ferramenta) |
|---|---|---|
| Execução | Serial, síncrona | Paralela, assíncrona (`asyncio`) |
| HTTP | `urllib` stdlib | `httpx` com HTTP/2 e retry |
| DNS | `subprocess dig` | `dnspython` + `aiodns` |
| WHOIS | `subprocess whois` | `python-whois` (puro Python) |
| CLI | `sys.argv` posicional | `typer` com flags, `--help`, envvars |
| Output | `.txt` hardcoded | JSON, Markdown, TXT com `--format` |
| Validação | Nenhuma | Pydantic v2 em todos os schemas |
| Testes | Nenhum | `pytest` + `pytest-asyncio` + CI/CD |
| Packaging | Arquivo solto | Pacote PyPI via `hatchling` |
| Módulos novos | 9 | 14 (+SSL, +Phone, +Username, +Shodan, +crt.sh) |

---

## Fase do Pentest

Esta ferramenta opera exclusivamente na **Fase 1: Reconnaissance** do ciclo de pentest.

```
┌─────────────────────────────────────────────────────────────────┐
│  PTES / MITRE ATT&CK — TA0043 Reconnaissance                    │
│                                                                  │
│  ┌──────────────────┐     ┌──────────────────────────────────┐  │
│  │  PASSIVE RECON   │     │         ACTIVE RECON             │  │
│  │  (sem contato    │     │  (pacotes chegam ao alvo)        │  │
│  │   com o alvo)    │     │                                  │  │
│  │                  │     │                                  │  │
│  │ • WHOIS          │     │ • Força bruta subdomínios        │  │
│  │ • DNS público    │     │ • AXFR (zone transfer)           │  │
│  │ • GeoIP          │     │ • Varredura de caminhos HTTP     │  │
│  │ • crt.sh logs    │     │ • SSL fingerprint                │  │
│  │ • Shodan/Censys  │     │ • HTTP headers direto            │  │
│  │ • Redes sociais  │     │                                  │  │
│  └──────────────────┘     └──────────────────────────────────┘  │
│                                                                  │
│  Técnicas MITRE: T1590, T1591, T1596, T1597, T1598             │
└─────────────────────────────────────────────────────────────────┘
```

O que vem **depois** desta ferramenta:
- **Fase 2 — Scanning:** Nmap, Masscan, Nessus
- **Fase 3 — Exploitation:** Metasploit, exploits manuais
- **Fase 4 — Post-Exploitation:** Privilege escalation, lateral movement
- **Fase 5 — Reporting:** Documentação dos achados com CVSS

---

## Arquitetura

```
osint_collector/
│
├── osint/                        # Pacote principal
│   ├── cli.py                    # Entrypoint Typer (comandos: scan, phone, username)
│   ├── config.py                 # Dataclass de configuração global
│   ├── models.py                 # Schemas Pydantic por módulo + OSINTReport agregado
│   ├── runner.py                 # Orquestrador async (asyncio.gather + semaphore)
│   │
│   ├── modules/                  # Um arquivo por módulo, interface padrão:
│   │   │                         #   async def run(target, config, report) → Result
│   │   ├── domain.py             # WHOIS + resolução IP
│   │   ├── dns.py                # Registros A/AAAA/MX/NS/TXT/SOA/CAA + AXFR
│   │   ├── subdomains.py         # Força bruta async com aiodns
│   │   ├── http.py               # Headers, tech fingerprint, cookies, redirect chain
│   │   ├── emails.py             # Padrões corporativos + WHOIS + arquivos expostos
│   │   ├── geoip.py              # ipinfo.io com fallback ipwho.is
│   │   ├── files.py              # Caminhos sensíveis expostos (~40 paths)
│   │   ├── social.py             # Perfis e Google Dorks
│   │   ├── security.py           # SPF/DMARC/DKIM + HTTPS + security headers
│   │   ├── ssl.py                # Certificado SSL completo (SAN, cipher, expiração)
│   │   ├── phone.py              # phonenumbers (portado + expandido do GhostTR)
│   │   ├── username.py           # Enumeração com verificação de conteúdo (25 sites)
│   │   ├── shodan.py             # Shodan API (portas, banners, CVEs)
│   │   └── crtsh.py              # Certificate Transparency via crt.sh API
│   │
│   ├── report/                   # Reporters intercambiáveis
│   │   ├── json_report.py        # JSON estruturado (Pydantic serialization)
│   │   ├── markdown_report.py    # Markdown estilo pentest com tabelas e badges
│   │   └── text_report.py        # Terminal output com Rich + export .txt
│   │
│   └── utils/
│       ├── validators.py         # parse_target(), sanitize_domain(), is_private_ip()
│       └── http_client.py        # httpx AsyncClient compartilhado com retry/backoff
│
├── tests/
│   ├── test_validators.py
│   └── test_phone.py
│
├── .github/workflows/ci.yml      # GitHub Actions: lint + test + build
├── pyproject.toml                # Packaging, deps, ruff, mypy, pytest
└── README.md
```

### Fluxo de execução

```
CLI (typer)
    │
    ▼
parse_target()          ← detecta tipo: domain | ip | phone | username
    │
    ▼
Config.resolve_modules() ← filtra por tipo, disponibilidade de API keys, exclusões
    │
    ▼
Runner.run()
    ├── SEQUENTIAL: [domain]          ← resolve IP base para os outros módulos
    └── PARALLEL:   asyncio.gather()  ← dns, ssl, http, geoip, files, ... (semaphore)
    │
    ▼
OSINTReport (Pydantic)   ← agrega todos os resultados tipados
    │
    ▼
Reporter(s)              ← JSON + Markdown + TXT conforme --format
```

---

## Módulos

| # | Módulo | Tipo | Alvo | API Key | Descrição |
|---|--------|------|------|---------|-----------|
| 1 | `domain` | Passivo | domínio | — | WHOIS + resolução IP + reverse DNS |
| 2 | `dns` | Passivo | domínio | — | A, AAAA, MX, NS, TXT, SOA, CAA + AXFR |
| 3 | `subdomains` | Ativo | domínio | — | Força bruta async com aiodns (200+/s) |
| 4 | `http` | Ativo | domínio/IP | — | Headers, tech fingerprint, cookies, redirect |
| 5 | `emails` | Passivo | domínio | — | Padrões corporativos + WHOIS + arquivos |
| 6 | `geoip` | Passivo | domínio/IP | — | Cidade, país, ASN, coords, maps URL |
| 7 | `files` | Ativo | domínio | — | ~40 caminhos sensíveis (.env, .git, etc.) |
| 8 | `social` | Passivo | domínio | — | Perfis em 12 plataformas + 13 dorks |
| 9 | `security` | Misto | domínio | — | SPF/DMARC/DKIM + HTTPS + headers |
| 10 | `ssl` | Ativo | domínio | — | Certificado completo: SAN, cipher, expiração |
| 11 | `phone` | Passivo | telefone | — | Operadora, região, timezone, tipo |
| 12 | `username` | Ativo | username | — | 25 plataformas com verificação de conteúdo |
| 13 | `shodan` | Passivo | domínio/IP | ✅ | Portas, banners, CVEs via Shodan API |
| 14 | `crtsh` | Passivo | domínio | — | Subdomínios via CT Logs (crt.sh) |

---

## Instalação

### Pré-requisitos

- Python 3.10+
- `pipx` (recomendado) ou `pip`

### Instalação rápida (uso)

```bash
# Via pipx (isolado, recomendado)
pipx install osint-collector

# Ou via pip em virtualenv
python -m venv .venv && source .venv/bin/activate
pip install osint-collector
```

### Instalação para desenvolvimento

```bash
git clone https://github.com/felipeds-cdc/osint-collector
cd osint-collector
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

### Instalação com Shodan

```bash
pip install "osint-collector[shodan]"
```

### No Kali Linux / Parrot OS

```bash
# Evitar conflito com pacotes do sistema
pipx install osint-collector
# ou
pip install osint-collector --break-system-packages
```

---

## Uso

```
Usage: osint [OPTIONS] COMMAND [ARGS]...

Commands:
  scan      Executa reconhecimento OSINT completo sobre um alvo autorizado.
  phone     Analisa um número de telefone.
  username  Busca um username em redes sociais.
```

### Comando `scan`

```
Usage: osint scan [OPTIONS] TARGET

Arguments:
  TARGET  Domínio, IP ou número de telefone alvo.

Options:
  -m, --modules TEXT      Módulos a executar. Ex: dns,ssl,emails
  -e, --exclude TEXT      Módulos a pular. Ex: shodan,social
  -o, --output PATH       Diretório de saída. Padrão: ./reports/
  -f, --format TEXT       Formato: json | md | txt | all  [default: all]
  -w, --wordlist PATH     Wordlist para força bruta de subdomínios.
  -t, --threads INT       Threads paralelas.  [default: 100]
      --timeout INT       Timeout por requisição (segundos). [default: 10]
      --shodan-key TEXT   API key do Shodan. [env: SHODAN_API_KEY]
      --hibp-key TEXT     API key do HaveIBeenPwned. [env: HIBP_API_KEY]
  -q, --quiet             Suprime output no terminal.
  -v, --verbose           Output detalhado.
      --no-banner         Suprime o banner.
  -V, --version           Versão da ferramenta.
  --help                  Exibe ajuda.
```

---

## Exemplos

### Reconhecimento completo de domínio

```bash
osint scan exemplo.com
```

### Apenas módulos específicos

```bash
osint scan exemplo.com --modules dns,ssl,emails,security
```

### Reconhecimento com Shodan

```bash
export SHODAN_API_KEY="sua_key_aqui"
osint scan exemplo.com --modules domain,geoip,shodan
```

### Saída somente JSON, diretório customizado

```bash
osint scan exemplo.com --format json --output ./pentest/recon/
```

### Força bruta com wordlist customizada (SecLists)

```bash
osint scan exemplo.com \
  --modules subdomains \
  --wordlist /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  --threads 300
```

### Lookup de IP

```bash
osint scan 8.8.8.8 --modules geoip,shodan
```

### Telefone

```bash
osint phone +5511999999999
# ou via scan
osint scan +5511999999999
```

### Username (portado do GhostTR, expandido)

```bash
osint username felipeds-cdc
# ou
osint scan felipeds-cdc --modules username
```

### Modo silencioso para pipeline

```bash
osint scan exemplo.com --format json --quiet \
  | jq '.geoip.country'
```

### Excluir módulos lentos em recon rápido

```bash
osint scan exemplo.com --exclude shodan,files,social --threads 200
```

---

## Configuração de API Keys

As keys podem ser passadas via flag ou variável de ambiente (recomendado para não expor no histórico do shell).

```bash
# ~/.bashrc ou ~/.zshrc
export SHODAN_API_KEY="sua_key_shodan"
export HIBP_API_KEY="sua_key_hibp"
```

| Serviço | Variável | Como obter | Plano gratuito |
|---------|----------|------------|----------------|
| Shodan | `SHODAN_API_KEY` | [account.shodan.io](https://account.shodan.io) | ✅ (limitado) |
| HaveIBeenPwned | `HIBP_API_KEY` | [haveibeenpwned.com/API/Key](https://haveibeenpwned.com/API/Key) | ❌ (USD 3.50/mês) |

---

## Relatórios

Três formatos são gerados em `./reports/` (ou `--output`):

### JSON (`osint_alvo_timestamp.json`)
Schema completo e estruturado, ideal para integração com outras ferramentas e scripts.

```json
{
  "target": { "value": "exemplo.com", "type": "domain" },
  "started_at": "2025-01-01T12:00:00",
  "modules_run": ["domain", "dns", "subdomains", "..."],
  "domain": {
    "domain": "exemplo.com",
    "ip": "1.2.3.4",
    "whois": { "registrar": "...", "creation_date": "..." }
  },
  "ssl": {
    "subject": "exemplo.com",
    "issuer": "Let's Encrypt",
    "days_left": 45,
    "san_names": ["exemplo.com", "www.exemplo.com"]
  }
}
```

### Markdown (`osint_alvo_timestamp.md`)
Relatório estilo pentest com tabelas, badges e links. Pronto para incluir em documentação de engajamento.

### TXT (`osint_alvo_timestamp.txt`)
Output terminal formatado com Rich, útil para visualização rápida e logging.

---

## Desenvolvimento

### Rodar testes

```bash
pytest tests/ -v
```

### Lint e type check

```bash
ruff check osint/
mypy osint/
```

### Adicionar um novo módulo

1. Crie `osint/modules/meu_modulo.py` com a interface padrão:

```python
from osint.config import Config
from osint.models import OSINTReport, Target
from pydantic import BaseModel

class MeuResultado(BaseModel):
    dado: str = ""

async def run(target: Target, config: Config, report: OSINTReport) -> MeuResultado:
    # lógica aqui
    return MeuResultado(dado="valor")
```

2. Adicione o modelo em `osint/models.py` como campo opcional de `OSINTReport`.
3. Registre em `osint/runner.py` no `MODULE_MAP` e na lista de paralelos/sequenciais.
4. Adicione no `config.py` em `ALL_MODULES`.
5. Exporte no reporter Markdown e TXT se necessário.

### Integração como plugin do RECON v1.1

```python
# No RECON v1.1, basta importar:
from osint.modules.dns import run as dns_run
from osint.models import Target, TargetType
from osint.config import Config
# ...
```

Ou via `entry_points` no `pyproject.toml` do RECON:

```toml
[project.entry-points."recon.modules"]
osint = "osint.runner:Runner"
```

---

## Checklist de Melhorias

### Implementado na v2.0
- [x] `httpx` substituindo `urllib` — HTTP/2, async, retry
- [x] `asyncio.gather()` em todos os módulos I/O-bound
- [x] `aiodns` para força bruta de subdomínios (200+/s)
- [x] `dnspython` substituindo `subprocess dig`
- [x] `python-whois` substituindo `subprocess whois`
- [x] CLI profissional com `typer` (flags, envvars, `--help`)
- [x] Output `rich` com progress bar e tabelas
- [x] Saída JSON estruturada (Pydantic v2)
- [x] Saída Markdown estilo pentest
- [x] Seleção de módulos via `--modules` e `--exclude`
- [x] Módulo SSL/TLS completo (SAN, cipher, dias restantes)
- [x] Módulo `phone` expandido (portado do GhostTR)
- [x] Módulo `username` com verificação de conteúdo (25 plataformas)
- [x] Módulo Shodan (portas, banners, CVEs)
- [x] Módulo crt.sh (CT Logs, subdomínios passivos)
- [x] Rate limiting via Semaphore configurável
- [x] Validação de entrada com `tldextract`
- [x] Testes unitários com `pytest`
- [x] CI/CD com GitHub Actions
- [x] Packaging com `pyproject.toml` (hatchling)
- [x] Suporte a wordlist externa (`--wordlist`)
- [x] API keys via variáveis de ambiente

### Roadmap v2.1+
- [ ] Módulo Wayback Machine / Web Archive
- [ ] Módulo BGP/ASN range (BGPView API) — mapeia toda faixa de IPs da org
- [ ] Módulo HaveIBeenPwned (verificação de breach em emails coletados)
- [ ] Módulo JavaScript secrets scanner (API keys, tokens em arquivos .js)
- [ ] Google/Bing dork automation via SerpAPI
- [ ] Cache de resultados DNS em sessão (evita lookups duplicados)
- [ ] Relatório HTML interativo com Jinja2 + colapsável
- [ ] Suporte a arquivo de config `osint.yaml`
- [ ] Modo `--passive-only` que bloqueia todos os módulos ativos
- [ ] Export para formato Maltego CSV

---

## Aviso Legal

> ⚠️ **LEIA ANTES DE USAR**

Esta ferramenta foi desenvolvida exclusivamente para fins educacionais e uso em ambientes com **autorização prévia e explícita** do proprietário do sistema alvo.

O uso não autorizado pode configurar crime tipificado em:

- **Lei nº 12.737/2012** (Lei Carolina Dieckmann) — Art. 154-A do CP
- **Lei nº 13.709/2018** (LGPD) — coleta indevida de dados pessoais
- **Lei nº 12.965/2014** (Marco Civil da Internet)
- **Art. 171 do Código Penal** — Estelionato

O autor não se responsabiliza por uso indevido desta ferramenta.

---

*OSINT Collector v2.0 | Desenvolvido por [Felipe Diassis](https://github.com/felipeds-cdc)*
