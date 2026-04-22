# OSINT Collector v2.0 — Relatório de Reconhecimento

> **Gerado por:** OSINT Collector v2.0 | github.com/felipeds-cdc  
> **Alvo:** `exemplo.com` (domain)  
> **Início:** 2026-04-21 05:47:21  
> **Duração:** 35.9s  
> **Módulos executados:** domain, dns, subdomains, http, emails, geoip, files, social, security, ssl, crtsh  

> ⚠️ **CONFIDENCIAL** — Use apenas em ambientes com autorização explícita.  
> Lei 12.737/2012 | LGPD | Marco Civil da Internet

---

## Índice

1. [Informações do Domínio](#informações-do-domínio)
2. [Enumeração DNS](#enumeração-dns)
3. [Headers HTTP e Tecnologias](#headers-http-e-tecnologias)
4. [Certificado SSL/TLS](#certificado-ssltls)
5. [Emails e Contatos](#emails-e-contatos)
6. [Geolocalização e ASN](#geolocalização-e-asn)
7. [Análise de Segurança](#análise-de-segurança)
8. [Redes Sociais e Dorks](#redes-sociais-e-dorks)

---

## Informações do Domínio

| Campo | Valor |
|-------|-------|
| Domínio | `exemplo.com` |
| IP | `104.247.81.99` |
| Reverse DNS | `N/A` |

**WHOIS:**

- **registrar:** 1API GmbH
- **creation_date:** 2004-07-23T18:32:33+00:00
- **expiration_date:** 2031-07-23T18:32:33+00:00
- **updated_date:** 2025-11-22T02:08:07+00:00
- **org:** REDACTED FOR PRIVACY
- **country:** US
- **name_servers:** ['NS1.PARKINGCREW.NET', 'NS2.PARKINGCREW.NET']
- **emails:** ['abuse@1api.net', 'twebgroup@yahoo.com']
- **status:** clientTransferProhibited https://icann.org/epp#clientTransferProhibited

---

## Enumeração DNS

**A:**
  - `104.247.81.99`

**MX:**
  - `5 mail.h-email.net.`

**NS:**
  - `ns1.parkingcrew.net.`
  - `ns2.parkingcrew.net.`

**TXT:**
  - `"v=spf1 ip6:fd1b:212c:a5f9::/48 -all"`

**SOA:**
  - `ns1.parkingcrew.net. hostmaster.exemplo.com. 1771952523 28800 7200 604800 86400`

**CAA:**
  - `0 issue "letsencrypt.org"`


---

## Headers HTTP e Tecnologias

| Campo | Valor |
|-------|-------|
| URL | `None` |
| Status | `None` |
| Servidor | `N/A` |

---

## Certificado SSL/TLS

| Campo | Valor |
|-------|-------|
| Subject | `N/A` |
| Emissor | `N/A` |
| Válido até | `N/A` |
| Dias restantes | `N/A` |
| TLS Version | `N/A` |
| Cipher | `N/A` |
| Self-signed | Não |
| Expirado | ✅ Não |

---

## Emails e Contatos

**Emails no WHOIS:**
- `abuse@1api.net`
- `twebgroup@yahoo.com`

**Padrões corporativos prováveis:**
- `contato@exemplo.com`
- `contact@exemplo.com`
- `admin@exemplo.com`
- `suporte@exemplo.com`
- `support@exemplo.com`
- `rh@exemplo.com`
- `hr@exemplo.com`
- `ti@exemplo.com`
- `it@exemplo.com`
- `security@exemplo.com`

---

## Geolocalização e ASN

| Campo | Valor |
|-------|-------|
| IP | `104.247.81.99` |
| Cidade | Toronto |
| Região | Ontario |
| País | CA |
| Org/ASN | `AS206834 Team Internet AG` |
| Timezone | America/Toronto |

[📍 Ver no Google Maps](https://www.google.com/maps/@43.7064,-79.3986,12z)

---

## Análise de Segurança

**Score de exposição:** 🟡 Moderada

| Check | Status |
|-------|--------|
| SPF | ✅ Configurado |
| DMARC | ❌ Ausente |
| DKIM | ❌ Ausente |
| HTTPS | ❌ Indisponível |

**Problemas identificados:**
- ⚠️ DMARC ausente — sem política de rejeição de spoofing
- ⚠️ DKIM ausente nos selectors testados
- ⚠️ HTTPS indisponível ou certificado inválido

---

## Redes Sociais e Dorks

**Perfis prováveis:**

- [LinkedIn](https://linkedin.com/company/exemplo)
- [GitHub](https://github.com/exemplo)
- [Twitter/X](https://twitter.com/exemplo)
- [Instagram](https://instagram.com/exemplo)
- [Facebook](https://facebook.com/exemplo)
- [YouTube](https://youtube.com/@exemplo)
- [TikTok](https://tiktok.com/@exemplo)
- [Pinterest](https://pinterest.com/exemplo)
- [Medium](https://medium.com/@exemplo)
- [Crunchbase](https://crunchbase.com/organization/exemplo)
- [Reddit](https://reddit.com/r/exemplo)
- [Glassdoor](https://glassdoor.com/Overview/Working-at-exemplo-EI.htm)

**Google Dorks para investigação:**

```
site:linkedin.com "exemplo.com"
```
```
site:linkedin.com/in "exemplo"
```
```
"@exemplo.com" filetype:pdf
```
```
site:exemplo.com filetype:pdf
```
```
site:exemplo.com filetype:xls OR filetype:xlsx
```
```
site:exemplo.com inurl:admin
```
```
site:exemplo.com intitle:"index of"
```
```
"exemplo.com" "senha" OR "password" OR "leak" OR "vazamento"
```
```
"exemplo.com" site:pastebin.com OR site:paste.ee
```
```
"exemplo.com" site:github.com
```
```
site:exemplo.com ext:log OR ext:bak OR ext:old
```
```
intext:"@exemplo.com" site:linkedin.com
```
```
"exemplo" "email" site:linkedin.com
```

---

## Aviso Legal

Este relatório foi gerado automaticamente pela ferramenta **OSINT Collector v2.0**.
As informações contidas são de caráter educacional e devem ser utilizadas
exclusivamente em ambientes com autorização prévia e explícita do proprietário.

**Legislação aplicável:**
- Lei nº 12.737/2012 (Lei Carolina Dieckmann)
- Lei nº 13.709/2018 (LGPD)
- Lei nº 12.965/2014 (Marco Civil da Internet)
- Art. 171 do Código Penal Brasileiro (Estelionato)
