# OSINT Collector v2.0 — Relatório de Reconhecimento

> **Gerado por:** OSINT Collector v2.0 | github.com/felipeds-cdc  
> **Alvo:** `nmap.org` (domain)  
> **Início:** 2026-04-21 09:56:33  
> **Duração:** 20.7s  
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
7. [Arquivos Sensíveis Expostos](#arquivos-sensíveis-expostos)
8. [Análise de Segurança](#análise-de-segurança)
9. [Redes Sociais e Dorks](#redes-sociais-e-dorks)

---

## Informações do Domínio

| Campo | Valor |
|-------|-------|
| Domínio | `nmap.org` |
| IP | `50.116.1.184` |
| Reverse DNS | `ack.nmap.org` |

**WHOIS:**

- **registrar:** DYNADOT LLC
- **creation_date:** 1999-01-18T05:00:00+00:00
- **expiration_date:** 2029-01-18T05:00:00+00:00
- **updated_date:** 2026-04-10T17:35:09+00:00
- **org:** Super Privacy Service LTD c/o Dynadot
- **country:** US
- **name_servers:** ['ns1.linode.com', 'ns2.linode.com', 'ns3.linode.com', 'ns4.linode.com', 'ns5.linode.com']
- **emails:** abuse@dynadot.com
- **status:** clientTransferProhibited https://icann.org/epp#clientTransferProhibited

---

## Enumeração DNS

**A:**
  - `50.116.1.184`

**AAAA:**
  - `2600:3c01:e000:3e6::6d4e:7061`

**MX:**
  - `5 ALT2.ASPMX.L.GOOGLE.COM.`
  - `5 ALT1.ASPMX.L.GOOGLE.COM.`
  - `10 ASPMX3.GOOGLEMAIL.COM.`
  - `10 ASPMX2.GOOGLEMAIL.COM.`
  - `1 ASPMX.L.GOOGLE.COM.`

**NS:**
  - `ns1.linode.com.`
  - `ns5.linode.com.`
  - `ns4.linode.com.`
  - `ns3.linode.com.`
  - `ns2.linode.com.`

**TXT:**
  - `"google-site-verification=SrtYpJGxZzMTcczZG44XtLVK-sEPit9bputDjWc0lF4"`
  - `"v=spf1 a mx ptr ip4:50.116.1.184 ip6:2600:3c01::f03c:91ff:fe98:ff4e ip6:2600:3c01:e000:3e6::6d4e:7061 include:_spf.google.com ~all"`

**SOA:**
  - `ns1.linode.com. hostmaster.nmap.com. 2021000018 14400 14400 1209600 3600`

**CAA:**
  - `0 issue "letsencrypt.org"`


---

## Headers HTTP e Tecnologias

| Campo | Valor |
|-------|-------|
| URL | `https://nmap.org` |
| Status | `200` |
| Servidor | `Apache/2.4.6 (CentOS)` |

**Tecnologias detectadas:** Apache


**Security Headers:**

| Header | Status |
|--------|--------|
| `X-Frame-Options` | ❌ **AUSENTE** |
| `Content-Security-Policy` | ❌ **AUSENTE** |
| `Strict-Transport-Security` | ✅ max-age=31536000; preload |
| `X-XSS-Protection` | ❌ **AUSENTE** |
| `X-Content-Type-Options` | ❌ **AUSENTE** |
| `Referrer-Policy` | ❌ **AUSENTE** |
| `Permissions-Policy` | ❌ **AUSENTE** |
| `Cross-Origin-Opener-Policy` | ❌ **AUSENTE** |
| `Cross-Origin-Resource-Policy` | ❌ **AUSENTE** |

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
- `abuse@dynadot.com`

**Padrões corporativos prováveis:**
- `contato@nmap.org`
- `contact@nmap.org`
- `admin@nmap.org`
- `suporte@nmap.org`
- `support@nmap.org`
- `rh@nmap.org`
- `hr@nmap.org`
- `ti@nmap.org`
- `it@nmap.org`
- `security@nmap.org`

---

## Geolocalização e ASN

| Campo | Valor |
|-------|-------|
| IP | `50.116.1.184` |
| Cidade | Fremont |
| Região | California |
| País | US |
| Org/ASN | `AS63949 Akamai Connected Cloud` |
| Timezone | America/Los_Angeles |

[📍 Ver no Google Maps](https://www.google.com/maps/@37.5483,-121.9886,12z)

⚠️ **Infraestrutura detectada:** CDN Akamai — IP real pode estar oculto

---

## Arquivos Sensíveis Expostos

**Total de arquivos expostos:** 2

- ❗ [`https://nmap.org/robots.txt`](https://nmap.org/robots.txt) — 602 bytes
- ❗ [`https://nmap.org/sitemap.xml`](https://nmap.org/sitemap.xml) — 10432 bytes

---

## Análise de Segurança

**Score de exposição:** 🔴 Alta

| Check | Status |
|-------|--------|
| SPF | ✅ Configurado |
| DMARC | ❌ Ausente |
| DKIM | ✅ Configurado |
| HTTPS | ✅ Disponível |

**Problemas identificados:**
- ⚠️ DMARC ausente — sem política de rejeição de spoofing
- ⚠️ Header de segurança ausente: X-Frame-Options
- ⚠️ Header de segurança ausente: Content-Security-Policy
- ⚠️ Header de segurança ausente: X-XSS-Protection
- ⚠️ Header de segurança ausente: X-Content-Type-Options
- ⚠️ Header de segurança ausente: Referrer-Policy
- ⚠️ Header de segurança ausente: Permissions-Policy
- ⚠️ Header de segurança ausente: Cross-Origin-Opener-Policy
- ⚠️ Header de segurança ausente: Cross-Origin-Resource-Policy

---

## Redes Sociais e Dorks

**Perfis prováveis:**

- [LinkedIn](https://linkedin.com/company/nmap)
- [GitHub](https://github.com/nmap)
- [Twitter/X](https://twitter.com/nmap)
- [Instagram](https://instagram.com/nmap)
- [Facebook](https://facebook.com/nmap)
- [YouTube](https://youtube.com/@nmap)
- [TikTok](https://tiktok.com/@nmap)
- [Pinterest](https://pinterest.com/nmap)
- [Medium](https://medium.com/@nmap)
- [Crunchbase](https://crunchbase.com/organization/nmap)
- [Reddit](https://reddit.com/r/nmap)
- [Glassdoor](https://glassdoor.com/Overview/Working-at-nmap-EI.htm)

**Google Dorks para investigação:**

```
site:linkedin.com "nmap.org"
```
```
site:linkedin.com/in "nmap"
```
```
"@nmap.org" filetype:pdf
```
```
site:nmap.org filetype:pdf
```
```
site:nmap.org filetype:xls OR filetype:xlsx
```
```
site:nmap.org inurl:admin
```
```
site:nmap.org intitle:"index of"
```
```
"nmap.org" "senha" OR "password" OR "leak" OR "vazamento"
```
```
"nmap.org" site:pastebin.com OR site:paste.ee
```
```
"nmap.org" site:github.com
```
```
site:nmap.org ext:log OR ext:bak OR ext:old
```
```
intext:"@nmap.org" site:linkedin.com
```
```
"nmap" "email" site:linkedin.com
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
