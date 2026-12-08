# Web AppSec Auditor

<p>
   <img src="http://img.shields.io/static/v1?label=STATUS&message=CONCLU%C3%8DDO&color=GREEN&style=for-the-badge"/>
</p>

### Tópicos

- [Descrição do projeto](#descrição-do-projeto)

- [Funcionalidades](#funcionalidades)

- [Tecnologias utilizadas](#tecnologias-utilizadas)

- [Acesso ao projeto](#acesso-ao-projeto)

- [Abrir e executar o projeto](#abrir-e-executar-o-projeto)

- [Desenvolvedores](#desenvolvedores)

## Descrição do projeto

<p align="justify">
Ferramenta CLI 100% defensiva de AppSec / Web Security em Python puro (sem dependências externas) composta por dois módulos: auditoria passiva de cabeçalhos de segurança HTTP (CSP contra XSS, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy e Permissions-Policy) com nota de A a F, e scanner defensivo de logs web para detecção de tentativas de SQL Injection, Cross-Site Scripting (XSS) e Path Traversal.
</p>

## Funcionalidades

:heavy_check_mark: `Auditoria passiva de cabeçalhos HTTP (headers):` avalia 6 cabeçalhos críticos de segurança e calcula pontuação (0–100) com nota de A a F.

:heavy_check_mark: `Detector de ataques em logs (log-scan):` identifica padrões de SQLi, XSS e Path Traversal em logs de acesso web.

:heavy_check_mark: `Zero dependências externas:` construído 100% com a biblioteca padrão do Python.

:heavy_check_mark: `Exportação JSON e modo demonstração:` suporte a `--json` e `--demo` para testes offline imediatos.

## Tecnologias utilizadas
<p>
<img align="center" alt="Renato-Python" height="30" width="40" src="https://raw.githubusercontent.com/devicons/devicon/master/icons/python/python-original.svg">
<img align="center" alt="Renato-Linux" height="30" width="40" src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/linux/linux-original.svg">
<img align="center" alt="Renato-Git" height="30" width="40" src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/git/git-original.svg">
</p>

## Acesso ao projeto

Você pode [acessar o código fonte do projeto](https://github.com/renthus/web-appsec-auditor).

## Abrir e executar o projeto

```bash
git clone https://github.com/renthus/web-appsec-auditor.git
cd web-appsec-auditor

# 1. Auditoria passiva de cabeçalhos HTTP (modo demo ou URL real)
python3 main.py headers --demo
python3 main.py headers --url https://github.com

# 2. Scanner defensivo de logs para SQLi, XSS e Path Traversal
python3 main.py log-scan --demo --json appsec_report.json
```

## Desenvolvedores
| [<img src="https://avatars.githubusercontent.com/u/49447595?v=4" width=115><br><sub>Renato Maldonado</sub>](https://github.com/renthus)
| :---: |
