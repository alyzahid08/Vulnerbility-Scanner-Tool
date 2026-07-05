# WebVulnScanner

A modular Python web vulnerability scanner built for **authorized** security
testing (bug bounty programs, CTFs, or your own applications).

⚠️ **Legal notice**: Only scan targets you own or have explicit written
permission to test (e.g. a program's published scope on HackerOne/Bugcrowd).
Scanning systems without authorization is illegal in most countries. The tool
asks you to confirm authorization before every scan.

## Features

- **Crawler** — discovers pages, links, and forms within the target domain
- **Recon module** — tech fingerprinting, cookie flag checks, server banner leaks
- **Headers module** — flags missing security headers (CSP, HSTS, X-Frame-Options, etc.)
- **XSS module** — non-destructive reflected XSS detection (marker-based, no real payloads)
- **SQLi module** — error-based SQL injection detection via DB error signatures
- **Reports** — text (console), JSON, or a clean HTML report

## Architecture (for learning OOP)

```
scanner/
├── http_client.py     # HTTPClient: wraps requests.Session (shared config, rate limiting)
├── crawler.py          # Crawler: finds pages/forms to test
├── report.py           # Finding + Report: data + rendering (composition example)
└── modules/
    ├── base.py          # BaseModule: abstract base class (polymorphism)
    ├── recon.py         # ReconModule(BaseModule)
    ├── headers_check.py # SecurityHeadersModule(BaseModule)
    ├── xss_scanner.py   # XSSModule(BaseModule)
    └── sqli_scanner.py  # SQLiModule(BaseModule)
```

Every module inherits from `BaseModule` and implements `run()`. `main.py`
doesn't need to know what each module does internally — it just loops over
modules and calls `.run()`. That's polymorphism in action, and it's what
makes it easy to add a new module later (e.g. `open_redirect.py`) without
touching existing code.

## Install

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Basic scan, all modules, printed to screen
python main.py -u https://target-in-scope.com

# Only specific modules
python main.py -u https://target-in-scope.com -m headers,xss

# Save an HTML report
python main.py -u https://target-in-scope.com -o report.html --format html

# Save a JSON report (good for feeding into other tools/CI)
python main.py -u https://target-in-scope.com -o report.json --format json

# Tune crawl depth and request pacing
python main.py -u https://target-in-scope.com --max-pages 50 --delay 0.5
```

Available modules: `recon`, `headers`, `xss`, `sqli`

## How the checks work

- **XSS**: injects a unique random marker like `<xsschkA1B2C3D4>` into every
  URL parameter and form field. If that exact marker comes back unescaped in
  the HTML, the input isn't being sanitized. No real `<script>` payloads are
  sent, so it's safe to run against live/production targets.
- **SQLi**: sends a single quote (`'`) into every parameter/field and checks
  the response for common database error signatures (MySQL, PostgreSQL,
  MSSQL, Oracle, SQLite). This is the same non-destructive technique tools
  like sqlmap use for initial detection before deeper testing.
- **Headers**: simple presence/absence check against the standard OWASP
  Secure Headers list.

## Extending it

To add a new module:
1. Create `scanner/modules/your_module.py` with a class extending `BaseModule`
2. Implement `run(self, target, pages)` and call `self.report.add(Finding(...))`
3. Register it in `scanner/modules/__init__.py`'s `ALL_MODULES` dict

That's it — `main.py` picks it up automatically via `-m your_module`.

## Known limitations (good next projects for you)

- No authentication/session handling for login-gated targets yet
- SQLi is error-based only (no blind/time-based detection)
- No subdomain enumeration (pair with Amass/Subfinder for recon at scale)
- Single-threaded — fine for a handful of pages, slow for large scopes
