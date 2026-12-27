# SLF Guardian Website Security

A GitHub Action that scans a public website from the outside with [SLF Guardian](https://slfguardian.com) and writes the result to the job summary. It reports the security score, the letter grade and every finding, and it can fail the job when the score drops below a limit you set.

The action is free, needs no API key and has no dependencies. It runs `curl` and `node`, which are already on GitHub-hosted runners, and calls the public scan endpoint at `https://slfguardian.com/api/scan`.

## Usage

```yaml
name: Website security

on:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: slfguardian/website-security-action@v1
        with:
          domain: example.com
          min-score: "70"
          fail-on-high: "true"
```

The job summary then shows the live badge, the score, the grade and a table of findings with the fix for each one.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `domain` | yes | | Domain to scan, for example `example.com`. A full URL such as `https://example.com/` also works. |
| `min-score` | no | `0` | Minimum security score from 0 to 100. The step fails if the score is lower. |
| `fail-on-high` | no | `false` | Set to `true` to fail the step when the scan reports any high or critical finding. |

## Outputs

| Output | Description |
| --- | --- |
| `score` | Security score from 0 to 100. |
| `grade` | Letter grade from A to F. |
| `findings-count` | Number of findings reported by the scan. |
| `report-url` | Link to the free scan result for the domain. |
| `badge-url` | Link to the live SVG badge for the domain. |

Use the outputs in a later step:

```yaml
      - id: security
        uses: slfguardian/website-security-action@v1
        with:
          domain: example.com

      - run: echo "Score ${{ steps.security.outputs.score }}, grade ${{ steps.security.outputs.grade }}"
```

## Badge

The badge shows the latest grade for a domain and updates when the domain is scanned again. Put it in a README:

```markdown
[![SLF Guardian security grade](https://slfguardian.com/badge/example.com.svg)](https://slfguardian.com/scan?domain=example.com)
```

## What the scan checks

The scan looks at the site the way a visitor would. It checks HTTPS and redirects, security headers, traces of malware or spam injection, exposed files, exposed secrets, visible software versions and email spoofing protection (SPF and DMARC). It does not log in and does not run attack tests.

## Links

- Free website scan: https://slfguardian.com/scan
- Periodic security monitoring: https://slfguardian.com/security
- Sample report: https://slfguardian.com/sample-report
- Free security tools (header, cookie, DNS, TLS and other checkers): https://slfguardian.com/tools

Individual free checkers:

- [Security Headers Checker](https://slfguardian.com/security-headers-checker)
- [CSP Header Checker](https://slfguardian.com/csp-header-checker)
- [SSL/TLS Checker](https://slfguardian.com/ssl-tls-checker)
- [DMARC Checker](https://slfguardian.com/dmarc-checker)
- [CORS Header Checker](https://slfguardian.com/cors-header-checker)
- [Cookie Security Checker](https://slfguardian.com/cookie-security-checker)

## License

[MIT](LICENSE)
