# WebHawk

<img width="768" height="556" alt="Screenshot 2026-05-15 at 9 20 11 AM" src="https://github.com/user-attachments/assets/9bdd2d66-92ba-45c8-9fee-18b933b3995f" />
<img width="1028" height="528" alt="Screenshot 2026-05-15 at 9 20 16 AM" src="https://github.com/user-attachments/assets/8b60d14c-d046-448b-acfa-a866180d1b49" />

WebHawk is an explainable web reconnaissance assistant for authorized testing. It fingerprints web technologies, analyzes visible attack surface, reviews security headers, and safely validates user-selected LFI parameters with evidence-based reporting.

**DISCLAIMER: This tool is strictly for educational and authorized security testing only. Do not use this tool on systems you do not own or have explicit permission to test.**

## Features

- **Explainable Fingerprinting**: Don't just detect technologies—WebHawk provides confidence levels, evidence sources, and clear reasoning for why a technology was detected.
- **External JSON Signatures**: Easily expand detection capabilities by adding signatures to `signatures/technologies.json` and `signatures/security_headers.json`.
- **Intelligent Parameter Extraction**: Automatically extracts URL parameters and ranks them by "Interest Level" for manual testing.
- **Advanced Baseline LFI Engine**: Automatically establishes a baseline response profile to detect percentage-based changes and output reliable indicators without noisy false positives.
- **Output Modes**: Choose between `pro` (structured table reports), `ctf` (quick hits), and `learning` (provides beginner-friendly explanations for missing security headers and detected technologies).
- **Comprehensive Reporting**: Export scans to both JSON and Markdown formats.
- **Redacted Previews**: The LFI module safely truncates and redacts responses to prevent dumping sensitive files to the terminal.

## Installation

1. Clone the repository:
```bash
git clone https://github.com/declanmiddleton/webhawk.git
cd webhawk
```

2. (Optional) Create a virtual environment:
```bash
python3 -m venv venv
source venv/bin/activate
```

3. Install locally:
```bash
pip install .
```

## Basic Usage

Basic reconnaissance against a target:
```bash
webhawk https://example.com
```

Run in "Learning Mode" with full explanations:
```bash
webhawk https://example.com --mode learning --explain
```

Export detailed JSON and Markdown reports:
```bash
webhawk https://example.com --json report.json --markdown report.md
```

### LFI Testing Module

The LFI module is completely opt-in and requires an explicit parameter and wordlist to run.

```bash
webhawk "https://example.com/page.php?file=test" \
  --lfi \
  --param file \
  --wordlist payloads/lfi.txt \
  --baseline \
  --stop-on-hit
```

## Advanced Options

```text
  target                The target URL to scan.

  --headers             Show raw response headers.
  --cookies             Show cookies returned by the target.
  --body-check          Enable response body fingerprinting.
  --security-headers    Show detailed security header analysis.
  --params              Show parameters found in the target URL.
  --interesting-params  Rank parameters that may be interesting for manual testing.

  --follow-redirects    Follow HTTP redirects.
  --timeout TIMEOUT     Set request timeout in seconds (default: 10).
  --delay DELAY         Delay between requests in seconds (default: 0.3).
  --user-agent AGENT    Use a custom User-Agent header.
  --proxy PROXY         Send requests through a proxy.

  --json FILE           Export results to JSON.
  --markdown FILE       Export results to Markdown.
  --mode {ctf,pro,learning} Change output style (default: pro).
  --explain             Explain each finding in beginner-friendly language.

  --lfi                 Enable Local File Inclusion testing.
  --param PARAM         Parameter name to test for LFI.
  --wordlist FILE       Payload wordlist for LFI testing.
  --baseline            Compare test responses against the original response.
  --stop-on-hit         Stop LFI testing after the first strong detection.
```

## Roadmap

- Add Wappalyzer-style detection rules.
- Add CMS version confidence scoring.
- Add robots.txt and sitemap.xml discovery.
- Add passive JavaScript library detection.
- Add scan comparison over time.
- Authorized bulk mode with strict limits.
