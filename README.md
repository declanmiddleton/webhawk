# WebHawk

WebHawk is an authorized web reconnaissance and testing tool. Its purpose is to fingerprint web technologies from HTTP headers, response bodies, cookies, and common framework indicators. It also includes an optional LFI testing module.

**DISCLAIMER: This tool is strictly for educational and authorized security testing only. Do not use this tool on systems you do not own or have explicit permission to test.**

## Features
- Fingerprint server technologies (Apache, Nginx, PHP, Express, Laravel, WordPress, Flask, Django, ASP.NET, Cloudflare, etc.)
- Analyze HTTP headers and cookies.
- Check for security headers.
- Safe Local File Inclusion (LFI) testing module.
- Rate limiting and customizable timeouts.
- Clean terminal output with `rich`.
- JSON result export.

## Installation

1. Clone or download this repository.
2. Install the required Python packages:

```bash
pip install -r requirements.txt
```

## Usage

Basic usage requires only the target URL:
```bash
python webhawk.py https://example.com
```

Show raw headers and inspect the response body:
```bash
python webhawk.py https://example.com --headers --body-check
```

Export to JSON:
```bash
python webhawk.py https://example.com --json output.json
```

Custom timeout and delay:
```bash
python webhawk.py https://example.com --timeout 8 --delay 0.5
```

### LFI Testing Module

The LFI module requires explicit flags to run:
- `--lfi`: Enable the module.
- `--param <name>`: The GET parameter to inject.
- `--wordlist <path>`: The list of payloads to test.

```bash
python webhawk.py "http://localhost/page.php?file=test" --lfi --param file --wordlist payloads/lfi.txt
```

## Adding Signatures
To add new technology fingerprints, edit the dictionaries in `modules/fingerprint.py`. The tool supports Header, Cookie, and Response Body regular expression matching.

## Limitations
- Does not automatically crawl or spider.
- Does not bypass WAFs or implement stealth/evasion techniques.
- LFI module uses non-destructive verification patterns and truncates responses.

## Roadmap
- Add YAML-based fingerprint signatures.
- Add Wappalyzer-style detection rules.
- Add CMS version detection.
- Add robots.txt and sitemap.xml discovery.
- Add passive JavaScript library detection.
- Add HTML report export.
