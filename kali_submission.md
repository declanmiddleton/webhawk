# Kali Linux Bug Tracker Submission Template

Follow the instructions at [Submitting Tools](https://www.kali.org/docs/tools/submitting-tools/) and use the template below to submit WebHawk to the bug tracker.

---

**Category** - New Tool Requests

**Reproducibility** - N/A

**Severity** - minor

**Priority** - normal

**Summary** - WebHawk, an authorized web reconnaissance and LFI testing tool

**Description**

**[Name]** - WebHawk

**[Version]** - v1.0.0

**[Homepage]** - https://github.com/declanmiddleton/webhawk (Update to your actual remote repository URL)

**[Download]** - https://github.com/declanmiddleton/webhawk/archive/refs/tags/v1.0.0.tar.gz (Update to match your repository URL)

**[Author]** - Declan

**[Licence]** - MIT License

**[Description]** - WebHawk is a professional CLI pentesting tool designed for authorized web reconnaissance. It fingerprints server technologies from HTTP headers, cookies, and response bodies, checks for common files (robots.txt, sitemap.xml) and security headers, and features an optional, non-destructive Local File Inclusion (LFI) testing module.

**[Dependencies]** - Python 3, `requests`, `rich`, `setuptools`.

**[Similar tools]** - WhatWeb, Wappalyzer, Nikto, ffuf (for the LFI module). WebHawk differentiates itself by strictly targeting authorized testing with safe, non-destructive behaviors and built-in output redaction.

**[Activity]** - Project started in 2026. Yes, actively maintained.

**[How to install]** - 
```bash
wget https://github.com/declanmiddleton/webhawk/archive/refs/tags/v1.0.0.tar.gz
tar -xvf v1.0.0.tar.gz
cd webhawk-1.0.0
pip install .
```

**[How to use]** - 
```bash
# Basic Fingerprinting Scan
webhawk https://example.com --headers --body-check

# Optional LFI testing
webhawk "https://example.com/?file=test" --lfi --param file --wordlist payloads/lfi.txt
```

**[Packaged]** - Yes, the tool has been packaged for Debian and includes the `debian/` directory in the source tree with `control`, `changelog`, `rules`, `compat`, and `copyright` files.
