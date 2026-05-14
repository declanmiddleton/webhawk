import argparse

def get_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="WebHawk - An explainable web reconnaissance assistant for authorized testing.",
        epilog="DISCLAIMER: For educational and authorized security testing only."
    )

    parser.add_argument("target", help="The target URL to scan.")
    
    # Passive
    parser.add_argument("--headers", action="store_true", help="Show raw response headers.")
    parser.add_argument("--cookies", action="store_true", help="Show cookies returned by the target.")
    parser.add_argument("--body-check", action="store_true", help="Enable response body fingerprinting.")
    parser.add_argument("--security-headers", action="store_true", help="Show detailed security header analysis.")
    parser.add_argument("--params", action="store_true", help="Show parameters found in the target URL.")
    parser.add_argument("--interesting-params", action="store_true", help="Rank parameters that may be interesting for manual testing.")

    # Requester Options
    parser.add_argument("--follow-redirects", action="store_true", help="Follow HTTP redirects.")
    parser.add_argument("--no-redirects", action="store_true", help="Do not follow HTTP redirects (default).")
    parser.add_argument("--timeout", type=int, default=10, help="Set request timeout in seconds (default: 10).")
    parser.add_argument("--delay", type=float, default=0.3, help="Delay between requests in seconds (default: 0.3).")
    parser.add_argument("--user-agent", dest="user_agent", default="WebHawk/1.0", help="Use a custom User-Agent header.")
    parser.add_argument("--proxy", help="Send requests through a proxy (e.g., http://127.0.0.1:8080).")

    # Reporting
    parser.add_argument("--json", dest="json_out", metavar="FILE", help="Export results to JSON.")
    parser.add_argument("--markdown", dest="markdown_out", metavar="FILE", help="Export results to Markdown.")
    parser.add_argument("--mode", choices=['ctf', 'pro', 'learning'], default='pro', help="Change output style (ctf, pro, learning).")
    parser.add_argument("--verbose", action="store_true", help="Show detailed technical output.")
    parser.add_argument("--quiet", action="store_true", help="Show only high-confidence findings.")
    parser.add_argument("--explain", action="store_true", help="Explain each finding in beginner-friendly language.")

    # Active / LFI
    parser.add_argument("--lfi", action="store_true", help="Enable Local File Inclusion testing.")
    parser.add_argument("--param", help="Parameter name to test for LFI.")
    parser.add_argument("--wordlist", help="Payload wordlist for LFI testing.")
    parser.add_argument("--max-preview", type=int, default=300, help="Max characters to show in a redacted response preview.")
    parser.add_argument("--stop-on-hit", action="store_true", help="Stop LFI testing after the first strong detection.")
    parser.add_argument("--max-requests", type=int, default=0, help="Limit the maximum number of active test requests (0 = unlimited).")
    parser.add_argument("--baseline", action="store_true", help="Compare test responses against the original response.")

    return parser
