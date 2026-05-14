import argparse
import sys
from modules.requester import Requester
from modules.fingerprint import Fingerprinter
from modules.lfi import LFITester
from modules.output import (
    print_banner, print_target_info, print_technologies,
    print_security_headers, export_json, console
)
from modules.utils import is_valid_url

def main():
    parser = argparse.ArgumentParser(
        description="WebHawk - An authorized web reconnaissance and testing tool.",
        epilog="DISCLAIMER: For educational and authorized security testing only."
    )

    parser.add_argument("target", help="Target URL (e.g., https://example.com)")
    parser.add_argument("--headers", action="store_true", help="Show raw response headers")
    parser.add_argument("--cookies", action="store_true", help="Show cookies")
    parser.add_argument("--body-check", action="store_true", help="Inspect response body fingerprints")
    parser.add_argument("--json", dest="json_out", metavar="FILE", help="Export results to JSON file")
    
    parser.add_argument("--timeout", type=int, default=10, help="Timeout in seconds (default: 10)")
    parser.add_argument("--delay", type=float, default=0.3, help="Delay between requests in seconds (default: 0.3)")
    parser.add_argument("--user-agent", dest="user_agent", default="WebHawk/1.0", help="Custom User-Agent")
    parser.add_argument("--follow-redirects", action="store_true", help="Follow HTTP redirects")
    
    parser.add_argument("--lfi", action="store_true", help="Enable LFI testing module")
    parser.add_argument("--param", help="Parameter to test for LFI")
    parser.add_argument("--wordlist", help="Path to LFI payload wordlist")
    parser.add_argument("--max-preview", dest="max_preview", type=int, default=300, help="Limit LFI response preview size (default: 300)")
    
    # Optional verbose flag
    parser.add_argument("--verbose", action="store_true", help="Detailed output")

    args = parser.parse_args()

    print_banner()

    if not is_valid_url(args.target):
        console.print("[bold red][!][/bold red] Invalid target URL provided.")
        sys.exit(1)

    if args.lfi and (not args.param or not args.wordlist):
        console.print("[bold red][!][/bold red] LFI testing requires both --param and --wordlist.")
        sys.exit(1)

    # 1. Initialize Requester
    requester = Requester(
        user_agent=args.user_agent,
        timeout=args.timeout,
        delay=args.delay,
        follow_redirects=args.follow_redirects
    )

    # 2. Initial Base Request
    console.print(f"[*] Fetching base URL: {args.target}")
    response, error = requester.request(args.target)
    
    if error:
        console.print(f"[bold red][!][/bold red] {error}")
        sys.exit(1)

    if not response:
        console.print("[bold red][!][/bold red] No response received.")
        sys.exit(1)

    # Extract info
    headers = dict(response.headers)
    cookies = dict(response.cookies)
    body = response.text if args.body_check else ""
    server_header = headers.get("Server", "Unknown")

    if args.headers:
        console.print("[bold blue][*] Raw Headers:[/bold blue]")
        for k, v in headers.items():
            console.print(f"  {k}: {v}")
        console.print("")

    if args.cookies:
        console.print("[bold blue][*] Cookies:[/bold blue]")
        if cookies:
            for k, v in cookies.items():
                console.print(f"  {k}: {v}")
        else:
            console.print("  No cookies found.")
        console.print("")

    # 3. Fingerprinting & OS Detection
    fingerprinter = Fingerprinter()
    technologies = fingerprinter.analyze(headers, cookies, body)
    sec_headers = fingerprinter.check_security_headers(headers)

    os_type = "Unknown"
    for tech in technologies:
        name = tech['name'].lower()
        if name in ['asp.net', 'iis', 'windows']:
            os_type = "Windows"
            break
        elif name in ['linux', 'ubuntu', 'debian', 'centos']:
            os_type = "Linux"
            break
            
    if os_type == "Unknown":
        sh = server_header.lower()
        if "ubuntu" in sh or "debian" in sh or "centos" in sh:
            os_type = "Linux"
        elif "win32" in sh or "iis" in sh:
            os_type = "Windows"

    print_target_info(args.target, response.status_code, server_header, os_type)

    # 3.5 Common Directory Discovery
    console.print("[bold blue][*] Checking common directories...[/bold blue]")
    from urllib.parse import urlparse
    parsed = urlparse(args.target)
    base_url_only = f"{parsed.scheme}://{parsed.netloc}"
    for file in ['/robots.txt', '/sitemap.xml']:
        test_url = base_url_only + file
        resp, err = requester.request(test_url)
        if resp and resp.status_code == 200:
            console.print(f"  [+] Found: {test_url}")
        else:
            console.print(f"  [-] Not found: {test_url}")
    console.print("")

    print_technologies(technologies)
    print_security_headers(sec_headers)

    # 4. Optional LFI Testing
    lfi_results = []
    if args.lfi:
        lfi_tester = LFITester(requester=requester, max_preview=args.max_preview)
        try:
            lfi_results = lfi_tester.run(args.target, args.param, args.wordlist, os_type)
        except KeyboardInterrupt:
            console.print("\\n[bold yellow][!][/bold yellow] LFI testing interrupted by user.")

    # 5. JSON Export
    if args.json_out:
        output_data = {
            "target": args.target,
            "status_code": response.status_code,
            "final_url": response.url,
            "headers": headers if args.headers else {},
            "technologies": technologies,
            "security_headers": sec_headers,
        }
        if args.lfi:
            output_data["lfi_results"] = lfi_results
            
        export_json(args.json_out, output_data)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\\n[bold red][!][/bold red] Execution interrupted by user. Exiting.")
        sys.exit(0)
