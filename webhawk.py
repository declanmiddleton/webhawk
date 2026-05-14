#!/usr/bin/env python3
import time
from modules.cli import get_parser
from modules.requester import Requester
from modules.fingerprint import Fingerprinter
from modules.headers import HeaderAnalyzer
from modules.params import extract_params
from modules.lfi import LFITester
from modules.output import (
    print_banner, print_target_info, print_technologies,
    print_security_headers, print_parameters, console
)
from modules.report import export_json, export_markdown

def main():
    parser = get_parser()
    args = parser.parse_args()

    # Determine scheme
    target_url = args.target
    if not target_url.startswith('http://') and not target_url.startswith('https://'):
        target_url = 'https://' + target_url

    print_banner()

    start_time = time.time()
    
    # Initialize Requester
    requester = Requester(
        user_agent=args.user_agent,
        timeout=args.timeout,
        delay=args.delay,
        follow_redirects=args.follow_redirects,
        proxy=args.proxy,
        max_requests=args.max_requests
    )

    console.print(f"[*] Testing connection to {target_url}...")
    response, error = requester.request(target_url, method="GET")

    if error or not response:
        console.print(f"[bold red][!] Error connecting to target: {error}[/bold red]")
        return

    end_time = time.time()
    response_time_ms = int((end_time - start_time) * 1000)

    # Server OS guessing for output flavor
    server_header = response.headers.get("Server", "Unknown")
    os_type = "Unknown"
    if "iis" in server_header.lower() or "windows" in server_header.lower():
        os_type = "Windows"
    elif "nginx" in server_header.lower() or "apache" in server_header.lower():
        os_type = "Linux"

    final_url = response.url
    print_target_info(final_url, response.status_code, server_header, os_type)
    console.print(f"[bold green][+][/bold green] Response time: {response_time_ms}ms\\n")

    # Output generation tracking for report
    report_data = {
        "tool": "WebHawk",
        "version": "1.0",
        "target": final_url,
        "status_code": response.status_code,
        "response_time_ms": response_time_ms,
        "technologies": [],
        "security_headers": {},
        "parameters": [],
        "lfi_results": []
    }

    # Headers
    if args.headers or args.verbose:
        console.print("[bold green][+][/bold green] Raw Headers:")
        for k, v in response.headers.items():
            console.print(f"  {k}: {v}")
        console.print("")

    # Cookies
    if args.cookies or args.verbose:
        console.print("[bold green][+][/bold green] Cookies:")
        if response.cookies:
            for c in response.cookies:
                console.print(f"  {c.name}: {c.value}")
        else:
            console.print("  None")
        console.print("")

    # Passive Technology Fingerprinting
    fingerprinter = Fingerprinter()
    body_text = response.text if args.body_check or args.verbose else ""
    technologies = fingerprinter.analyze(response.headers, response.cookies.get_dict(), body_text)
    report_data["technologies"] = technologies
    
    if technologies:
        print_technologies(technologies, mode=args.mode, explain=args.explain)

    # Security Headers
    if args.security_headers or args.mode in ['pro', 'learning']:
        header_analyzer = HeaderAnalyzer()
        sec_headers = header_analyzer.analyze_security_headers(response.headers)
        report_data["security_headers"] = sec_headers
        print_security_headers(sec_headers, mode=args.mode, explain=args.explain)

    # Parameters
    if args.params or args.interesting_params or args.mode in ['pro', 'learning']:
        params = extract_params(final_url)
        report_data["parameters"] = params
        if args.interesting_params or args.mode in ['pro', 'learning']:
            print_parameters(params)
        elif args.params:
            console.print("[bold green][+][/bold green] All Parameters:")
            for p in params:
                console.print(f"  {p['name']}")
            console.print("")

    # LFI Testing Module
    if args.lfi:
        if not args.param:
            console.print("[bold red][!] LFI testing requires --param to specify which parameter to test.[/bold red]")
        elif not args.wordlist:
            console.print("[bold red][!] LFI testing requires a --wordlist of payloads.[/bold red]")
        else:
            # Check if param exists in the URL
            parsed_params = [p['name'] for p in extract_params(final_url)]
            if args.param not in parsed_params:
                console.print(f"[bold yellow][!] Warning: Parameter '{args.param}' was not found in the original target URL. Testing will proceed anyway.[/bold yellow]")
            
            # Use console callback to print within the module instead of just a generic print
            lfi_tester = LFITester(
                requester=requester,
                max_preview=args.max_preview,
                stop_on_hit=args.stop_on_hit,
                use_baseline=args.baseline
            )
            lfi_results = lfi_tester.run(final_url, args.param, args.wordlist, os_type, console_callback=console.print)
            report_data["lfi_results"] = lfi_results

    # Reporting
    if args.json_out:
        export_json(args.json_out, report_data)
        console.print(f"[bold green][+][/bold green] JSON report exported to {args.json_out}")
    if args.markdown_out:
        export_markdown(args.markdown_out, report_data)
        console.print(f"[bold green][+][/bold green] Markdown report exported to {args.markdown_out}")

    console.print("[*] Scan complete.")

if __name__ == "__main__":
    main()
