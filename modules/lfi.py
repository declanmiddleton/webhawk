import os
import re
from typing import List, Dict, Any
from .requester import Requester
from .utils import replace_param_in_url, redact_sensitive
from .baseline import create_baseline, compare_baseline, BaselineProfile

LFI_INDICATORS = {
    "Unix Passwd": r"root:x:0:0",
    "Unix Bin Bash": r"/bin/bash",
    "Unix Bin Sh": r"/bin/sh",
    "Unix Daemon": r"daemon:x:",
    "Unix Www-Data": r"www-data:x:",
    "Windows Boot Loader": r"\\[boot loader\\]",
    "Windows Fonts": r"\\[fonts\\]",
    "Windows Extensions": r"\\[extensions\\]",
    "Windows 16-bit support": r"for 16-bit app support",
    "PHP Include Error": r"Warning: include",
    "PHP Require Error": r"failed to open stream",
    "PHP Open Basedir Error": r"open_basedir restriction",
    "PHP Source Disclosure": r"<\?php"
}

class LFITester:
    def __init__(self, requester: Requester, max_preview: int = 300, stop_on_hit: bool = False, use_baseline: bool = False):
        self.requester = requester
        self.max_preview = max_preview
        self.stop_on_hit = stop_on_hit
        self.use_baseline = use_baseline

    def run(self, url: str, param: str, wordlist_path: str, os_type: str = "Unknown", console_callback=None) -> List[Dict[str, Any]]:
        results = []
        if not os.path.exists(wordlist_path):
            if console_callback:
                console_callback(f"[!] LFI wordlist not found: {wordlist_path}", style="red")
            return results

        with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
            payloads = [line.strip() for line in f if line.strip()]

        if console_callback:
            console_callback(f"\n[bold blue][+] LFI testing enabled[/bold blue]")
            console_callback(f"  [+] Parameter: {param}")
            console_callback(f"  [+] OS Context: {os_type}")

        filtered_payloads = []
        for p in payloads:
            if os_type == "Windows" and "/" in p and ("etc/passwd" in p or "bin/bash" in p):
                continue
            if os_type == "Linux" and ("C:" in p or "\\Windows\\" in p):
                continue
            filtered_payloads.append(p)

        if console_callback:
            console_callback(f"  [+] Wordlist: {wordlist_path} ({len(filtered_payloads)} payloads applicable)\n")

        baseline_profile = None
        if self.use_baseline:
            # Create a baseline using a safe test value
            safe_url = replace_param_in_url(url, param, "webhawk_safe_test_value")
            if console_callback:
                console_callback(f"[*] Establishing baseline for parameter '{param}'...")
            resp, err = self.requester.request(safe_url)
            if resp:
                baseline_profile = create_baseline(resp.text, resp.status_code)
                if console_callback:
                    console_callback(f"  [+] Baseline established: {baseline_profile.length} bytes, {baseline_profile.word_count} words.\n")

        for idx, payload in enumerate(filtered_payloads):
            test_url = replace_param_in_url(url, param, payload)
            
            print(f"[*] Testing {idx+1}/{len(filtered_payloads)}: {payload}", end='\r')
            
            response, error = self.requester.request(test_url, method="GET")
            
            if error:
                # E.g. max requests reached or timeout
                if "Max requests" in error:
                    break
                continue
                
            if response and response.text:
                body = response.text
                
                diff_results = {}
                if baseline_profile:
                    diff_results = compare_baseline(baseline_profile, body, response.status_code)

                hit_found = False
                for indicator_name, pattern in LFI_INDICATORS.items():
                    match = re.search(pattern, body, re.IGNORECASE)
                    if match:
                        snippet_start = max(0, match.start() - 20)
                        snippet = body[snippet_start:snippet_start + self.max_preview]
                        redacted_preview = redact_sensitive(snippet, self.max_preview)
                        
                        result = {
                            "payload": payload,
                            "url_tested": test_url,
                            "status_code": response.status_code,
                            "confidence": "High",
                            "indicator": indicator_name,
                            "preview": redacted_preview,
                            "baseline_diff": diff_results
                        }
                        results.append(result)
                        hit_found = True
                        
                        if console_callback:
                            console_callback(f"\n[bold red][!] Possible LFI detected[/bold red]")
                            console_callback(f"    Payload: {payload}")
                            console_callback(f"    Indicator: {indicator_name}")
                            if diff_results:
                                console_callback(f"    Difference from baseline: {diff_results['difference_percent']}%")
                            console_callback(f"    Preview: {redacted_preview}\n")
                        break
                
                if hit_found and self.stop_on_hit:
                    if console_callback:
                        console_callback(f"[*] Stopping on first hit as requested.\n")
                    break
                        
        print(f"[*] LFI testing completed.\n{' ' * 50}\r", end='')
        return results
