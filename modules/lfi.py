import os
import re
from typing import List, Dict, Any
from .requester import Requester
from .utils import replace_param_in_url, redact_sensitive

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
    def __init__(self, requester: Requester, max_preview: int = 300):
        self.requester = requester
        self.max_preview = max_preview

    def run(self, url: str, param: str, wordlist_path: str, os_type: str = "Unknown") -> List[Dict[str, Any]]:
        results = []
        if not os.path.exists(wordlist_path):
            print(f"[!] LFI wordlist not found: {wordlist_path}")
            return results

        with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
            payloads = [line.strip() for line in f if line.strip()]

        print(f"\n[+] LFI testing enabled")
        print(f"[+] Parameter: {param}")
        print(f"[+] OS Context: {os_type}")

        filtered_payloads = []
        for p in payloads:
            if os_type == "Windows" and "/" in p and ("etc/passwd" in p or "bin/bash" in p):
                continue
            if os_type == "Linux" and ("C:" in p or "\\Windows\\" in p):
                continue
            filtered_payloads.append(p)

        print(f"[+] Wordlist: {wordlist_path} ({len(filtered_payloads)} payloads applicable)\n")

        for idx, payload in enumerate(filtered_payloads):
            test_url = replace_param_in_url(url, param, payload)
            # We don't print every request unless verbose, handled via callback/prints here
            # For simplicity in this module, we print a progress indicator
            print(f"[*] Testing {idx+1}/{len(payloads)}: {payload}", end='\\r')
            
            response, error = self.requester.request(test_url, method="GET")
            
            if error:
                # Optionally warn on errors, but might be noisy. Let's just continue
                continue
                
            if response and response.text:
                body = response.text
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
                            "preview": redacted_preview
                        }
                        results.append(result)
                        print(f"\\n[!] Possible LFI detected")
                        print(f"    Status: {response.status_code}")
                        print(f"    Confidence: High")
                        print(f"    Indicator: {indicator_name}")
                        print(f"    Preview: {redacted_preview}\\n")
                        break # Move to next payload if one indicator matches
                        
        print(f"[*] LFI testing completed.\\n{' ' * 50}\\r", end='')
        return results
