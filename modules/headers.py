import json
from typing import Dict, List, Any
import os

class HeaderAnalyzer:
    def __init__(self):
        self.sec_sigs = {}
        sig_path = os.path.join(os.path.dirname(__file__), "..", "signatures", "security_headers.json")
        try:
            with open(sig_path, 'r', encoding='utf-8') as f:
                self.sec_sigs = json.load(f)
        except Exception as e:
            print(f"[!] Error loading security headers signatures: {e}")

    def analyze_security_headers(self, headers: Dict[str, str]) -> Dict[str, Any]:
        results = {}
        headers_lower = {k.lower(): v for k, v in headers.items()}
        
        for header_name, details in self.sec_sigs.items():
            status = "Present" if header_name.lower() in headers_lower else "Missing"
            results[header_name] = {
                "status": status,
                "meaning": details.get("meaning", ""),
                "why_it_matters": details.get("why_it_matters", ""),
                "recommendation": details.get("recommendation", "")
            }
        return results
