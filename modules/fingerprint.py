import json
import re
import os
from typing import Dict, List, Any

class Fingerprinter:
    def __init__(self):
        self.tech_sigs = []
        sig_path = os.path.join(os.path.dirname(__file__), "..", "signatures", "technologies.json")
        try:
            with open(sig_path, 'r', encoding='utf-8') as f:
                self.tech_sigs = json.load(f)
        except Exception as e:
            print(f"[!] Error loading technology signatures: {e}")

    def analyze(self, headers: Dict[str, str], cookies: Dict[str, str], body: str) -> List[Dict[str, Any]]:
        technologies = []
        headers_lower = {k.lower(): v for k, v in headers.items()}
        cookies_lower = {k.lower(): v for k, v in cookies.items()}

        for sig in self.tech_sigs:
            name = sig.get("name", "Unknown")
            confidence = sig.get("confidence", "Low")
            reasoning = sig.get("reasoning", "")
            
            evidence_sources = []
            
            # Check Headers
            sig_headers = sig.get("headers", {})
            for h_key, h_pattern in sig_headers.items():
                if h_key.lower() in headers_lower:
                    if re.search(h_pattern, headers_lower[h_key.lower()], re.IGNORECASE):
                        evidence_sources.append(f"Header: {h_key}: {headers_lower[h_key.lower()]}")
            
            # Check Cookies
            sig_cookies = sig.get("cookies", [])
            for c_key in sig_cookies:
                for active_cookie in cookies_lower.keys():
                    if c_key.lower() in active_cookie.lower():
                        evidence_sources.append(f"Cookie: {active_cookie}")
                        
            # Check Body
            sig_body = sig.get("body_contains", [])
            if body:
                for b_pattern in sig_body:
                    if re.search(b_pattern, body, re.IGNORECASE):
                        evidence_sources.append(f"HTML Body: Found pattern '{b_pattern}'")
            
            if evidence_sources:
                technologies.append({
                    "name": name,
                    "confidence": confidence,
                    "sources": evidence_sources,
                    "evidence": ", ".join(evidence_sources[:2]) + ("..." if len(evidence_sources) > 2 else ""),
                    "reasoning": reasoning
                })

        return technologies
