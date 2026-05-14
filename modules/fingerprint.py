import re
from typing import Dict, List, Any

# Signatures for technology detection
HEADERS_SIGS = {
    "X-Powered-By": {
        "PHP": "PHP",
        "Express": "Express",
        "ASP.NET": "ASP\\.NET",
        "Next.js": "Next\\.js"
    },
    "Server": {
        "Apache": "Apache",
        "Nginx": "nginx",
        "Cloudflare": "cloudflare",
        "LiteSpeed": "LiteSpeed"
    },
    "X-Generator": {
        "WordPress": "WordPress",
        "Drupal": "Drupal"
    },
    "X-AspNet-Version": {
        "ASP.NET": ".*"
    },
    "CF-Ray": {
        "Cloudflare": ".*"
    },
    "X-Drupal-Cache": {
        "Drupal": ".*"
    },
    "X-LiteSpeed-Cache": {
        "LiteSpeed": ".*"
    }
}

COOKIES_SIGS = {
    "PHPSESSID": "PHP",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "connect.sid": "Express/Node.js",
    "ASP.NET_SessionId": "ASP.NET",
    "wp-settings": "WordPress",
    "wordpress_logged_in": "WordPress"
}

BODY_SIGS = {
    "WordPress": [r"wp-content", r"wp-includes"],
    "Joomla": [r"<meta name=\"generator\" content=\"Joomla"],
    "Drupal": [r"Drupal\\.settings", r"/sites/default/files/"],
    "React": [r"data-reactroot", r"id=\"root\""],
    "Vue": [r"data-v-"],
    "Next.js": [r"/_next/static/"],
    "Laravel": [r"Laravel v\\d+\\.\\d+\\.\\d+ \\(PHP v\\d+\\.\\d+\\.\\d+\\)"],
    "Django": [r"csrfmiddlewaretoken"],
    "Flask/Jinja": [r"werkzeug\\.exceptions"],
    "Bootstrap": [r"bootstrap\\.min\\.css", r"bootstrap\\.min\\.js"],
    "jQuery": [r"jquery\\.min\\.js"],
    "Tailwind": [r"tailwind\\.min\\.css"],
    "Cloudflare": [r"cf-browser-verification", r"cloudflare-nginx"]
}

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]

class Fingerprinter:
    def __init__(self):
        pass

    def check_security_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Check presence of security headers."""
        results = {}
        headers_lower = {k.lower(): v for k, v in headers.items()}
        for sh in SECURITY_HEADERS:
            if sh.lower() in headers_lower:
                results[sh] = "Present"
            else:
                results[sh] = "Missing"
        return results

    def analyze(self, headers: Dict[str, str], cookies: Dict[str, str], body: str) -> List[Dict[str, Any]]:
        """
        Analyze headers, cookies, and body to detect technologies.
        """
        technologies = []
        detected = set() # Keep track to avoid duplicates if possible, or allow to build confidence

        def add_tech(name: str, confidence: str, source: str, evidence: str):
            # To avoid clutter, we just add it
            technologies.append({
                "name": name,
                "confidence": confidence,
                "source": source,
                "evidence": evidence
            })

        # Check Headers
        for header_name, header_val in headers.items():
            for sig_header, tech_dict in HEADERS_SIGS.items():
                if header_name.lower() == sig_header.lower():
                    for tech_name, pattern in tech_dict.items():
                        if re.search(pattern, header_val, re.IGNORECASE):
                            add_tech(tech_name, "High", "Header", f"{header_name}: {header_val}")

        # Check Cookies
        for cookie_name in cookies.keys():
            for sig_cookie, tech_name in COOKIES_SIGS.items():
                if sig_cookie.lower() in cookie_name.lower():
                    add_tech(tech_name, "High", "Cookie", cookie_name)

        # Check Body
        if body:
            for tech_name, patterns in BODY_SIGS.items():
                for pattern in patterns:
                    if re.search(pattern, body, re.IGNORECASE):
                        add_tech(tech_name, "Medium", "Body", pattern)
                        break # Only report once per tech for body

        return technologies
