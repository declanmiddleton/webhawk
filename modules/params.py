from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List

def extract_params(url: str) -> List[Dict[str, str]]:
    parsed = urlparse(url)
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    
    results = []
    
    # Common categorizations for LFI, SSRF, IDOR, etc.
    high_interest = ['file', 'path', 'url', 'page', 'include', 'doc', 'folder', 'root', 'load', 'dir']
    medium_interest = ['lang', 'redirect', 'next', 'view', 'template', 'layout', 'content']
    low_interest = ['id', 'page_id', 'user_id', 'post_id', 'category', 'sort']

    for param in query_params.keys():
        interest = "Low"
        reason = "Generic parameter"
        
        p_lower = param.lower()
        if any(h in p_lower for h in high_interest):
            interest = "High"
            reason = "Common file-loading or routing parameter"
        elif any(m in p_lower for m in medium_interest):
            interest = "Medium"
            reason = "Common routing/template parameter"
        elif any(l in p_lower for l in low_interest):
            interest = "Low"
            reason = "Numeric identifier"

        results.append({
            "name": param,
            "interest": interest,
            "reason": reason
        })
        
    return sorted(results, key=lambda x: {"High": 0, "Medium": 1, "Low": 2}[x["interest"]])
