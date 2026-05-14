import json
from typing import Dict, Any

def export_json(filepath: str, data: Dict[str, Any]):
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"[!] Failed to write JSON output: {str(e)}")

def export_markdown(filepath: str, data: Dict[str, Any]):
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(f"# WebHawk Report\\n\\n")
            f.write(f"**Target:** {data.get('target')}\\n\\n")
            f.write(f"**Status:** {data.get('status_code')}\\n\\n")
            
            f.write("## Detected Technologies\\n")
            for tech in data.get('technologies', []):
                f.write(f"- **{tech['name']}** (Confidence: {tech['confidence']})\\n")
                if 'reasoning' in tech:
                    f.write(f"  - Reasoning: {tech['reasoning']}\\n")
            f.write("\\n")
            
            f.write("## Security Headers\\n")
            for header, info in data.get('security_headers', {}).items():
                f.write(f"- **{header}**: {info['status']}\\n")
            f.write("\\n")
            
            params = data.get('parameters', [])
            if params:
                f.write("## Interesting Parameters\\n")
                for p in params:
                    f.write(f"- `{p['name']}` ({p['interest']} interest) - {p['reason']}\\n")
                f.write("\\n")
                
            lfi_results = data.get('lfi_results', [])
            if lfi_results:
                f.write("## Possible LFI Behavior\\n")
                for r in lfi_results:
                    f.write(f"- Detected indicator `{r['indicator']}` using payload `{r['payload']}`.\\n")
                f.write("\\n**Recommendation:** Validate file parameters using strict allowlists and avoid directly including user-controlled paths.\\n")
                
    except Exception as e:
        print(f"[!] Failed to write Markdown output: {str(e)}")
