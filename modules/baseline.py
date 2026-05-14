import hashlib
from difflib import SequenceMatcher
from dataclasses import dataclass
from typing import Optional, Dict, Any

@dataclass
class BaselineProfile:
    status_code: int
    length: int
    word_count: int
    line_count: int
    response_hash: str

def create_baseline(response_text: str, status_code: int) -> BaselineProfile:
    return BaselineProfile(
        status_code=status_code,
        length=len(response_text),
        word_count=len(response_text.split()),
        line_count=len(response_text.splitlines()),
        response_hash=hashlib.md5(response_text.encode('utf-8')).hexdigest()
    )

def compare_baseline(baseline: BaselineProfile, response_text: str, status_code: int) -> Dict[str, Any]:
    current_length = len(response_text)
    
    # Prevent divide by zero
    max_len = max(baseline.length, current_length)
    if max_len == 0:
        diff_percent = 0.0
    else:
        diff_percent = (abs(baseline.length - current_length) / max_len) * 100

    return {
        "status_code_changed": baseline.status_code != status_code,
        "length_diff_bytes": current_length - baseline.length,
        "difference_percent": round(diff_percent, 2),
        "hash_changed": baseline.response_hash != hashlib.md5(response_text.encode('utf-8')).hexdigest()
    }
