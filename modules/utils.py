import urllib.parse

def is_valid_url(url: str) -> bool:
    """Check if a given string is a valid URL."""
    try:
        result = urllib.parse.urlparse(url)
        return all([result.scheme, result.netloc])
    except ValueError:
        return False

def redact_sensitive(text: str, max_length: int = 300) -> str:
    """
    Truncate and redact potentially sensitive text.
    Replaces trailing text with [REDACTED] to avoid dumping full files.
    """
    if not text:
        return ""
    text = str(text)
    if len(text) > max_length:
        return text[:max_length] + "...[REDACTED]"
    return text + " ...[REDACTED]"

def replace_param_in_url(url: str, param_name: str, payload: str) -> str:
    """
    Replaces the value of a specific parameter in a URL with a payload.
    If the parameter doesn't exist, it appends it.
    """
    parsed = urllib.parse.urlparse(url)
    query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    
    query_params[param_name] = [payload]
    
    # Rebuild query string
    new_query = urllib.parse.urlencode(query_params, doseq=True)
    
    # Rebuild URL
    new_url = urllib.parse.urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.params,
        new_query,
        parsed.fragment
    ))
    return new_url
