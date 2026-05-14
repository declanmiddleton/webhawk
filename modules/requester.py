import requests
import time
from typing import Tuple, Dict, Any, Optional

class Requester:
    def __init__(self, user_agent: str = "WebHawk/1.0", timeout: int = 10, delay: float = 0.3, follow_redirects: bool = False):
        self.user_agent = user_agent
        self.timeout = timeout
        self.delay = delay
        self.follow_redirects = follow_redirects
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.user_agent})

    def request(self, url: str, method: str = "GET") -> Tuple[Optional[requests.Response], Optional[str]]:
        """
        Send an HTTP request with built-in delay, timeout, and exception handling.
        Returns a tuple of (Response object, Error message).
        """
        if self.delay > 0:
            time.sleep(self.delay)

        try:
            response = self.session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                allow_redirects=self.follow_redirects,
                verify=False # In a real pentest tool, often we want to ignore SSL errors for internal targets
            )
            return response, None
        except requests.exceptions.Timeout:
            return None, f"Connection to {url} timed out after {self.timeout}s."
        except requests.exceptions.TooManyRedirects:
            return None, f"Too many redirects for {url}."
        except requests.exceptions.SSLError:
            return None, f"SSL Error encountered for {url}."
        except requests.exceptions.ConnectionError:
            return None, f"Failed to connect to {url}."
        except Exception as e:
            return None, f"An unexpected error occurred: {str(e)}"
