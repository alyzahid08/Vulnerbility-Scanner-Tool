"""
HTTPClient: a thin wrapper around requests.Session.

Why a class instead of just calling requests.get() everywhere?
- Keeps shared config (headers, timeout, delay) in ONE place.
- Every module (xss, sqli, headers...) reuses the same client -> consistent behavior.
- Easy to add rate-limiting / retries later without touching every module.
"""

import time
import requests


class HTTPClient:
    def __init__(self, timeout=10, delay=0.3, user_agent=None, verify_ssl=True):
        self.session = requests.Session()
        self.timeout = timeout
        self.delay = delay          # polite delay between requests (don't hammer targets)
        self.verify_ssl = verify_ssl
        self.session.headers.update({
            "User-Agent": user_agent or "WebVulnScanner/1.0 (authorized-testing)"
        })

    def get(self, url, params=None, **kwargs):
        time.sleep(self.delay)
        try:
            return self.session.get(
                url, params=params, timeout=self.timeout,
                verify=self.verify_ssl, **kwargs
            )
        except requests.RequestException as e:
            return None

    def post(self, url, data=None, **kwargs):
        time.sleep(self.delay)
        try:
            return self.session.post(
                url, data=data, timeout=self.timeout,
                verify=self.verify_ssl, **kwargs
            )
        except requests.RequestException as e:
            return None
