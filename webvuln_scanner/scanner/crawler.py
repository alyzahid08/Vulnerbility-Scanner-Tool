"""
Crawler: finds links & forms on the target site (staying on the same domain)
so scan modules have real injection points (URL params, form fields) to test.
"""

from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup


class Crawler:
    def __init__(self, http_client, base_url, max_pages=25):
        self.http = http_client
        self.base_url = base_url
        self.domain = urlparse(base_url).netloc
        self.max_pages = max_pages
        self.visited = set()
        self.pages = []          # list of {"url": ..., "forms": [...]}

    def _same_domain(self, url):
        return urlparse(url).netloc in ("", self.domain)

    def crawl(self):
        queue = [self.base_url]
        while queue and len(self.visited) < self.max_pages:
            url = queue.pop(0)
            if url in self.visited:
                continue
            self.visited.add(url)

            resp = self.http.get(url)
            if resp is None or resp.status_code != 200:
                continue

            soup = BeautifulSoup(resp.text, "html.parser")
            self.pages.append({"url": url, "forms": self._extract_forms(soup, url)})

            for a in soup.find_all("a", href=True):
                link = urljoin(url, a["href"]).split("#")[0]
                if self._same_domain(link) and link not in self.visited:
                    queue.append(link)

        return self.pages

    def _extract_forms(self, soup, page_url):
        forms = []
        for form in soup.find_all("form"):
            action = urljoin(page_url, form.get("action") or page_url)
            method = (form.get("method") or "get").lower()
            inputs = []
            for tag in form.find_all(["input", "textarea", "select"]):
                name = tag.get("name")
                if name:
                    inputs.append(name)
            forms.append({"action": action, "method": method, "inputs": inputs})
        return forms
