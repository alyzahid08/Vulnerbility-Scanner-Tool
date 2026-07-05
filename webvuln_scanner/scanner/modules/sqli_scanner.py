import re
from urllib.parse import urlparse, parse_qs

from .base import BaseModule
from ..report import Finding


# Signatures of common DB errors leaking through to the response.
# If a single-quote payload triggers one of these, the input isn't
# parameterized/sanitized properly.
DB_ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",       # MySQL
    r"warning: mysql",
    r"unclosed quotation mark after the character string",  # MSSQL
    r"quoted string not properly terminated",       # Oracle
    r"pg_query\(\)",                                 # PostgreSQL (PHP)
    r"sqlite3.OperationalError",                     # SQLite
    r"ORA-\d{5}",                                    # Oracle error codes
]

PAYLOAD = "'"  # single quote is enough to break naive SQL string concatenation


class SQLiModule(BaseModule):
    """Non-destructive error-based SQL injection probe."""
    name = "sqli"

    def run(self, target, pages):
        for page in pages:
            self._test_url_params(page["url"])
            for form in page["forms"]:
                self._test_form(form)

    def _find_error(self, text):
        text_lower = text.lower()
        for pattern in DB_ERROR_SIGNATURES:
            if re.search(pattern, text_lower, re.IGNORECASE):
                return pattern
        return None

    def _test_url_params(self, url):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        if not params:
            return

        for param in params:
            test_params = {k: (PAYLOAD if k == param else v[0]) for k, v in params.items()}
            resp = self.http.get(parsed._replace(query="").geturl(), params=test_params)
            if resp is None:
                continue
            match = self._find_error(resp.text)
            if match:
                self.report.add(Finding(
                    title="Possible SQL Injection (error-based)",
                    severity="Critical",
                    url=resp.url,
                    description=f"Parameter '{param}' triggered a database error when sent a single quote.",
                    evidence=f"Matched error signature: {match}",
                ))

    def _test_form(self, form):
        if not form["inputs"]:
            return
        data = {name: PAYLOAD for name in form["inputs"]}

        if form["method"] == "post":
            resp = self.http.post(form["action"], data=data)
        else:
            resp = self.http.get(form["action"], params=data)

        if resp is None:
            return
        match = self._find_error(resp.text)
        if match:
            self.report.add(Finding(
                title="Possible SQL Injection (error-based, form)",
                severity="Critical",
                url=form["action"],
                description=f"Form fields {form['inputs']} triggered a database error.",
                evidence=f"Matched error signature: {match}",
            ))
