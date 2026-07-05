import uuid
from urllib.parse import urlparse, parse_qs

from .base import BaseModule
from ..report import Finding


class XSSModule(BaseModule):
    """
    Non-destructive reflected-XSS probe.

    Strategy: inject a unique, harmless marker containing '<' and '>' into
    every URL parameter and form field. If the marker comes back UNESCAPED
    in the response HTML, the input isn't being sanitized -> likely XSS.

    We never send a real payload like <script>alert(1)</script> against a
    live target we don't control the impact of -- the marker is enough to
    prove the vulnerability exists without risking side effects.
    """
    name = "xss"

    def _marker(self):
        token = uuid.uuid4().hex[:8]
        return f"xsschk{token}", f"<xsschk{token}>"

    def run(self, target, pages):
        for page in pages:
            self._test_url_params(page["url"])
            for form in page["forms"]:
                self._test_form(form)

    def _test_url_params(self, url):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        if not params:
            return

        for param in params:
            token, marker = self._marker()
            test_params = {k: (marker if k == param else v[0]) for k, v in params.items()}
            resp = self.http.get(parsed._replace(query="").geturl(), params=test_params)
            if resp is not None and marker in resp.text:
                self.report.add(Finding(
                    title="Reflected XSS (URL parameter)",
                    severity="High",
                    url=resp.url,
                    description=f"Parameter '{param}' reflects unescaped HTML in the response.",
                    evidence=f"Injected marker '{marker}' was found unescaped in the page.",
                ))

    def _test_form(self, form):
        if not form["inputs"]:
            return
        token, marker = self._marker()
        data = {name: marker for name in form["inputs"]}

        if form["method"] == "post":
            resp = self.http.post(form["action"], data=data)
        else:
            resp = self.http.get(form["action"], params=data)

        if resp is not None and marker in resp.text:
            self.report.add(Finding(
                title="Reflected XSS (form field)",
                severity="High",
                url=form["action"],
                description=f"Form fields {form['inputs']} reflect unescaped HTML.",
                evidence=f"Injected marker '{marker}' was found unescaped in the page.",
            ))
