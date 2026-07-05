from .base import BaseModule
from ..report import Finding


class SecurityHeadersModule(BaseModule):
    """Checks for missing/misconfigured HTTP security headers."""
    name = "security-headers"

    REQUIRED_HEADERS = {
        "Content-Security-Policy": "Helps prevent XSS by restricting resource sources.",
        "X-Frame-Options": "Prevents clickjacking via iframes.",
        "X-Content-Type-Options": "Prevents MIME-sniffing attacks (should be 'nosniff').",
        "Strict-Transport-Security": "Forces HTTPS (HSTS).",
        "Referrer-Policy": "Controls how much referrer info is leaked.",
        "Permissions-Policy": "Restricts access to browser features (camera, mic, etc).",
    }

    def run(self, target, pages):
        resp = self.http.get(target)
        if resp is None:
            return

        headers = resp.headers
        for header, why in self.REQUIRED_HEADERS.items():
            if header not in headers:
                self.report.add(Finding(
                    title=f"Missing header: {header}",
                    severity="Low" if header != "Content-Security-Policy" else "Medium",
                    url=target,
                    description=why,
                    evidence=f"'{header}' not present in response headers",
                ))

        # Check for info-leaking headers
        for leaky in ("Server", "X-Powered-By"):
            if leaky in headers:
                self.report.add(Finding(
                    title=f"Information disclosure via {leaky} header",
                    severity="Info",
                    url=target,
                    description="Server/framework version disclosure can help attackers fingerprint your stack.",
                    evidence=f"{leaky}: {headers[leaky]}",
                ))
