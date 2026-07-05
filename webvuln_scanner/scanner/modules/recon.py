from .base import BaseModule
from ..report import Finding


TECH_SIGNATURES = {
    "WordPress": ["wp-content", "wp-includes"],
    "Django": ["csrfmiddlewaretoken"],
    "Laravel": ["laravel_session"],
    "Express/Node": ["x-powered-by: express"],
    "jQuery": ["jquery.js", "jquery.min.js"],
    "Bootstrap": ["bootstrap.min.css", "bootstrap.css"],
}


class ReconModule(BaseModule):
    """Basic fingerprinting: server banner, cookies, tech stack guesses."""
    name = "recon"

    def run(self, target, pages):
        resp = self.http.get(target)
        if resp is None:
            self.report.add(Finding(
                title="Target unreachable",
                severity="Info",
                url=target,
                description="Could not connect to target during recon.",
            ))
            return

        body_lower = resp.text.lower()
        headers_lower = "\n".join(f"{k}: {v}".lower() for k, v in resp.headers.items())

        detected = []
        for tech, signatures in TECH_SIGNATURES.items():
            if any(sig in body_lower or sig in headers_lower for sig in signatures):
                detected.append(tech)

        if detected:
            self.report.add(Finding(
                title="Technology fingerprint",
                severity="Info",
                url=target,
                description="Detected technologies based on response content/headers.",
                evidence=", ".join(detected),
            ))

        # Cookie flags
        for cookie in resp.cookies:
            flags_missing = []
            if not cookie.secure:
                flags_missing.append("Secure")
            if not cookie.has_nonstandard_attr("HttpOnly"):
                flags_missing.append("HttpOnly")
            if flags_missing:
                self.report.add(Finding(
                    title=f"Cookie missing flags: {cookie.name}",
                    severity="Low",
                    url=target,
                    description="Cookies without Secure/HttpOnly flags are more vulnerable to theft via XSS or network sniffing.",
                    evidence=f"Missing: {', '.join(flags_missing)}",
                ))
