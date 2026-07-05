"""
BaseModule: every scan module (headers, XSS, SQLi, recon...) inherits from this.

This is the payoff of learning inheritance/polymorphism:
main.py doesn't care WHAT kind of module it's running -- it just calls
module.run() on each one. Each subclass defines its own run() logic.
"""

from abc import ABC, abstractmethod


class BaseModule(ABC):
    name = "base"

    def __init__(self, http_client, report):
        self.http = http_client
        self.report = report

    @abstractmethod
    def run(self, target, pages):
        """
        target: the base URL being scanned
        pages: list of {"url":..., "forms":[...]} from the Crawler
        Must add Finding objects to self.report as issues are discovered.
        """
        raise NotImplementedError
