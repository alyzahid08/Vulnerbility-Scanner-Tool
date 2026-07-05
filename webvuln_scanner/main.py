#!/usr/bin/env python3
"""
WebVulnScanner - a modular web vulnerability scanner for AUTHORIZED testing
(bug bounty programs, your own apps, or environments you have written
permission to test).

Usage:
    python main.py -u https://target.com
    python main.py -u https://target.com -m headers,xss
    python main.py -u https://target.com -o report.html --format html
    python main.py -u https://target.com --max-pages 50 --delay 0.5

IMPORTANT: Only run this against targets you are authorized to test.
Unauthorized scanning of systems is illegal in most jurisdictions.
"""

import argparse
import sys

from scanner.http_client import HTTPClient
from scanner.crawler import Crawler
from scanner.report import Report
from scanner.modules import ALL_MODULES


def parse_args():
    parser = argparse.ArgumentParser(
        description="Modular web vulnerability scanner (authorized testing only)."
    )
    parser.add_argument("-u", "--url", required=True, help="Target base URL, e.g. https://example.com")
    parser.add_argument(
        "-m", "--modules", default="recon,headers,xss,sqli",
        help=f"Comma-separated modules to run. Available: {', '.join(ALL_MODULES.keys())}"
    )
    parser.add_argument("-o", "--output", help="Path to write the report file")
    parser.add_argument("--format", choices=["text", "json", "html"], default="text",
                         help="Report output format (default: text, printed to screen)")
    parser.add_argument("--max-pages", type=int, default=25, help="Max pages to crawl")
    parser.add_argument("--delay", type=float, default=0.3, help="Delay between requests (seconds)")
    parser.add_argument("--no-verify-ssl", action="store_true", help="Disable SSL certificate verification")
    return parser.parse_args()


def confirm_authorization(url):
    print(f"\nTarget: {url}")
    answer = input(
        "You confirm you are AUTHORIZED to scan this target "
        "(bug bounty program in scope, or your own system)? [y/N]: "
    ).strip().lower()
    if answer != "y":
        print("Aborting. Only scan targets you're authorized to test.")
        sys.exit(1)


def main():
    args = parse_args()
    confirm_authorization(args.url)

    requested = [m.strip() for m in args.modules.split(",") if m.strip()]
    unknown = [m for m in requested if m not in ALL_MODULES]
    if unknown:
        print(f"Unknown module(s): {', '.join(unknown)}")
        print(f"Available: {', '.join(ALL_MODULES.keys())}")
        sys.exit(1)

    http = HTTPClient(delay=args.delay, verify_ssl=not args.no_verify_ssl)
    report = Report(target=args.url)

    print(f"[*] Crawling {args.url} (max {args.max_pages} pages)...")
    crawler = Crawler(http, args.url, max_pages=args.max_pages)
    pages = crawler.crawl()
    print(f"[*] Crawled {len(pages)} page(s).")

    for name in requested:
        module_cls = ALL_MODULES[name]
        print(f"[*] Running module: {name}")
        module = module_cls(http, report)
        module.run(args.url, pages)

    print("\n" + "=" * 60)
    if args.format == "text" or not args.output:
        print(report.to_text())

    if args.output:
        if args.format == "json":
            report.to_json(args.output)
        elif args.format == "html":
            report.to_html(args.output)
        else:
            with open(args.output, "w") as fh:
                fh.write(report.to_text())
        print(f"\n[+] Report written to {args.output}")


if __name__ == "__main__":
    main()
