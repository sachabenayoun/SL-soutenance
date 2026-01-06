#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔═══════════════════════════════════════════════════════════════════════════════╗
║                    OWASP TOP 10 2025 - SECURITY SCANNER                       ║
║                        Comprehensive Web Vulnerability Tester                  ║
╚═══════════════════════════════════════════════════════════════════════════════╝

Author: Security Testing Tool
Version: 1.0.0
Description: Tests web applications against OWASP Top 10 2025 vulnerabilities
"""

import argparse
import sys
import json
import time
from datetime import datetime
from urllib.parse import urlparse, urljoin
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.markdown import Markdown
from rich import box
from rich.live import Live
from rich.layout import Layout
from rich.text import Text

# Import test modules
from tests.a01_broken_access_control import BrokenAccessControlTest
from tests.a02_security_misconfiguration import SecurityMisconfigurationTest
from tests.a03_supply_chain import SupplyChainTest
from tests.a04_cryptographic_failures import CryptographicFailuresTest
from tests.a05_injection import InjectionTest
from tests.a06_insecure_design import InsecureDesignTest
from tests.a07_authentication_failures import AuthenticationFailuresTest
from tests.a08_integrity_failures import IntegrityFailuresTest
from tests.a09_logging_failures import LoggingFailuresTest
from tests.a10_exceptional_conditions import ExceptionalConditionsTest
from report_generator import ReportGenerator

console = Console()

BANNER = """
[bold cyan]
   ██████  ██     ██  █████  ███████ ██████      ███████  ██████  █████  ███    ██ ███    ██ ███████ ██████  
  ██    ██ ██     ██ ██   ██ ██      ██   ██     ██      ██      ██   ██ ████   ██ ████   ██ ██      ██   ██ 
  ██    ██ ██  █  ██ ███████ ███████ ██████      ███████ ██      ███████ ██ ██  ██ ██ ██  ██ █████   ██████  
  ██    ██ ██ ███ ██ ██   ██      ██ ██               ██ ██      ██   ██ ██  ██ ██ ██  ██ ██ ██      ██   ██ 
   ██████   ███ ███  ██   ██ ███████ ██          ███████  ██████ ██   ██ ██   ████ ██   ████ ███████ ██   ██ 
[/bold cyan]
[bold yellow]                           ═══════ TOP 10 2025 EDITION ═══════[/bold yellow]
[dim]                              Comprehensive Security Scanner[/dim]
"""

OWASP_CATEGORIES = {
    "A01": {"name": "Broken Access Control", "class": BrokenAccessControlTest, "severity": "CRITICAL"},
    "A02": {"name": "Security Misconfiguration", "class": SecurityMisconfigurationTest, "severity": "HIGH"},
    "A03": {"name": "Software Supply Chain Failures", "class": SupplyChainTest, "severity": "HIGH"},
    "A04": {"name": "Cryptographic Failures", "class": CryptographicFailuresTest, "severity": "CRITICAL"},
    "A05": {"name": "Injection", "class": InjectionTest, "severity": "CRITICAL"},
    "A06": {"name": "Insecure Design", "class": InsecureDesignTest, "severity": "HIGH"},
    "A07": {"name": "Authentication Failures", "class": AuthenticationFailuresTest, "severity": "CRITICAL"},
    "A08": {"name": "Software or Data Integrity Failures", "class": IntegrityFailuresTest, "severity": "HIGH"},
    "A09": {"name": "Security Logging and Alerting Failures", "class": LoggingFailuresTest, "severity": "MEDIUM"},
    "A10": {"name": "Mishandling of Exceptional Conditions", "class": ExceptionalConditionsTest, "severity": "MEDIUM"},
}


class OWASPScanner:
    """Main scanner class that orchestrates all security tests."""
    
    def __init__(self, target_url: str, options: dict = None):
        self.target_url = self._normalize_url(target_url)
        self.options = options or {}
        self.results = {}
        self.start_time = None
        self.end_time = None
        
    def _normalize_url(self, url: str) -> str:
        """Ensure URL has proper scheme."""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        return url.rstrip('/')
    
    def validate_target(self) -> bool:
        """Validate that target URL is accessible."""
        import requests
        try:
            response = requests.get(self.target_url, timeout=10, verify=False)
            return True
        except Exception as e:
            console.print(f"[red]✗ Cannot reach target: {e}[/red]")
            return False
    
    def run_all_tests(self, selected_tests: list = None):
        """Execute all or selected security tests."""
        self.start_time = datetime.now()
        
        console.print(BANNER)
        console.print(Panel(
            f"[bold green]Target:[/bold green] {self.target_url}\n"
            f"[bold green]Started:[/bold green] {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"[bold green]Tests:[/bold green] {len(selected_tests) if selected_tests else 'All 10 categories'}",
            title="[bold white]Scan Configuration[/bold white]",
            border_style="cyan"
        ))
        
        # Validate target
        console.print("\n[bold yellow]⚡ Validating target...[/bold yellow]")
        if not self.validate_target():
            return None
        console.print("[bold green]✓ Target is reachable[/bold green]\n")
        
        tests_to_run = selected_tests if selected_tests else list(OWASP_CATEGORIES.keys())
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console
        ) as progress:
            
            main_task = progress.add_task("[cyan]Running security tests...", total=len(tests_to_run))
            
            for test_id in tests_to_run:
                if test_id not in OWASP_CATEGORIES:
                    console.print(f"[yellow]⚠ Unknown test category: {test_id}[/yellow]")
                    continue
                
                category = OWASP_CATEGORIES[test_id]
                progress.update(main_task, description=f"[cyan]Testing {test_id}: {category['name']}...")
                
                try:
                    test_instance = category["class"](self.target_url, self.options)
                    result = test_instance.run()
                    self.results[test_id] = {
                        "name": category["name"],
                        "severity": category["severity"],
                        "findings": result.get("findings", []),
                        "passed": result.get("passed", []),
                        "status": result.get("status", "completed"),
                        "score": result.get("score", 0),
                        "details": result.get("details", "")
                    }
                except Exception as e:
                    self.results[test_id] = {
                        "name": category["name"],
                        "severity": category["severity"],
                        "findings": [],
                        "passed": [],
                        "status": "error",
                        "score": 0,
                        "details": f"Test error: {str(e)}"
                    }
                
                progress.advance(main_task)
        
        self.end_time = datetime.now()
        return self.results
    
    def display_results(self):
        """Display results in a formatted table."""
        console.print("\n")
        
        # Summary Table
        table = Table(
            title="[bold white]🔒 OWASP Top 10 2025 - Scan Results[/bold white]",
            box=box.DOUBLE_EDGE,
            show_header=True,
            header_style="bold magenta"
        )
        
        table.add_column("ID", style="cyan", width=6)
        table.add_column("Category", style="white", width=40)
        table.add_column("Severity", justify="center", width=12)
        table.add_column("Findings", justify="center", width=10)
        table.add_column("Status", justify="center", width=12)
        table.add_column("Score", justify="center", width=8)
        
        total_findings = 0
        total_score = 0
        
        for test_id, result in self.results.items():
            severity_color = {
                "CRITICAL": "red",
                "HIGH": "orange1",
                "MEDIUM": "yellow",
                "LOW": "green"
            }.get(result["severity"], "white")
            
            finding_count = len(result["findings"])
            total_findings += finding_count
            total_score += result["score"]
            
            status_icon = {
                "completed": "[green]✓ Done[/green]",
                "error": "[red]✗ Error[/red]",
                "warning": "[yellow]⚠ Warn[/yellow]"
            }.get(result["status"], "[white]?[/white]")
            
            finding_style = "red bold" if finding_count > 0 else "green"
            score_style = "green" if result["score"] >= 80 else ("yellow" if result["score"] >= 50 else "red")
            
            table.add_row(
                test_id,
                result["name"],
                f"[{severity_color}]{result['severity']}[/{severity_color}]",
                f"[{finding_style}]{finding_count}[/{finding_style}]",
                status_icon,
                f"[{score_style}]{result['score']}/100[/{score_style}]"
            )
        
        console.print(table)
        
        # Overall Score
        avg_score = total_score // len(self.results) if self.results else 0
        score_color = "green" if avg_score >= 80 else ("yellow" if avg_score >= 50 else "red")
        
        duration = (self.end_time - self.start_time).total_seconds()
        
        console.print(Panel(
            f"[bold]Total Findings:[/bold] [{('red' if total_findings > 0 else 'green')}]{total_findings}[/]\n"
            f"[bold]Overall Security Score:[/bold] [{score_color}]{avg_score}/100[/]\n"
            f"[bold]Scan Duration:[/bold] {duration:.2f} seconds\n"
            f"[bold]Completed:[/bold] {self.end_time.strftime('%Y-%m-%d %H:%M:%S')}",
            title="[bold white]📊 Summary[/bold white]",
            border_style=score_color
        ))
        
        # Detailed Findings
        if total_findings > 0:
            console.print("\n[bold red]⚠️  VULNERABILITY DETAILS[/bold red]\n")
            
            for test_id, result in self.results.items():
                if result["findings"]:
                    console.print(Panel(
                        "\n".join([f"• {f['title']}: {f['description']}" for f in result["findings"]]),
                        title=f"[bold]{test_id}: {result['name']}[/bold]",
                        border_style="red"
                    ))
        
        return avg_score


def main():
    parser = argparse.ArgumentParser(
        description="OWASP Top 10 2025 Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py https://example.com
  python scanner.py https://example.com --tests A01 A05 A07
  python scanner.py https://example.com --output report.html --format html
  python scanner.py https://example.com --verbose --timeout 30
        """
    )
    
    parser.add_argument("target", help="Target URL to scan")
    parser.add_argument(
        "--tests", "-t",
        nargs="+",
        choices=list(OWASP_CATEGORIES.keys()),
        help="Specific tests to run (e.g., A01 A05 A07)"
    )
    parser.add_argument(
        "--output", "-o",
        help="Output file for the report"
    )
    parser.add_argument(
        "--format", "-f",
        choices=["html", "json", "txt"],
        default="html",
        help="Report format (default: html)"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds (default: 10)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose output"
    )
    parser.add_argument(
        "--no-ssl-verify",
        action="store_true",
        help="Disable SSL certificate verification"
    )
    parser.add_argument(
        "--user-agent",
        default="OWASP-Scanner/1.0",
        help="Custom User-Agent string"
    )
    parser.add_argument(
        "--cookies",
        help="Cookies to include (format: key1=value1;key2=value2)"
    )
    parser.add_argument(
        "--headers",
        help="Custom headers (format: Header1:Value1,Header2:Value2)"
    )
    
    args = parser.parse_args()
    
    # Parse options
    options = {
        "timeout": args.timeout,
        "verbose": args.verbose,
        "verify_ssl": not args.no_ssl_verify,
        "user_agent": args.user_agent,
        "cookies": {},
        "headers": {}
    }
    
    if args.cookies:
        for cookie in args.cookies.split(";"):
            if "=" in cookie:
                key, value = cookie.split("=", 1)
                options["cookies"][key.strip()] = value.strip()
    
    if args.headers:
        for header in args.headers.split(","):
            if ":" in header:
                key, value = header.split(":", 1)
                options["headers"][key.strip()] = value.strip()
    
    # Run scanner
    scanner = OWASPScanner(args.target, options)
    results = scanner.run_all_tests(args.tests)
    
    if results:
        score = scanner.display_results()
        
        # Generate report if output specified
        if args.output:
            report_gen = ReportGenerator(scanner.target_url, results, scanner.start_time, scanner.end_time)
            
            if args.format == "html":
                report_gen.generate_html(args.output)
            elif args.format == "json":
                report_gen.generate_json(args.output)
            else:
                report_gen.generate_txt(args.output)
            
            console.print(f"\n[bold green]✓ Report saved to: {args.output}[/bold green]")
        
        # Exit with appropriate code
        sys.exit(0 if score >= 70 else 1)
    else:
        console.print("[bold red]✗ Scan failed[/bold red]")
        sys.exit(2)


if __name__ == "__main__":
    main()

