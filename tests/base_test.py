#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Base class for all OWASP security tests."""

import requests
from urllib.parse import urlparse, urljoin
from abc import ABC, abstractmethod
import warnings

# Suppress SSL warnings when verify=False
warnings.filterwarnings('ignore', message='Unverified HTTPS request')


class BaseSecurityTest(ABC):
    """Abstract base class for security tests."""
    
    def __init__(self, target_url: str, options: dict = None):
        self.target_url = target_url
        self.options = options or {}
        self.findings = []
        self.passed = []
        self.session = self._create_session()
        self.parsed_url = urlparse(target_url)
        
    def _create_session(self) -> requests.Session:
        """Create a configured requests session."""
        session = requests.Session()
        
        # Set headers
        session.headers.update({
            "User-Agent": self.options.get("user_agent", "OWASP-Scanner/1.0"),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
        })
        
        # Add custom headers
        if self.options.get("headers"):
            session.headers.update(self.options["headers"])
        
        # Add cookies
        if self.options.get("cookies"):
            session.cookies.update(self.options["cookies"])
        
        return session
    
    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        """Make a request with configured options."""
        kwargs.setdefault("timeout", self.options.get("timeout", 10))
        kwargs.setdefault("verify", self.options.get("verify_ssl", False))
        kwargs.setdefault("allow_redirects", True)
        
        return self.session.request(method, url, **kwargs)
    
    def get(self, url: str, **kwargs) -> requests.Response:
        """Make a GET request."""
        return self.request("GET", url, **kwargs)
    
    def post(self, url: str, **kwargs) -> requests.Response:
        """Make a POST request."""
        return self.request("POST", url, **kwargs)
    
    def add_finding(self, title: str, description: str, severity: str = "MEDIUM", 
                    evidence: str = None, remediation: str = None):
        """Add a security finding."""
        self.findings.append({
            "title": title,
            "description": description,
            "severity": severity,
            "evidence": evidence,
            "remediation": remediation
        })
    
    def add_passed(self, title: str, description: str):
        """Add a passed test."""
        self.passed.append({
            "title": title,
            "description": description
        })
    
    def build_url(self, path: str) -> str:
        """Build a full URL from a path."""
        return urljoin(self.target_url, path)
    
    def calculate_score(self) -> int:
        """Calculate security score (0-100)."""
        total_tests = len(self.findings) + len(self.passed)
        if total_tests == 0:
            return 100
        return int((len(self.passed) / total_tests) * 100)
    
    @abstractmethod
    def run(self) -> dict:
        """Run the security test. Must be implemented by subclasses."""
        pass
    
    def get_results(self) -> dict:
        """Get test results."""
        return {
            "findings": self.findings,
            "passed": self.passed,
            "status": "completed",
            "score": self.calculate_score()
        }

