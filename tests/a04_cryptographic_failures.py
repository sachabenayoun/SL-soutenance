#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A04:2025 - Cryptographic Failures
Tests for weak encryption, exposed sensitive data, certificate issues, etc.
"""

from .base_test import BaseSecurityTest
import re
import ssl
import socket
from urllib.parse import urlparse


class CryptographicFailuresTest(BaseSecurityTest):
    """Test for Cryptographic Failure vulnerabilities."""
    
    SENSITIVE_PATTERNS = {
        "api_key": {
            "pattern": r'(?:api[_-]?key|apikey)["\']?\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?',
            "description": "API Key exposed"
        },
        "aws_key": {
            "pattern": r'(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}',
            "description": "AWS Access Key"
        },
        "aws_secret": {
            "pattern": r'(?:aws[_-]?secret|secret[_-]?key)["\']?\s*[:=]\s*["\']?([a-zA-Z0-9/+=]{40})["\']?',
            "description": "AWS Secret Key"
        },
        "github_token": {
            "pattern": r'ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}',
            "description": "GitHub Token"
        },
        "jwt_secret": {
            "pattern": r'(?:jwt[_-]?secret|secret[_-]?key)["\']?\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?',
            "description": "JWT Secret"
        },
        "private_key": {
            "pattern": r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
            "description": "Private Key"
        },
        "password_field": {
            "pattern": r'(?:password|passwd|pwd)["\']?\s*[:=]\s*["\']?([^\s"\']{4,})["\']?',
            "description": "Hardcoded Password"
        },
        "database_url": {
            "pattern": r'(?:mysql|postgres|mongodb|redis)://[^\s"\'<>]+',
            "description": "Database Connection String"
        },
        "bearer_token": {
            "pattern": r'Bearer\s+[a-zA-Z0-9_\-\.]+',
            "description": "Bearer Token"
        },
        "credit_card": {
            "pattern": r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b',
            "description": "Credit Card Number"
        },
        "ssn": {
            "pattern": r'\b\d{3}-\d{2}-\d{4}\b',
            "description": "Social Security Number"
        },
        "email_password": {
            "pattern": r'(?:smtp|mail)[_-]?(?:password|pass)["\']?\s*[:=]\s*["\']?([^\s"\']{4,})["\']?',
            "description": "Email Password"
        }
    }
    
    WEAK_CIPHERS = [
        'RC4', 'DES', '3DES', 'MD5', 'SHA1', 'NULL', 'EXPORT', 'anon'
    ]
    
    def run(self) -> dict:
        """Execute Cryptographic Failures tests."""
        self._test_https_enforcement()
        self._test_certificate_validation()
        self._test_tls_version()
        self._test_cipher_suites()
        self._test_sensitive_data_exposure()
        self._test_password_transmission()
        self._test_hashing_in_client()
        self._test_hsts_preload()
        
        return self.get_results()
    
    def _test_https_enforcement(self):
        """Test if HTTPS is enforced."""
        if self.target_url.startswith('http://'):
            # Try HTTPS version
            https_url = self.target_url.replace('http://', 'https://')
            try:
                response = self.get(https_url)
                self.add_finding(
                    title="HTTPS Available but Not Default",
                    description="Site accessible via HTTP when HTTPS is available",
                    severity="HIGH",
                    evidence=f"HTTP: {self.target_url}\nHTTPS: {https_url}",
                    remediation="Redirect all HTTP traffic to HTTPS"
                )
            except Exception:
                self.add_finding(
                    title="HTTPS Not Available",
                    description="Site does not support HTTPS",
                    severity="CRITICAL",
                    evidence=f"URL: {self.target_url}",
                    remediation="Implement HTTPS with a valid SSL certificate"
                )
            return
        
        # Check if HTTP redirects to HTTPS
        http_url = self.target_url.replace('https://', 'http://')
        try:
            response = self.get(http_url, allow_redirects=False)
            
            if response.status_code in [301, 302, 307, 308]:
                location = response.headers.get('Location', '')
                if location.startswith('https://'):
                    self.add_passed(
                        title="HTTP to HTTPS Redirect",
                        description="HTTP traffic is properly redirected to HTTPS"
                    )
                else:
                    self.add_finding(
                        title="No HTTPS Redirect",
                        description="HTTP does not redirect to HTTPS",
                        severity="MEDIUM",
                        evidence=f"Redirect location: {location}",
                        remediation="Configure server to redirect HTTP to HTTPS"
                    )
            else:
                self.add_finding(
                    title="HTTP Still Accessible",
                    description="Site is accessible via unencrypted HTTP",
                    severity="MEDIUM",
                    evidence=f"HTTP URL accessible: {http_url}",
                    remediation="Redirect all HTTP traffic to HTTPS"
                )
        except Exception:
            self.add_passed(
                title="HTTP Not Accessible",
                description="HTTP port appears to be closed or redirects properly"
            )
    
    def _test_certificate_validation(self):
        """Test SSL certificate validity."""
        if not self.target_url.startswith('https'):
            return
        
        try:
            hostname = self.parsed_url.hostname
            port = self.parsed_url.port or 443
            
            context = ssl.create_default_context()
            
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check expiration
                    import datetime
                    not_after = ssl.cert_time_to_seconds(cert['notAfter'])
                    days_until_expiry = (not_after - datetime.datetime.now().timestamp()) / 86400
                    
                    if days_until_expiry < 0:
                        self.add_finding(
                            title="SSL Certificate Expired",
                            description="SSL certificate has expired",
                            severity="CRITICAL",
                            evidence=f"Expired: {cert['notAfter']}",
                            remediation="Renew SSL certificate immediately"
                        )
                    elif days_until_expiry < 30:
                        self.add_finding(
                            title="SSL Certificate Expiring Soon",
                            description=f"Certificate expires in {int(days_until_expiry)} days",
                            severity="MEDIUM",
                            evidence=f"Expires: {cert['notAfter']}",
                            remediation="Renew SSL certificate before expiration"
                        )
                    else:
                        self.add_passed(
                            title="SSL Certificate Valid",
                            description=f"Certificate valid for {int(days_until_expiry)} more days"
                        )
                        
        except ssl.CertificateError as e:
            self.add_finding(
                title="Invalid SSL Certificate",
                description="SSL certificate validation failed",
                severity="CRITICAL",
                evidence=str(e),
                remediation="Use a valid certificate from a trusted CA"
            )
        except Exception as e:
            pass
    
    def _test_tls_version(self):
        """Test for outdated TLS versions."""
        if not self.target_url.startswith('https'):
            return
        
        hostname = self.parsed_url.hostname
        port = self.parsed_url.port or 443
        
        weak_protocols = []
        
        # Test for TLS 1.0
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS)
            context.maximum_version = ssl.TLSVersion.TLSv1
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with context.wrap_socket(sock) as ssock:
                    weak_protocols.append("TLSv1.0")
        except Exception:
            pass
        
        # Test for TLS 1.1
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS)
            context.maximum_version = ssl.TLSVersion.TLSv1_1
            context.minimum_version = ssl.TLSVersion.TLSv1_1
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with context.wrap_socket(sock) as ssock:
                    weak_protocols.append("TLSv1.1")
        except Exception:
            pass
        
        if weak_protocols:
            self.add_finding(
                title="Weak TLS Versions Supported",
                description="Server supports deprecated TLS versions",
                severity="MEDIUM",
                evidence=f"Supported weak protocols: {', '.join(weak_protocols)}",
                remediation="Disable TLS 1.0 and 1.1. Use TLS 1.2 or 1.3 only."
            )
        else:
            self.add_passed(
                title="Modern TLS Only",
                description="Server only supports TLS 1.2 or higher"
            )
    
    def _test_cipher_suites(self):
        """Test for weak cipher suites."""
        if not self.target_url.startswith('https'):
            return
        
        try:
            hostname = self.parsed_url.hostname
            port = self.parsed_url.port or 443
            
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cipher = ssock.cipher()
                    
                    if cipher:
                        cipher_name = cipher[0]
                        weak_found = []
                        
                        for weak in self.WEAK_CIPHERS:
                            if weak.upper() in cipher_name.upper():
                                weak_found.append(weak)
                        
                        if weak_found:
                            self.add_finding(
                                title="Weak Cipher Suite",
                                description="Server uses weak cipher suite",
                                severity="MEDIUM",
                                evidence=f"Cipher: {cipher_name}\nWeak elements: {', '.join(weak_found)}",
                                remediation="Configure server to use strong cipher suites only"
                            )
                        else:
                            self.add_passed(
                                title="Strong Cipher Suite",
                                description=f"Using cipher: {cipher_name}"
                            )
                            
        except Exception:
            pass
    
    def _test_sensitive_data_exposure(self):
        """Test for sensitive data in responses."""
        try:
            response = self.get(self.target_url)
            exposed = []
            
            for name, info in self.SENSITIVE_PATTERNS.items():
                matches = re.findall(info["pattern"], response.text, re.IGNORECASE)
                if matches:
                    # Filter out false positives
                    real_matches = [m for m in matches if len(str(m)) > 8]
                    if real_matches:
                        exposed.append({
                            "type": info["description"],
                            "count": len(real_matches),
                            "sample": str(real_matches[0])[:20] + "..."
                        })
            
            if exposed:
                evidence = "\n".join([f"{e['type']}: {e['count']} instance(s)" for e in exposed])
                
                self.add_finding(
                    title="Sensitive Data Exposure",
                    description="Sensitive data found in page response",
                    severity="CRITICAL",
                    evidence=evidence,
                    remediation="Remove all sensitive data from client-facing responses. Use environment variables for secrets."
                )
            else:
                self.add_passed(
                    title="No Sensitive Data Exposed",
                    description="No sensitive data patterns found in response"
                )
                
        except Exception:
            pass
    
    def _test_password_transmission(self):
        """Test password field security."""
        try:
            response = self.get(self.target_url)
            
            # Check for password fields
            password_fields = re.findall(
                r'<input[^>]*type=["\']password["\'][^>]*>',
                response.text,
                re.IGNORECASE
            )
            
            if password_fields:
                # Check if form action is HTTPS
                form_pattern = r'<form[^>]*action=["\']([^"\']+)["\'][^>]*>'
                forms = re.findall(form_pattern, response.text, re.IGNORECASE)
                
                insecure_forms = []
                for form_action in forms:
                    if form_action.startswith('http://'):
                        insecure_forms.append(form_action)
                
                if insecure_forms:
                    self.add_finding(
                        title="Password Transmitted Over HTTP",
                        description="Password form submits over unencrypted connection",
                        severity="CRITICAL",
                        evidence="\n".join(insecure_forms),
                        remediation="Ensure all forms submit over HTTPS"
                    )
                else:
                    # Check for autocomplete on password fields
                    autocomplete_enabled = any(
                        'autocomplete="off"' not in field.lower() and 
                        'autocomplete="new-password"' not in field.lower()
                        for field in password_fields
                    )
                    
                    if autocomplete_enabled:
                        self.add_finding(
                            title="Password Autocomplete Enabled",
                            description="Password fields allow browser autocomplete",
                            severity="LOW",
                            evidence="Password inputs without autocomplete='off'",
                            remediation="Add autocomplete='off' or 'new-password' to password fields"
                        )
                    else:
                        self.add_passed(
                            title="Password Fields Secured",
                            description="Password fields have proper autocomplete settings"
                        )
                        
        except Exception:
            pass
    
    def _test_hashing_in_client(self):
        """Check for client-side hashing patterns."""
        try:
            response = self.get(self.target_url)
            
            # Check for MD5/SHA1 usage in JavaScript
            weak_hash_patterns = [
                r'MD5\s*\(',
                r'sha1\s*\(',
                r'CryptoJS\.MD5',
                r'CryptoJS\.SHA1',
                r'\.digest\(["\']hex["\']\)',
            ]
            
            found_weak = []
            for pattern in weak_hash_patterns:
                if re.search(pattern, response.text, re.IGNORECASE):
                    found_weak.append(pattern)
            
            if found_weak:
                self.add_finding(
                    title="Weak Hashing Detected",
                    description="Client-side code uses weak hashing algorithms",
                    severity="MEDIUM",
                    evidence=f"Patterns found: {', '.join(found_weak)}",
                    remediation="Use SHA-256 or stronger. Don't hash passwords client-side."
                )
            else:
                self.add_passed(
                    title="No Weak Client Hashing",
                    description="No weak hashing patterns found in client code"
                )
                
        except Exception:
            pass
    
    def _test_hsts_preload(self):
        """Test HSTS preload configuration."""
        try:
            response = self.get(self.target_url)
            hsts = response.headers.get('Strict-Transport-Security', '')
            
            if not hsts:
                self.add_finding(
                    title="HSTS Not Configured",
                    description="HTTP Strict Transport Security header missing",
                    severity="MEDIUM",
                    evidence="No HSTS header found",
                    remediation="Add HSTS header with appropriate max-age"
                )
            else:
                issues = []
                
                # Check max-age
                max_age_match = re.search(r'max-age=(\d+)', hsts)
                if max_age_match:
                    max_age = int(max_age_match.group(1))
                    if max_age < 31536000:  # Less than 1 year
                        issues.append(f"max-age too short: {max_age} (recommend 31536000)")
                
                if 'includesubdomains' not in hsts.lower():
                    issues.append("Missing includeSubDomains")
                
                if 'preload' not in hsts.lower():
                    issues.append("Missing preload directive")
                
                if issues:
                    self.add_finding(
                        title="HSTS Configuration Incomplete",
                        description="HSTS header could be strengthened",
                        severity="LOW",
                        evidence=f"Current: {hsts}\nIssues: {', '.join(issues)}",
                        remediation="Use: max-age=31536000; includeSubDomains; preload"
                    )
                else:
                    self.add_passed(
                        title="HSTS Properly Configured",
                        description=f"HSTS: {hsts}"
                    )
                    
        except Exception:
            pass

