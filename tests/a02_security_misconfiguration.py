#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A02:2025 - Security Misconfiguration
Tests for server misconfigurations, default credentials, verbose errors, etc.
"""

from .base_test import BaseSecurityTest
import re


class SecurityMisconfigurationTest(BaseSecurityTest):
    """Test for Security Misconfiguration vulnerabilities."""
    
    SECURITY_HEADERS = {
        "Strict-Transport-Security": {
            "recommended": "max-age=31536000; includeSubDomains",
            "severity": "HIGH",
            "description": "HSTS header missing - vulnerable to protocol downgrade attacks"
        },
        "X-Content-Type-Options": {
            "recommended": "nosniff",
            "severity": "MEDIUM", 
            "description": "X-Content-Type-Options missing - vulnerable to MIME type sniffing"
        },
        "X-Frame-Options": {
            "recommended": "DENY or SAMEORIGIN",
            "severity": "MEDIUM",
            "description": "X-Frame-Options missing - vulnerable to clickjacking"
        },
        "Content-Security-Policy": {
            "recommended": "default-src 'self'",
            "severity": "HIGH",
            "description": "CSP header missing - vulnerable to XSS attacks"
        },
        "X-XSS-Protection": {
            "recommended": "1; mode=block",
            "severity": "LOW",
            "description": "X-XSS-Protection missing (legacy header)"
        },
        "Referrer-Policy": {
            "recommended": "strict-origin-when-cross-origin",
            "severity": "LOW",
            "description": "Referrer-Policy missing - may leak sensitive URLs"
        },
        "Permissions-Policy": {
            "recommended": "geolocation=(), microphone=(), camera=()",
            "severity": "LOW",
            "description": "Permissions-Policy missing - browser features unrestricted"
        }
    }
    
    INFORMATION_HEADERS = [
        "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
        "X-Generator", "X-Drupal-Cache", "X-Varnish", "Via",
        "X-Backend-Server", "X-Server-Name"
    ]
    
    def run(self) -> dict:
        """Execute Security Misconfiguration tests."""
        self._test_security_headers()
        self._test_information_disclosure_headers()
        self._test_verbose_errors()
        self._test_directory_listing()
        self._test_default_pages()
        self._test_debug_endpoints()
        self._test_cookie_security()
        self._test_ssl_configuration()
        
        return self.get_results()
    
    def _test_security_headers(self):
        """Test for missing security headers."""
        try:
            response = self.get(self.target_url)
            missing_headers = []
            
            for header, info in self.SECURITY_HEADERS.items():
                if header.lower() not in [h.lower() for h in response.headers.keys()]:
                    missing_headers.append({
                        "header": header,
                        "severity": info["severity"],
                        "description": info["description"],
                        "recommended": info["recommended"]
                    })
            
            if missing_headers:
                critical_missing = [h for h in missing_headers if h["severity"] in ["HIGH", "CRITICAL"]]
                
                self.add_finding(
                    title="Missing Security Headers",
                    description=f"{len(missing_headers)} security headers are missing",
                    severity="HIGH" if critical_missing else "MEDIUM",
                    evidence="\n".join([f"- {h['header']}: {h['description']}" for h in missing_headers]),
                    remediation="Configure web server to include all recommended security headers"
                )
            else:
                self.add_passed(
                    title="Security Headers Present",
                    description="All recommended security headers are configured"
                )
                
        except Exception as e:
            pass
    
    def _test_information_disclosure_headers(self):
        """Test for headers that disclose server information."""
        try:
            response = self.get(self.target_url)
            disclosed = []
            
            for header in self.INFORMATION_HEADERS:
                value = response.headers.get(header)
                if value:
                    disclosed.append(f"{header}: {value}")
            
            if disclosed:
                self.add_finding(
                    title="Server Information Disclosure",
                    description="Server exposes version information in headers",
                    severity="LOW",
                    evidence="\n".join(disclosed),
                    remediation="Configure server to remove or obfuscate version headers"
                )
            else:
                self.add_passed(
                    title="Server Information Hidden",
                    description="Server does not expose version information in headers"
                )
                
        except Exception:
            pass
    
    def _test_verbose_errors(self):
        """Test for verbose error messages."""
        error_triggers = [
            "/?id=1'",  # SQL error
            "/?file=../../../nonexistent",  # Path error
            "/?param=" + "A" * 10000,  # Buffer overflow
            "/nonexistent.php",  # 404 with stack trace
            "/?callback=<script>",  # XSS reflection
        ]
        
        error_patterns = [
            r"(fatal error|parse error|warning:|notice:)",  # PHP errors
            r"(exception|stack trace|traceback)",  # Stack traces
            r"(mysql|mysqli|pdo|sqlite|postgres|oracle)",  # DB errors
            r"(at line \d+|in file)",  # File/line info
            r"(debug|development mode)",  # Debug mode
            r"(asp\.net|\.net framework)",  # ASP.NET errors
            r"(node\.js|express|django|flask|laravel|spring)",  # Framework errors
        ]
        
        verbose_errors = []
        
        for trigger in error_triggers:
            try:
                url = self.target_url + trigger if "?" in trigger else self.build_url(trigger)
                response = self.get(url)
                
                for pattern in error_patterns:
                    if re.search(pattern, response.text, re.IGNORECASE):
                        verbose_errors.append(f"URL: {trigger} - Pattern: {pattern}")
                        break
                        
            except Exception:
                continue
        
        if verbose_errors:
            self.add_finding(
                title="Verbose Error Messages",
                description="Application exposes detailed error information",
                severity="MEDIUM",
                evidence="\n".join(verbose_errors[:5]),
                remediation="Configure custom error pages. Disable debug mode in production."
            )
        else:
            self.add_passed(
                title="Error Messages Sanitized",
                description="Application does not expose verbose error details"
            )
    
    def _test_directory_listing(self):
        """Test for directory listing enabled."""
        test_dirs = ["/", "/images/", "/img/", "/css/", "/js/", "/assets/", 
                     "/uploads/", "/files/", "/static/", "/media/"]
        
        listing_found = []
        
        for directory in test_dirs:
            try:
                response = self.get(self.build_url(directory))
                
                # Check for directory listing indicators
                indicators = [
                    "Index of", "Directory listing", "<title>Index of",
                    "Parent Directory", "[DIR]", "apache/", "nginx/"
                ]
                
                for indicator in indicators:
                    if indicator in response.text:
                        listing_found.append(directory)
                        break
                        
            except Exception:
                continue
        
        if listing_found:
            self.add_finding(
                title="Directory Listing Enabled",
                description="Server exposes directory contents",
                severity="MEDIUM",
                evidence=f"Directories with listing: {', '.join(listing_found)}",
                remediation="Disable directory listing in web server configuration"
            )
        else:
            self.add_passed(
                title="Directory Listing Disabled",
                description="Directory listing is not enabled"
            )
    
    def _test_default_pages(self):
        """Test for default installation pages."""
        default_pages = [
            ("/", ["welcome to nginx", "apache2 ubuntu default page", "iis windows server",
                   "test page for", "congratulations", "it works!"]),
            ("/phpinfo.php", ["php version", "configuration"]),
            ("/info.php", ["php version"]),
            ("/test.php", ["test"]),
            ("/server-status", ["apache server status"]),
            ("/server-info", ["apache server information"]),
        ]
        
        found_defaults = []
        
        for path, indicators in default_pages:
            try:
                response = self.get(self.build_url(path))
                
                if response.status_code == 200:
                    for indicator in indicators:
                        if indicator.lower() in response.text.lower():
                            found_defaults.append(f"{path} ({indicator})")
                            break
                            
            except Exception:
                continue
        
        if found_defaults:
            self.add_finding(
                title="Default Pages Accessible",
                description="Default installation or test pages are accessible",
                severity="LOW",
                evidence="\n".join(found_defaults),
                remediation="Remove default pages and test files from production"
            )
        else:
            self.add_passed(
                title="No Default Pages",
                description="No default installation pages found"
            )
    
    def _test_debug_endpoints(self):
        """Test for debug/development endpoints."""
        debug_endpoints = [
            "/debug", "/debug/", "/_debug", "/__debug__",
            "/actuator", "/actuator/env", "/actuator/health", "/actuator/beans",
            "/metrics", "/health", "/trace", "/env", "/configprops",
            "/elmah.axd", "/trace.axd",
            "/__webpack_hmr", "/_nuxt/", "/_next/",
            "/console", "/shell", "/terminal",
            "/graphql", "/graphiql", "/playground",
        ]
        
        accessible_debug = []
        
        for endpoint in debug_endpoints:
            try:
                response = self.get(self.build_url(endpoint))
                
                if response.status_code == 200:
                    accessible_debug.append(endpoint)
                    
            except Exception:
                continue
        
        if accessible_debug:
            self.add_finding(
                title="Debug Endpoints Accessible",
                description="Debug or development endpoints are publicly accessible",
                severity="HIGH",
                evidence="\n".join(accessible_debug),
                remediation="Disable or protect debug endpoints in production"
            )
        else:
            self.add_passed(
                title="Debug Endpoints Protected",
                description="No debug endpoints are publicly accessible"
            )
    
    def _test_cookie_security(self):
        """Test cookie security attributes."""
        try:
            response = self.get(self.target_url)
            cookies = response.cookies
            
            insecure_cookies = []
            
            for cookie in cookies:
                issues = []
                
                if not cookie.secure and self.target_url.startswith("https"):
                    issues.append("missing Secure flag")
                
                if not cookie.has_nonstandard_attr("HttpOnly"):
                    # Check in Set-Cookie header directly
                    for header in response.headers.get_all("Set-Cookie", []):
                        if cookie.name in header and "httponly" not in header.lower():
                            issues.append("missing HttpOnly flag")
                            break
                
                if not cookie.has_nonstandard_attr("SameSite"):
                    issues.append("missing SameSite attribute")
                
                if issues:
                    insecure_cookies.append(f"{cookie.name}: {', '.join(issues)}")
            
            if insecure_cookies:
                self.add_finding(
                    title="Insecure Cookie Configuration",
                    description="Cookies are missing security attributes",
                    severity="MEDIUM",
                    evidence="\n".join(insecure_cookies),
                    remediation="Set Secure, HttpOnly, and SameSite attributes on all cookies"
                )
            elif cookies:
                self.add_passed(
                    title="Cookies Properly Secured",
                    description="All cookies have appropriate security attributes"
                )
                
        except Exception:
            pass
    
    def _test_ssl_configuration(self):
        """Test SSL/TLS configuration."""
        if not self.target_url.startswith("https"):
            self.add_finding(
                title="HTTPS Not Enabled",
                description="Site is not served over HTTPS",
                severity="HIGH",
                evidence=f"URL: {self.target_url}",
                remediation="Enable HTTPS with a valid SSL certificate"
            )
            return
        
        try:
            import ssl
            import socket
            from urllib.parse import urlparse
            
            parsed = urlparse(self.target_url)
            hostname = parsed.hostname
            port = parsed.port or 443
            
            context = ssl.create_default_context()
            
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    
                    issues = []
                    
                    # Check protocol version
                    if protocol in ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]:
                        issues.append(f"Outdated protocol: {protocol}")
                    
                    if issues:
                        self.add_finding(
                            title="Weak SSL/TLS Configuration",
                            description="SSL/TLS configuration has security issues",
                            severity="MEDIUM",
                            evidence="\n".join(issues),
                            remediation="Use TLS 1.2 or higher. Disable weak cipher suites."
                        )
                    else:
                        self.add_passed(
                            title="SSL/TLS Properly Configured",
                            description=f"Using {protocol} with valid certificate"
                        )
                        
        except ssl.CertificateError as e:
            self.add_finding(
                title="Invalid SSL Certificate",
                description="SSL certificate validation failed",
                severity="HIGH",
                evidence=str(e),
                remediation="Use a valid SSL certificate from a trusted CA"
            )
        except Exception:
            pass

