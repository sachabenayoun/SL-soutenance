#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A01:2025 - Broken Access Control
Tests for unauthorized access to resources, IDOR, privilege escalation, etc.
"""

from .base_test import BaseSecurityTest
import re


class BrokenAccessControlTest(BaseSecurityTest):
    """Test for Broken Access Control vulnerabilities."""
    
    SENSITIVE_PATHS = [
        # Admin panels
        "/admin", "/admin/", "/administrator", "/admin.php", "/admin.html",
        "/wp-admin", "/wp-admin/", "/administrator/", "/admin/login",
        "/panel", "/cpanel", "/webadmin", "/adminpanel", "/admin_area",
        "/backend", "/manage", "/management", "/sysadmin",
        
        # Configuration files
        "/.env", "/config.php", "/configuration.php", "/settings.php",
        "/wp-config.php", "/config.yml", "/config.json", "/config.xml",
        "/database.yml", "/secrets.yml", "/credentials.json",
        "/.git/config", "/.gitignore", "/.svn/entries",
        
        # Backup files
        "/backup", "/backup.sql", "/backup.zip", "/backup.tar.gz",
        "/database.sql", "/dump.sql", "/db.sql", "/data.sql",
        "/.backup", "/old", "/temp", "/tmp",
        
        # API endpoints
        "/api/admin", "/api/users", "/api/v1/admin", "/api/v1/users",
        "/api/config", "/api/settings", "/api/private",
        "/graphql", "/.well-known/",
        
        # User data
        "/users", "/user/1", "/user/admin", "/profile/1",
        "/account/1", "/accounts", "/members",
        
        # Server files
        "/server-status", "/server-info", "/.htaccess", "/.htpasswd",
        "/nginx.conf", "/php.ini", "/web.config",
        
        # Debug endpoints
        "/debug", "/test", "/phpinfo.php", "/info.php",
        "/actuator", "/actuator/health", "/actuator/env",
        "/metrics", "/trace", "/heapdump",
        
        # Documentation
        "/swagger", "/swagger-ui", "/swagger-ui.html", "/api-docs",
        "/docs", "/documentation", "/redoc",
    ]
    
    IDOR_PATTERNS = [
        r'/user/(\d+)',
        r'/account/(\d+)',
        r'/order/(\d+)',
        r'/invoice/(\d+)',
        r'/document/(\d+)',
        r'/file/(\d+)',
        r'/profile/(\d+)',
        r'/api/v\d+/users/(\d+)',
        r'\?id=(\d+)',
        r'\?user_id=(\d+)',
        r'\?account_id=(\d+)',
    ]
    
    def run(self) -> dict:
        """Execute Broken Access Control tests."""
        self._test_sensitive_paths()
        self._test_directory_traversal()
        self._test_http_methods()
        self._test_idor_patterns()
        self._test_forced_browsing()
        self._test_cors_misconfiguration()
        self._test_robots_sitemap()
        
        return self.get_results()
    
    def _test_sensitive_paths(self):
        """Test access to sensitive paths."""
        accessible_paths = []
        
        for path in self.SENSITIVE_PATHS:
            try:
                url = self.build_url(path)
                response = self.get(url, allow_redirects=False)
                
                if response.status_code == 200:
                    accessible_paths.append(path)
                elif response.status_code in [301, 302, 303, 307, 308]:
                    # Check if redirect doesn't go to login
                    location = response.headers.get('Location', '')
                    if 'login' not in location.lower() and 'auth' not in location.lower():
                        accessible_paths.append(f"{path} (redirect to {location})")
                        
            except Exception:
                continue
        
        if accessible_paths:
            self.add_finding(
                title="Sensitive Paths Accessible",
                description=f"Found {len(accessible_paths)} accessible sensitive paths",
                severity="HIGH",
                evidence="\n".join(accessible_paths[:10]),
                remediation="Implement proper access controls and authentication for sensitive resources"
            )
        else:
            self.add_passed(
                title="Sensitive Paths Protected",
                description="No sensitive paths found to be publicly accessible"
            )
    
    def _test_directory_traversal(self):
        """Test for directory traversal vulnerabilities."""
        traversal_payloads = [
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
            "....//....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "..%252f..%252f..%252fetc/passwd",
            "/etc/passwd",
            "file:///etc/passwd",
        ]
        
        test_params = ["file", "path", "document", "page", "include", "template", "doc"]
        vulnerable = False
        
        for param in test_params:
            for payload in traversal_payloads:
                try:
                    url = f"{self.target_url}?{param}={payload}"
                    response = self.get(url)
                    
                    # Check for passwd file content
                    if "root:" in response.text or "daemon:" in response.text:
                        vulnerable = True
                        self.add_finding(
                            title="Directory Traversal Vulnerability",
                            description=f"Parameter '{param}' is vulnerable to path traversal",
                            severity="CRITICAL",
                            evidence=f"Payload: {payload}",
                            remediation="Validate and sanitize all file path inputs. Use allowlists for permitted files."
                        )
                        break
                except Exception:
                    continue
        
        if not vulnerable:
            self.add_passed(
                title="Directory Traversal Protected",
                description="No directory traversal vulnerabilities found in common parameters"
            )
    
    def _test_http_methods(self):
        """Test for unrestricted HTTP methods."""
        dangerous_methods = ["PUT", "DELETE", "TRACE", "CONNECT", "PATCH"]
        allowed_dangerous = []
        
        try:
            # Check OPTIONS first
            response = self.request("OPTIONS", self.target_url)
            allow_header = response.headers.get("Allow", "")
            
            for method in dangerous_methods:
                if method in allow_header.upper():
                    allowed_dangerous.append(method)
            
            # Direct test
            for method in dangerous_methods:
                try:
                    response = self.request(method, self.target_url)
                    if response.status_code not in [405, 501, 403]:
                        if method not in allowed_dangerous:
                            allowed_dangerous.append(method)
                except Exception:
                    continue
                    
        except Exception:
            pass
        
        if allowed_dangerous:
            self.add_finding(
                title="Dangerous HTTP Methods Allowed",
                description=f"Server allows potentially dangerous HTTP methods",
                severity="MEDIUM",
                evidence=f"Allowed methods: {', '.join(allowed_dangerous)}",
                remediation="Disable unnecessary HTTP methods. Only allow GET and POST where needed."
            )
        else:
            self.add_passed(
                title="HTTP Methods Restricted",
                description="Dangerous HTTP methods are properly restricted"
            )
    
    def _test_idor_patterns(self):
        """Test for Insecure Direct Object Reference patterns."""
        try:
            response = self.get(self.target_url)
            
            for pattern in self.IDOR_PATTERNS:
                matches = re.findall(pattern, response.text)
                if matches:
                    self.add_finding(
                        title="Potential IDOR Pattern Detected",
                        description=f"Found sequential ID pattern in response",
                        severity="MEDIUM",
                        evidence=f"Pattern: {pattern}, Found IDs: {matches[:5]}",
                        remediation="Use non-sequential, random identifiers (UUIDs). Implement proper authorization checks."
                    )
                    return
            
            self.add_passed(
                title="No Obvious IDOR Patterns",
                description="No sequential ID patterns detected in responses"
            )
        except Exception:
            pass
    
    def _test_forced_browsing(self):
        """Test for forced browsing vulnerabilities."""
        common_files = [
            "/.git/HEAD", "/.svn/entries", "/.hg/dirstate",
            "/CVS/Root", "/.bzr/README",
            "/WEB-INF/web.xml", "/META-INF/MANIFEST.MF",
        ]
        
        exposed_files = []
        
        for file_path in common_files:
            try:
                response = self.get(self.build_url(file_path))
                if response.status_code == 200 and len(response.text) > 0:
                    exposed_files.append(file_path)
            except Exception:
                continue
        
        if exposed_files:
            self.add_finding(
                title="Version Control / Config Files Exposed",
                description="Source control or configuration files are publicly accessible",
                severity="HIGH",
                evidence="\n".join(exposed_files),
                remediation="Block access to version control directories and configuration files"
            )
        else:
            self.add_passed(
                title="VCS/Config Files Protected",
                description="Version control and config files are not accessible"
            )
    
    def _test_cors_misconfiguration(self):
        """Test for CORS misconfigurations."""
        test_origins = [
            "https://evil.com",
            "https://attacker.com",
            "null",
            self.target_url.replace("https://", "https://evil.").replace("http://", "http://evil."),
        ]
        
        cors_issues = []
        
        for origin in test_origins:
            try:
                response = self.get(
                    self.target_url,
                    headers={"Origin": origin}
                )
                
                acao = response.headers.get("Access-Control-Allow-Origin", "")
                acac = response.headers.get("Access-Control-Allow-Credentials", "")
                
                if acao == "*":
                    cors_issues.append(f"Wildcard ACAO: {acao}")
                elif acao == origin or acao == "null":
                    if acac.lower() == "true":
                        cors_issues.append(f"Reflected origin with credentials: {origin}")
                    else:
                        cors_issues.append(f"Reflected origin: {origin}")
                        
            except Exception:
                continue
        
        if cors_issues:
            self.add_finding(
                title="CORS Misconfiguration",
                description="Cross-Origin Resource Sharing is misconfigured",
                severity="MEDIUM",
                evidence="\n".join(set(cors_issues)),
                remediation="Implement strict origin validation. Avoid wildcard (*) ACAO with credentials."
            )
        else:
            self.add_passed(
                title="CORS Properly Configured",
                description="No CORS misconfigurations detected"
            )
    
    def _test_robots_sitemap(self):
        """Check robots.txt and sitemap for sensitive paths."""
        sensitive_in_robots = []
        
        try:
            # Check robots.txt
            response = self.get(self.build_url("/robots.txt"))
            if response.status_code == 200:
                lines = response.text.lower().split('\n')
                for line in lines:
                    if 'disallow:' in line:
                        path = line.split('disallow:')[1].strip()
                        if any(kw in path for kw in ['admin', 'config', 'backup', 'private', 'secret', 'api']):
                            sensitive_in_robots.append(path)
        except Exception:
            pass
        
        try:
            # Check sitemap
            response = self.get(self.build_url("/sitemap.xml"))
            if response.status_code == 200:
                if 'admin' in response.text.lower() or 'private' in response.text.lower():
                    sensitive_in_robots.append("Sitemap contains sensitive paths")
        except Exception:
            pass
        
        if sensitive_in_robots:
            self.add_finding(
                title="Sensitive Paths in robots.txt/sitemap",
                description="robots.txt or sitemap reveals sensitive paths",
                severity="LOW",
                evidence="\n".join(sensitive_in_robots[:10]),
                remediation="Avoid listing sensitive paths in robots.txt. Use authentication instead."
            )
        else:
            self.add_passed(
                title="robots.txt/sitemap Clean",
                description="No sensitive paths exposed in robots.txt or sitemap"
            )

