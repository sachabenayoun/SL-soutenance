#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A05:2025 - Injection
Tests for SQL injection, XSS, command injection, LDAP injection, etc.
"""

from .base_test import BaseSecurityTest
import re
from urllib.parse import urlencode, parse_qs, urlparse


class InjectionTest(BaseSecurityTest):
    """Test for Injection vulnerabilities."""
    
    # SQL Injection payloads
    SQL_PAYLOADS = [
        "' OR '1'='1",
        "' OR '1'='1' --",
        "\" OR \"1\"=\"1",
        "1' ORDER BY 1--",
        "1' UNION SELECT NULL--",
        "1; DROP TABLE users--",
        "' WAITFOR DELAY '0:0:5'--",
        "1' AND SLEEP(5)--",
        "1'||'1",
        "1' AND '1'='1",
    ]
    
    # SQL Error patterns
    SQL_ERRORS = [
        r'sql syntax.*mysql',
        r'warning.*mysql_',
        r'valid mysql result',
        r'pg_query\(\)',
        r'pg_exec\(\)',
        r'postgresql',
        r'sqlite_',
        r'sqlite3::',
        r'ora-\d{5}',
        r'oracle error',
        r'odbc_',
        r'sql server',
        r'microsoft.*odbc',
        r'unclosed quotation mark',
        r'quoted string not properly terminated',
        r'syntax error.*sql',
        r'database error',
        r'db error',
    ]
    
    # XSS payloads
    XSS_PAYLOADS = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "<svg onload=alert('XSS')>",
        "javascript:alert('XSS')",
        "<body onload=alert('XSS')>",
        "'\"><script>alert('XSS')</script>",
        "<iframe src=\"javascript:alert('XSS')\">",
        "<input onfocus=alert('XSS') autofocus>",
        "<marquee onstart=alert('XSS')>",
        "{{constructor.constructor('alert(1)')()}}",
    ]
    
    # Command Injection payloads
    CMD_PAYLOADS = [
        "; ls -la",
        "| ls -la",
        "& ls -la",
        "&& ls -la",
        "|| ls -la",
        "`ls -la`",
        "$(ls -la)",
        "; cat /etc/passwd",
        "| cat /etc/passwd",
        "; id",
        "| id",
        "; whoami",
        "| whoami",
        "& dir",
        "| type C:\\Windows\\win.ini",
    ]
    
    # LDAP Injection payloads
    LDAP_PAYLOADS = [
        "*",
        "*)(&",
        "*)(uid=*))(|(uid=*",
        "admin)(&)",
        "admin)(|(password=*)",
    ]
    
    # XPath Injection payloads
    XPATH_PAYLOADS = [
        "' or '1'='1",
        "' or ''='",
        "x' or name()='username' or 'x'='y",
        "admin' or '1'='1",
    ]
    
    def run(self) -> dict:
        """Execute Injection tests."""
        self._test_sql_injection()
        self._test_xss()
        self._test_command_injection()
        self._test_header_injection()
        self._test_template_injection()
        self._test_ldap_injection()
        self._test_xpath_injection()
        self._test_nosql_injection()
        
        return self.get_results()
    
    def _test_sql_injection(self):
        """Test for SQL injection vulnerabilities."""
        vulnerable_params = []
        
        # Get the page and find input points
        try:
            response = self.get(self.target_url)
            
            # Parse URL for existing parameters
            parsed = urlparse(self.target_url)
            params = parse_qs(parsed.query)
            
            # Find forms and inputs
            input_pattern = r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>'
            form_inputs = re.findall(input_pattern, response.text, re.IGNORECASE)
            
            # Test each parameter
            test_params = list(params.keys()) + form_inputs + ['id', 'user', 'search', 'q', 'query', 'page']
            test_params = list(set(test_params))[:10]  # Limit to 10 params
            
            for param in test_params:
                for payload in self.SQL_PAYLOADS[:5]:  # Test first 5 payloads
                    try:
                        test_url = f"{self.target_url}?{param}={payload}"
                        resp = self.get(test_url)
                        
                        # Check for SQL errors
                        for error_pattern in self.SQL_ERRORS:
                            if re.search(error_pattern, resp.text, re.IGNORECASE):
                                vulnerable_params.append({
                                    "param": param,
                                    "payload": payload,
                                    "error": error_pattern
                                })
                                break
                                
                    except Exception:
                        continue
                        
        except Exception:
            pass
        
        if vulnerable_params:
            evidence = "\n".join([
                f"Parameter: {v['param']}, Payload: {v['payload']}"
                for v in vulnerable_params[:5]
            ])
            
            self.add_finding(
                title="SQL Injection Vulnerability",
                description=f"Found {len(vulnerable_params)} potential SQL injection points",
                severity="CRITICAL",
                evidence=evidence,
                remediation="Use parameterized queries/prepared statements. Never concatenate user input into SQL."
            )
        else:
            self.add_passed(
                title="No SQL Injection Found",
                description="No SQL injection vulnerabilities detected in tested parameters"
            )
    
    def _test_xss(self):
        """Test for Cross-Site Scripting vulnerabilities."""
        vulnerable_points = []
        
        try:
            response = self.get(self.target_url)
            
            # Find input points
            input_pattern = r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>'
            form_inputs = re.findall(input_pattern, response.text, re.IGNORECASE)
            
            test_params = form_inputs + ['search', 'q', 'query', 'message', 'name', 'comment']
            test_params = list(set(test_params))[:8]
            
            for param in test_params:
                for payload in self.XSS_PAYLOADS[:5]:
                    try:
                        # Test reflected XSS
                        test_url = f"{self.target_url}?{param}={payload}"
                        resp = self.get(test_url)
                        
                        # Check if payload is reflected without encoding
                        if payload in resp.text:
                            vulnerable_points.append({
                                "type": "Reflected XSS",
                                "param": param,
                                "payload": payload
                            })
                            break
                            
                    except Exception:
                        continue
            
            # Check for DOM-based XSS indicators
            dom_patterns = [
                r'document\.write\s*\(',
                r'innerHTML\s*=',
                r'outerHTML\s*=',
                r'eval\s*\(',
                r'setTimeout\s*\(["\']',
                r'setInterval\s*\(["\']',
                r'location\.href\s*=',
                r'location\.hash',
                r'document\.URL',
                r'document\.referrer',
            ]
            
            dom_issues = []
            for pattern in dom_patterns:
                if re.search(pattern, response.text):
                    dom_issues.append(pattern)
            
            if dom_issues:
                vulnerable_points.append({
                    "type": "Potential DOM XSS",
                    "param": "N/A",
                    "payload": f"Risky patterns: {', '.join(dom_issues[:3])}"
                })
                
        except Exception:
            pass
        
        if vulnerable_points:
            evidence = "\n".join([
                f"{v['type']} - {v['param']}: {v['payload'][:50]}"
                for v in vulnerable_points[:5]
            ])
            
            self.add_finding(
                title="Cross-Site Scripting (XSS)",
                description=f"Found {len(vulnerable_points)} potential XSS vulnerabilities",
                severity="HIGH",
                evidence=evidence,
                remediation="Encode all output. Use Content-Security-Policy. Validate input."
            )
        else:
            self.add_passed(
                title="No XSS Found",
                description="No XSS vulnerabilities detected in tested parameters"
            )
    
    def _test_command_injection(self):
        """Test for command injection vulnerabilities."""
        vulnerable_points = []
        
        try:
            response = self.get(self.target_url)
            
            # Parameters often vulnerable to command injection
            cmd_params = ['cmd', 'exec', 'command', 'ping', 'host', 'ip', 'file', 'path', 'dir']
            
            for param in cmd_params:
                for payload in self.CMD_PAYLOADS[:3]:
                    try:
                        test_url = f"{self.target_url}?{param}={payload}"
                        resp = self.get(test_url, timeout=15)
                        
                        # Check for command output indicators
                        indicators = [
                            'root:', 'daemon:', '/bin/', '/etc/',  # Unix
                            'Windows', 'Program Files', 'System32',  # Windows
                            'uid=', 'gid=', 'groups=',  # id command
                        ]
                        
                        for indicator in indicators:
                            if indicator in resp.text:
                                vulnerable_points.append({
                                    "param": param,
                                    "payload": payload,
                                    "indicator": indicator
                                })
                                break
                                
                    except Exception:
                        continue
                        
        except Exception:
            pass
        
        if vulnerable_points:
            evidence = "\n".join([
                f"Parameter: {v['param']}, Payload: {v['payload']}"
                for v in vulnerable_points
            ])
            
            self.add_finding(
                title="Command Injection Vulnerability",
                description="Command injection vulnerability detected",
                severity="CRITICAL",
                evidence=evidence,
                remediation="Never pass user input to system commands. Use safe APIs instead."
            )
        else:
            self.add_passed(
                title="No Command Injection",
                description="No command injection vulnerabilities detected"
            )
    
    def _test_header_injection(self):
        """Test for HTTP header injection."""
        try:
            # Test CRLF injection
            payloads = [
                "%0d%0aX-Injected: header",
                "%0aX-Injected: header",
                "\r\nX-Injected: header",
                "%0d%0aSet-Cookie: injected=true",
            ]
            
            for payload in payloads:
                try:
                    test_url = f"{self.target_url}?redirect={payload}"
                    resp = self.get(test_url, allow_redirects=False)
                    
                    if 'X-Injected' in resp.headers or 'injected=true' in resp.headers.get('Set-Cookie', ''):
                        self.add_finding(
                            title="HTTP Header Injection",
                            description="CRLF injection allows header manipulation",
                            severity="HIGH",
                            evidence=f"Payload: {payload}",
                            remediation="Sanitize all user input used in HTTP headers"
                        )
                        return
                        
                except Exception:
                    continue
            
            self.add_passed(
                title="No Header Injection",
                description="No HTTP header injection vulnerabilities found"
            )
            
        except Exception:
            pass
    
    def _test_template_injection(self):
        """Test for Server-Side Template Injection (SSTI)."""
        ssti_payloads = [
            ("{{7*7}}", "49"),
            ("${7*7}", "49"),
            ("<%= 7*7 %>", "49"),
            ("#{7*7}", "49"),
            ("{{config}}", "config"),
            ("{{self}}", "self"),
            ("${T(java.lang.Runtime)}", "Runtime"),
            ("{{''.__class__}}", "class"),
        ]
        
        try:
            response = self.get(self.target_url)
            test_params = ['name', 'template', 'message', 'content', 'body', 'text']
            
            for param in test_params:
                for payload, expected in ssti_payloads[:4]:
                    try:
                        test_url = f"{self.target_url}?{param}={payload}"
                        resp = self.get(test_url)
                        
                        if expected in resp.text and payload not in resp.text:
                            self.add_finding(
                                title="Server-Side Template Injection",
                                description="SSTI vulnerability allows code execution",
                                severity="CRITICAL",
                                evidence=f"Parameter: {param}, Payload: {payload}, Result: {expected}",
                                remediation="Don't allow user input in template expressions. Use sandboxed template engines."
                            )
                            return
                            
                    except Exception:
                        continue
            
            self.add_passed(
                title="No Template Injection",
                description="No SSTI vulnerabilities detected"
            )
            
        except Exception:
            pass
    
    def _test_ldap_injection(self):
        """Test for LDAP injection vulnerabilities."""
        try:
            test_params = ['user', 'username', 'uid', 'cn', 'search']
            
            for param in test_params:
                for payload in self.LDAP_PAYLOADS[:3]:
                    try:
                        test_url = f"{self.target_url}?{param}={payload}"
                        resp = self.get(test_url)
                        
                        # Check for LDAP error messages
                        ldap_errors = [
                            'ldap', 'invalid dn', 'bad search filter',
                            'size limit exceeded', 'no such object'
                        ]
                        
                        for error in ldap_errors:
                            if error in resp.text.lower():
                                self.add_finding(
                                    title="Potential LDAP Injection",
                                    description="LDAP error suggests injection vulnerability",
                                    severity="HIGH",
                                    evidence=f"Parameter: {param}, Error: {error}",
                                    remediation="Escape special LDAP characters. Use parameterized LDAP queries."
                                )
                                return
                                
                    except Exception:
                        continue
            
            self.add_passed(
                title="No LDAP Injection",
                description="No LDAP injection vulnerabilities detected"
            )
            
        except Exception:
            pass
    
    def _test_xpath_injection(self):
        """Test for XPath injection vulnerabilities."""
        try:
            test_params = ['query', 'search', 'user', 'path', 'xpath']
            
            for param in test_params:
                for payload in self.XPATH_PAYLOADS[:3]:
                    try:
                        test_url = f"{self.target_url}?{param}={payload}"
                        resp = self.get(test_url)
                        
                        xpath_errors = [
                            'xpath', 'xmlsyntaxerror', 'invalid expression',
                            'expected name or nodetype test'
                        ]
                        
                        for error in xpath_errors:
                            if error in resp.text.lower():
                                self.add_finding(
                                    title="Potential XPath Injection",
                                    description="XPath error suggests injection vulnerability",
                                    severity="HIGH",
                                    evidence=f"Parameter: {param}",
                                    remediation="Use parameterized XPath queries. Validate input."
                                )
                                return
                                
                    except Exception:
                        continue
            
            self.add_passed(
                title="No XPath Injection",
                description="No XPath injection vulnerabilities detected"
            )
            
        except Exception:
            pass
    
    def _test_nosql_injection(self):
        """Test for NoSQL injection vulnerabilities."""
        nosql_payloads = [
            '{"$gt": ""}',
            '{"$ne": null}',
            '{"$where": "1==1"}',
            "'; return this.password; var a='",
            "'; return true; var a='",
        ]
        
        try:
            test_params = ['id', 'user', 'username', 'search', 'query']
            
            for param in test_params:
                for payload in nosql_payloads:
                    try:
                        # Test in URL parameter
                        test_url = f"{self.target_url}?{param}={payload}"
                        resp = self.get(test_url)
                        
                        # Check for MongoDB errors
                        nosql_errors = [
                            'mongodb', 'mongoose', 'findone', 'collection',
                            'bsontype', 'castomitundefined'
                        ]
                        
                        for error in nosql_errors:
                            if error in resp.text.lower():
                                self.add_finding(
                                    title="Potential NoSQL Injection",
                                    description="NoSQL database error detected",
                                    severity="HIGH",
                                    evidence=f"Parameter: {param}",
                                    remediation="Sanitize input. Use type checking. Avoid $where operator."
                                )
                                return
                                
                    except Exception:
                        continue
            
            self.add_passed(
                title="No NoSQL Injection",
                description="No NoSQL injection vulnerabilities detected"
            )
            
        except Exception:
            pass

