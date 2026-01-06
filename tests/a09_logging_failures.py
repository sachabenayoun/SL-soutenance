#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A09:2025 - Security Logging and Alerting Failures
Tests for insufficient logging, monitoring, and incident response capabilities.
"""

from .base_test import BaseSecurityTest
import re
import time


class LoggingFailuresTest(BaseSecurityTest):
    """Test for Security Logging and Alerting Failure vulnerabilities."""
    
    def run(self) -> dict:
        """Execute Logging Failures tests."""
        self._test_error_logging()
        self._test_security_headers_for_logging()
        self._test_audit_indicators()
        self._test_log_exposure()
        self._test_monitoring_endpoints()
        self._test_security_txt()
        self._test_incident_response()
        
        return self.get_results()
    
    def _test_error_logging(self):
        """Test for proper error logging behavior."""
        try:
            # Trigger errors and check responses
            error_triggers = [
                "/?id=1' OR '1'='1",
                "/?file=../../../etc/passwd",
                "/nonexistent-page-12345",
                "/?<script>alert(1)</script>",
            ]
            
            issues = []
            
            for trigger in error_triggers:
                try:
                    url = self.target_url + trigger if '?' in trigger else self.build_url(trigger)
                    response = self.get(url)
                    
                    # Check if errors are logged (indicated by generic error pages)
                    if response.status_code in [400, 403, 404, 500]:
                        # Good - errors are being handled
                        # Check if response leaks internal info
                        internal_info_patterns = [
                            r'/var/www/',
                            r'C:\\',
                            r'stack trace',
                            r'line \d+',
                            r'at .*\.(java|php|py|js|rb)',
                        ]
                        
                        for pattern in internal_info_patterns:
                            if re.search(pattern, response.text, re.IGNORECASE):
                                issues.append(f"Internal path leaked on error: {trigger[:30]}")
                                break
                                
                except Exception:
                    continue
            
            # Check for request ID in responses (indicates logging)
            response = self.get(self.target_url)
            
            request_id_headers = [
                'X-Request-Id', 'X-Request-ID', 'X-Correlation-ID',
                'Request-Id', 'X-Trace-Id', 'Trace-Id'
            ]
            
            has_request_id = any(h in response.headers for h in request_id_headers)
            
            if not has_request_id:
                issues.append("No request ID header (harder to correlate logs)")
            
            if issues:
                self.add_finding(
                    title="Logging Configuration Issues",
                    description="Logging may not be properly configured",
                    severity="LOW",
                    evidence="\n".join(issues[:5]),
                    remediation="Add request IDs, sanitize error messages, implement proper logging"
                )
            else:
                self.add_passed(
                    title="Logging Appears Configured",
                    description="Request tracking headers present, errors handled"
                )
                
        except Exception:
            pass
    
    def _test_security_headers_for_logging(self):
        """Test for security headers that assist with logging/monitoring."""
        try:
            response = self.get(self.target_url)
            
            monitoring_headers = {
                'Report-To': response.headers.get('Report-To'),
                'NEL': response.headers.get('NEL'),  # Network Error Logging
                'Reporting-Endpoints': response.headers.get('Reporting-Endpoints'),
            }
            
            # Check CSP report-uri
            csp = response.headers.get('Content-Security-Policy', '')
            has_csp_reporting = 'report-uri' in csp.lower() or 'report-to' in csp.lower()
            
            present_headers = [k for k, v in monitoring_headers.items() if v]
            
            if present_headers or has_csp_reporting:
                self.add_passed(
                    title="Security Reporting Configured",
                    description=f"Found: {', '.join(present_headers + (['CSP reporting'] if has_csp_reporting else []))}"
                )
            else:
                self.add_finding(
                    title="No Security Reporting Headers",
                    description="No security event reporting headers configured",
                    severity="LOW",
                    evidence="Missing Report-To, NEL, CSP report-uri headers",
                    remediation="Implement CSP reporting, NEL, and Report-To headers"
                )
                
        except Exception:
            pass
    
    def _test_audit_indicators(self):
        """Test for audit logging indicators."""
        try:
            response = self.get(self.target_url)
            
            audit_indicators = [
                'audit', 'activity log', 'access log', 'security log',
                'event log', 'history', 'timeline', 'recent activity'
            ]
            
            has_audit = any(ind in response.text.lower() for ind in audit_indicators)
            
            # Check admin/settings pages
            admin_paths = ['/admin', '/settings', '/account', '/dashboard']
            
            for path in admin_paths:
                try:
                    resp = self.get(self.build_url(path))
                    if resp.status_code == 200:
                        if any(ind in resp.text.lower() for ind in audit_indicators):
                            has_audit = True
                            break
                except Exception:
                    continue
            
            if has_audit:
                self.add_passed(
                    title="Audit Logging Indicated",
                    description="Application appears to have audit logging"
                )
            else:
                self.add_finding(
                    title="No Audit Logging Indicators",
                    description="No visible audit or activity logging",
                    severity="LOW",
                    evidence="No audit-related content found",
                    remediation="Implement comprehensive audit logging for security events"
                )
                
        except Exception:
            pass
    
    def _test_log_exposure(self):
        """Test for exposed log files."""
        log_paths = [
            '/logs/', '/log/', '/.log', '/debug.log', '/error.log',
            '/access.log', '/application.log', '/app.log',
            '/var/log/', '/tmp/logs/', '/storage/logs/',
            '/wp-content/debug.log',  # WordPress
            '/laravel.log', '/storage/logs/laravel.log',  # Laravel
            '/rails/log/', '/log/development.log',  # Rails
            '/catalina.out', '/localhost.log',  # Tomcat
            '/npm-debug.log', '/yarn-error.log',  # Node.js
        ]
        
        exposed_logs = []
        
        for path in log_paths:
            try:
                response = self.get(self.build_url(path))
                
                if response.status_code == 200:
                    # Check if it looks like a log file
                    log_indicators = [
                        r'\d{4}-\d{2}-\d{2}',  # Date format
                        r'\d{2}:\d{2}:\d{2}',  # Time format
                        r'\[(?:ERROR|WARN|INFO|DEBUG)\]',  # Log levels
                        r'Exception', r'Traceback', r'Stack trace',
                    ]
                    
                    for indicator in log_indicators:
                        if re.search(indicator, response.text):
                            exposed_logs.append(path)
                            break
                            
            except Exception:
                continue
        
        if exposed_logs:
            self.add_finding(
                title="Log Files Exposed",
                description="Log files are publicly accessible",
                severity="HIGH",
                evidence="\n".join(exposed_logs),
                remediation="Block access to log files. Store logs outside web root."
            )
        else:
            self.add_passed(
                title="Logs Protected",
                description="No log files are publicly accessible"
            )
    
    def _test_monitoring_endpoints(self):
        """Test for exposed monitoring endpoints."""
        monitoring_paths = [
            '/health', '/healthz', '/health-check', '/healthcheck',
            '/status', '/server-status', '/nginx_status',
            '/metrics', '/prometheus', '/actuator/prometheus',
            '/actuator/health', '/actuator/info', '/actuator/metrics',
            '/.well-known/health', '/api/health', '/api/status',
            '/debug/vars', '/debug/pprof/',  # Go
            '/stats', '/statistics',
        ]
        
        exposed_endpoints = []
        sensitive_endpoints = []
        
        for path in monitoring_paths:
            try:
                response = self.get(self.build_url(path))
                
                if response.status_code == 200:
                    exposed_endpoints.append(path)
                    
                    # Check if it exposes sensitive info
                    sensitive_patterns = [
                        'memory', 'cpu', 'disk', 'database',
                        'connection', 'thread', 'heap', 'gc',
                        'version', 'hostname', 'ip'
                    ]
                    
                    if any(p in response.text.lower() for p in sensitive_patterns):
                        sensitive_endpoints.append(path)
                        
            except Exception:
                continue
        
        if sensitive_endpoints:
            self.add_finding(
                title="Sensitive Monitoring Exposed",
                description="Monitoring endpoints leak sensitive information",
                severity="MEDIUM",
                evidence="\n".join(sensitive_endpoints),
                remediation="Restrict monitoring endpoints to internal networks"
            )
        elif exposed_endpoints:
            self.add_finding(
                title="Monitoring Endpoints Exposed",
                description="Health/status endpoints are publicly accessible",
                severity="LOW",
                evidence="\n".join(exposed_endpoints),
                remediation="Consider restricting monitoring endpoints"
            )
        else:
            self.add_passed(
                title="Monitoring Protected",
                description="No monitoring endpoints publicly accessible"
            )
    
    def _test_security_txt(self):
        """Test for security.txt file."""
        try:
            # Check standard locations
            security_txt_paths = [
                '/.well-known/security.txt',
                '/security.txt'
            ]
            
            security_txt_found = False
            security_txt_content = None
            
            for path in security_txt_paths:
                try:
                    response = self.get(self.build_url(path))
                    
                    if response.status_code == 200:
                        if 'contact:' in response.text.lower() or 'Contact:' in response.text:
                            security_txt_found = True
                            security_txt_content = response.text
                            break
                            
                except Exception:
                    continue
            
            if security_txt_found:
                issues = []
                
                # Check for required fields
                if 'contact:' not in security_txt_content.lower():
                    issues.append("Missing Contact field")
                if 'expires:' not in security_txt_content.lower():
                    issues.append("Missing Expires field")
                
                # Check for recommended fields
                if 'encryption:' not in security_txt_content.lower():
                    issues.append("Missing Encryption field (recommended)")
                if 'preferred-languages:' not in security_txt_content.lower():
                    issues.append("Missing Preferred-Languages field (recommended)")
                
                if issues:
                    self.add_finding(
                        title="Incomplete security.txt",
                        description="security.txt missing recommended fields",
                        severity="LOW",
                        evidence="\n".join(issues),
                        remediation="Add all required and recommended fields to security.txt"
                    )
                else:
                    self.add_passed(
                        title="security.txt Configured",
                        description="security.txt is properly configured"
                    )
            else:
                self.add_finding(
                    title="Missing security.txt",
                    description="No security.txt file found",
                    severity="LOW",
                    evidence="Neither /.well-known/security.txt nor /security.txt found",
                    remediation="Create security.txt per RFC 9116 for vulnerability reporting"
                )
                
        except Exception:
            pass
    
    def _test_incident_response(self):
        """Test for incident response indicators."""
        try:
            response = self.get(self.target_url)
            
            # Check for security-related pages
            security_paths = [
                '/security', '/security-policy', '/responsible-disclosure',
                '/bug-bounty', '/vulnerability', '/report-vulnerability',
                '/privacy', '/legal/security'
            ]
            
            has_security_page = False
            
            for path in security_paths:
                try:
                    resp = self.get(self.build_url(path))
                    if resp.status_code == 200:
                        security_keywords = [
                            'security', 'vulnerability', 'report', 'disclosure',
                            'bug bounty', 'responsible', 'incident'
                        ]
                        if any(kw in resp.text.lower() for kw in security_keywords):
                            has_security_page = True
                            break
                except Exception:
                    continue
            
            # Check footer/header for security links
            security_link_patterns = [
                r'security@', r'abuse@', r'security\.txt',
                r'bug[- ]?bounty', r'responsible[- ]?disclosure'
            ]
            
            has_security_contact = any(
                re.search(pattern, response.text, re.IGNORECASE)
                for pattern in security_link_patterns
            )
            
            if has_security_page or has_security_contact:
                self.add_passed(
                    title="Security Contact Available",
                    description="Security reporting mechanism is available"
                )
            else:
                self.add_finding(
                    title="No Security Contact",
                    description="No visible security contact or reporting mechanism",
                    severity="LOW",
                    evidence="No security page or contact email found",
                    remediation="Add security contact information and vulnerability reporting process"
                )
                
        except Exception:
            pass

