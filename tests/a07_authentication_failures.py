#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A07:2025 - Authentication Failures
Tests for weak authentication, session issues, credential stuffing vulnerabilities, etc.
"""

from .base_test import BaseSecurityTest
import re
import hashlib


class AuthenticationFailuresTest(BaseSecurityTest):
    """Test for Authentication Failure vulnerabilities."""
    
    # Common weak passwords to test (ethical - don't actually attempt login)
    WEAK_PASSWORDS = [
        'password', '123456', 'admin', 'letmein', 'welcome',
        'password123', 'admin123', 'root', 'toor', 'guest'
    ]
    
    def run(self) -> dict:
        """Execute Authentication Failures tests."""
        self._test_login_page_security()
        self._test_password_field_security()
        self._test_session_cookie_security()
        self._test_logout_functionality()
        self._test_password_reset_security()
        self._test_mfa_indicators()
        self._test_credential_exposure()
        self._test_authentication_headers()
        
        return self.get_results()
    
    def _test_login_page_security(self):
        """Test login page security measures."""
        login_paths = ['/login', '/signin', '/auth', '/authenticate', '/admin/login']
        
        issues = []
        login_found = False
        
        for path in login_paths:
            try:
                response = self.get(self.build_url(path))
                
                if response.status_code == 200 and 'password' in response.text.lower():
                    login_found = True
                    
                    # Check if served over HTTPS
                    if not self.target_url.startswith('https'):
                        issues.append("Login page served over HTTP")
                    
                    # Check for autocomplete on password
                    if 'autocomplete="off"' not in response.text.lower():
                        if 'autocomplete="current-password"' not in response.text.lower():
                            issues.append("Password autocomplete not disabled")
                    
                    # Check for CSRF token
                    csrf_patterns = [
                        'csrf', '_token', 'authenticity_token',
                        'csrfmiddlewaretoken', '__RequestVerificationToken'
                    ]
                    has_csrf = any(p in response.text.lower() for p in csrf_patterns)
                    if not has_csrf:
                        issues.append("No CSRF token detected in login form")
                    
                    # Check form action
                    form_match = re.search(r'<form[^>]*action=["\']([^"\']*)["\']', response.text, re.I)
                    if form_match:
                        action = form_match.group(1)
                        if action.startswith('http://'):
                            issues.append("Form submits to HTTP URL")
                    
                    break
                    
            except Exception:
                continue
        
        if not login_found:
            self.add_passed(
                title="No Public Login Page",
                description="No standard login page found on common paths"
            )
        elif issues:
            self.add_finding(
                title="Login Page Security Issues",
                description=f"Found {len(issues)} security issues on login page",
                severity="HIGH",
                evidence="\n".join(issues),
                remediation="Serve login over HTTPS, add CSRF tokens, disable autocomplete"
            )
        else:
            self.add_passed(
                title="Login Page Secured",
                description="Login page implements basic security controls"
            )
    
    def _test_password_field_security(self):
        """Test password field implementations."""
        try:
            response = self.get(self.target_url)
            issues = []
            
            # Find all password fields
            password_fields = re.findall(
                r'<input[^>]*type=["\']password["\'][^>]*>',
                response.text,
                re.IGNORECASE
            )
            
            if password_fields:
                for field in password_fields:
                    # Check for minlength
                    if 'minlength' not in field.lower():
                        issues.append("Password field without minlength attribute")
                    
                    # Check for maxlength that's too short
                    maxlength_match = re.search(r'maxlength=["\'](\d+)["\']', field, re.I)
                    if maxlength_match:
                        maxlen = int(maxlength_match.group(1))
                        if maxlen < 64:
                            issues.append(f"Password maxlength too short: {maxlen}")
                    
                    # Check name attribute for common issues
                    name_match = re.search(r'name=["\']([^"\']+)["\']', field, re.I)
                    if name_match:
                        name = name_match.group(1)
                        if name in ['pass', 'pwd', 'p', 'password1']:
                            issues.append(f"Predictable password field name: {name}")
                
                if issues:
                    self.add_finding(
                        title="Password Field Issues",
                        description="Password fields have configuration issues",
                        severity="LOW",
                        evidence="\n".join(issues[:5]),
                        remediation="Add minlength (8+), allow long passwords (64+)"
                    )
                else:
                    self.add_passed(
                        title="Password Fields Configured",
                        description="Password fields have appropriate attributes"
                    )
                    
        except Exception:
            pass
    
    def _test_session_cookie_security(self):
        """Test session cookie security attributes."""
        try:
            response = self.get(self.target_url)
            issues = []
            session_cookies = []
            
            # Check Set-Cookie headers
            set_cookie_headers = response.headers.get_all('Set-Cookie') if hasattr(response.headers, 'get_all') else [response.headers.get('Set-Cookie', '')]
            
            for cookie_header in set_cookie_headers:
                if not cookie_header:
                    continue
                    
                cookie_lower = cookie_header.lower()
                
                # Identify session cookies
                session_indicators = ['session', 'sid', 'auth', 'token', 'jwt']
                is_session = any(ind in cookie_lower for ind in session_indicators)
                
                if is_session:
                    session_cookies.append(cookie_header)
                    
                    if 'secure' not in cookie_lower and self.target_url.startswith('https'):
                        issues.append("Session cookie missing Secure flag")
                    
                    if 'httponly' not in cookie_lower:
                        issues.append("Session cookie missing HttpOnly flag")
                    
                    if 'samesite' not in cookie_lower:
                        issues.append("Session cookie missing SameSite attribute")
                    elif 'samesite=none' in cookie_lower and 'secure' not in cookie_lower:
                        issues.append("SameSite=None without Secure flag")
            
            if issues:
                self.add_finding(
                    title="Insecure Session Cookies",
                    description="Session cookies missing security attributes",
                    severity="HIGH",
                    evidence="\n".join(set(issues)),
                    remediation="Add Secure, HttpOnly, SameSite=Strict to session cookies"
                )
            elif session_cookies:
                self.add_passed(
                    title="Session Cookies Secured",
                    description="Session cookies have proper security attributes"
                )
            else:
                self.add_passed(
                    title="No Session Cookies",
                    description="No session cookies detected on main page"
                )
                
        except Exception:
            pass
    
    def _test_logout_functionality(self):
        """Test for proper logout functionality."""
        logout_paths = ['/logout', '/signout', '/sign-out', '/log-out', '/auth/logout']
        
        try:
            # First get main page to establish session
            response = self.get(self.target_url)
            
            # Check if logout link exists
            logout_found = False
            logout_method = None
            
            for path in logout_paths:
                if path in response.text.lower():
                    logout_found = True
                    
                    # Check if it's a GET or POST
                    if re.search(rf'<a[^>]*href=["\'][^"\']*{path}["\'][^>]*>', response.text, re.I):
                        logout_method = "GET"
                    elif re.search(rf'<form[^>]*action=["\'][^"\']*{path}["\'][^>]*>', response.text, re.I):
                        logout_method = "POST"
                    break
            
            if logout_found:
                if logout_method == "GET":
                    self.add_finding(
                        title="GET-Based Logout",
                        description="Logout uses GET request (vulnerable to CSRF)",
                        severity="LOW",
                        evidence="Logout link uses GET method",
                        remediation="Use POST method for logout with CSRF token"
                    )
                else:
                    self.add_passed(
                        title="Proper Logout Method",
                        description="Logout appears to use POST method"
                    )
            else:
                self.add_passed(
                    title="No Logout Link",
                    description="No logout functionality on main page"
                )
                
        except Exception:
            pass
    
    def _test_password_reset_security(self):
        """Test password reset functionality security."""
        reset_paths = [
            '/forgot-password', '/password-reset', '/reset-password',
            '/forgot', '/recover', '/account/recover'
        ]
        
        for path in reset_paths:
            try:
                response = self.get(self.build_url(path))
                
                if response.status_code == 200:
                    issues = []
                    
                    # Check for email field
                    if 'email' not in response.text.lower():
                        issues.append("Reset page may not require email")
                    
                    # Check for rate limiting indicators
                    rate_limit_indicators = ['try again', 'too many', 'wait', 'limit']
                    has_rate_limit = any(ind in response.text.lower() for ind in rate_limit_indicators)
                    
                    # Check for CAPTCHA
                    captcha_indicators = ['captcha', 'recaptcha', 'hcaptcha']
                    has_captcha = any(ind in response.text.lower() for ind in captcha_indicators)
                    
                    if not has_captcha:
                        issues.append("No CAPTCHA on password reset")
                    
                    # Check for CSRF
                    csrf_indicators = ['csrf', '_token', 'authenticity']
                    has_csrf = any(ind in response.text.lower() for ind in csrf_indicators)
                    
                    if not has_csrf:
                        issues.append("No CSRF token on password reset form")
                    
                    if issues:
                        self.add_finding(
                            title="Password Reset Security Issues",
                            description="Password reset has security weaknesses",
                            severity="MEDIUM",
                            evidence="\n".join(issues),
                            remediation="Add rate limiting, CAPTCHA, and CSRF protection"
                        )
                    else:
                        self.add_passed(
                            title="Password Reset Secured",
                            description="Password reset has basic security controls"
                        )
                    return
                    
            except Exception:
                continue
        
        self.add_passed(
            title="No Password Reset Page",
            description="No standard password reset page found"
        )
    
    def _test_mfa_indicators(self):
        """Test for Multi-Factor Authentication support."""
        try:
            response = self.get(self.target_url)
            
            mfa_indicators = [
                '2fa', 'two-factor', 'two factor', 'mfa', 'multi-factor',
                'authenticator', 'totp', 'otp', 'verification code',
                'sms code', 'email code', 'security key', 'webauthn'
            ]
            
            has_mfa = any(ind in response.text.lower() for ind in mfa_indicators)
            
            # Also check login/security pages
            for path in ['/login', '/settings', '/security', '/account']:
                try:
                    resp = self.get(self.build_url(path))
                    if any(ind in resp.text.lower() for ind in mfa_indicators):
                        has_mfa = True
                        break
                except Exception:
                    continue
            
            if has_mfa:
                self.add_passed(
                    title="MFA Support Detected",
                    description="Application appears to support multi-factor authentication"
                )
            else:
                self.add_finding(
                    title="No MFA Indicators",
                    description="No multi-factor authentication detected",
                    severity="LOW",
                    evidence="No MFA-related content found",
                    remediation="Implement MFA support (TOTP, WebAuthn, SMS)"
                )
                
        except Exception:
            pass
    
    def _test_credential_exposure(self):
        """Test for exposed credentials in responses."""
        try:
            response = self.get(self.target_url)
            issues = []
            
            # Check for hardcoded credentials patterns
            credential_patterns = [
                r'password\s*[=:]\s*["\'][^"\']{4,}["\']',
                r'api[_-]?key\s*[=:]\s*["\'][^"\']{10,}["\']',
                r'secret\s*[=:]\s*["\'][^"\']{8,}["\']',
                r'token\s*[=:]\s*["\'][a-zA-Z0-9_-]{20,}["\']',
            ]
            
            for pattern in credential_patterns:
                matches = re.findall(pattern, response.text, re.IGNORECASE)
                if matches:
                    issues.extend([f"Potential credential: {m[:30]}..." for m in matches[:3]])
            
            # Check for default credentials in comments
            comment_pattern = r'<!--[\s\S]*?-->'
            comments = re.findall(comment_pattern, response.text)
            
            for comment in comments:
                if any(word in comment.lower() for word in ['password', 'credential', 'login', 'admin']):
                    issues.append("Credentials mentioned in HTML comments")
                    break
            
            if issues:
                self.add_finding(
                    title="Potential Credential Exposure",
                    description="Possible credentials found in response",
                    severity="CRITICAL",
                    evidence="\n".join(set(issues)[:5]),
                    remediation="Remove all hardcoded credentials. Use environment variables."
                )
            else:
                self.add_passed(
                    title="No Credential Exposure",
                    description="No hardcoded credentials detected in response"
                )
                
        except Exception:
            pass
    
    def _test_authentication_headers(self):
        """Test authentication-related headers."""
        try:
            response = self.get(self.target_url)
            issues = []
            
            # Check WWW-Authenticate header (if 401)
            if response.status_code == 401:
                www_auth = response.headers.get('WWW-Authenticate', '')
                if 'Basic' in www_auth:
                    issues.append("Basic authentication used (credentials sent in cleartext)")
            
            # Check for bearer token exposure
            auth_header = response.headers.get('Authorization', '')
            if auth_header:
                issues.append("Authorization header exposed in response")
            
            # Check for session ID in URL
            if 'sessionid=' in response.url.lower() or 'jsessionid=' in response.url.lower():
                issues.append("Session ID exposed in URL")
            
            # Check for X-Auth headers that might leak info
            for header in response.headers:
                if 'auth' in header.lower() or 'token' in header.lower():
                    if header not in ['WWW-Authenticate', 'Authorization']:
                        issues.append(f"Auth-related header exposed: {header}")
            
            if issues:
                self.add_finding(
                    title="Authentication Header Issues",
                    description="Authentication headers have security concerns",
                    severity="MEDIUM",
                    evidence="\n".join(issues),
                    remediation="Use secure authentication methods. Don't expose tokens in headers."
                )
            else:
                self.add_passed(
                    title="Authentication Headers OK",
                    description="No authentication header issues detected"
                )
                
        except Exception:
            pass

