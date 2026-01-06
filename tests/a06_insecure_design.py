#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A06:2025 - Insecure Design
Tests for design flaws, business logic vulnerabilities, missing security controls, etc.
"""

from .base_test import BaseSecurityTest
import re


class InsecureDesignTest(BaseSecurityTest):
    """Test for Insecure Design vulnerabilities."""
    
    def run(self) -> dict:
        """Execute Insecure Design tests."""
        self._test_rate_limiting()
        self._test_captcha_presence()
        self._test_password_policy()
        self._test_account_enumeration()
        self._test_session_management()
        self._test_security_questions()
        self._test_business_logic_flows()
        self._test_trust_boundaries()
        
        return self.get_results()
    
    def _test_rate_limiting(self):
        """Test for rate limiting implementation."""
        try:
            # Make multiple rapid requests
            responses = []
            rate_limited = False
            
            for i in range(20):
                try:
                    resp = self.get(self.target_url)
                    responses.append(resp.status_code)
                    
                    # Check for rate limiting indicators
                    if resp.status_code == 429:
                        rate_limited = True
                        break
                    
                    if any(h in resp.headers for h in ['X-RateLimit-Limit', 'X-Rate-Limit-Limit', 'Retry-After']):
                        rate_limited = True
                        
                except Exception:
                    break
            
            if rate_limited:
                self.add_passed(
                    title="Rate Limiting Implemented",
                    description="Application implements rate limiting controls"
                )
            else:
                self.add_finding(
                    title="No Rate Limiting Detected",
                    description="Application may be vulnerable to brute force attacks",
                    severity="MEDIUM",
                    evidence="20 rapid requests did not trigger rate limiting",
                    remediation="Implement rate limiting on sensitive endpoints"
                )
                
        except Exception:
            pass
    
    def _test_captcha_presence(self):
        """Test for CAPTCHA on sensitive forms."""
        try:
            response = self.get(self.target_url)
            
            # Check for login forms
            has_login_form = bool(re.search(
                r'<form[^>]*>.*(?:login|signin|password).*</form>',
                response.text,
                re.IGNORECASE | re.DOTALL
            ))
            
            # Check for CAPTCHA
            captcha_indicators = [
                'captcha', 'recaptcha', 'hcaptcha', 'turnstile',
                'g-recaptcha', 'h-captcha', 'cf-turnstile',
                'data-sitekey', 'grecaptcha'
            ]
            
            has_captcha = any(
                indicator in response.text.lower()
                for indicator in captcha_indicators
            )
            
            if has_login_form and not has_captcha:
                self.add_finding(
                    title="No CAPTCHA on Login Form",
                    description="Login form lacks CAPTCHA protection",
                    severity="LOW",
                    evidence="Login form found without CAPTCHA implementation",
                    remediation="Implement CAPTCHA on authentication forms"
                )
            elif has_login_form and has_captcha:
                self.add_passed(
                    title="CAPTCHA Implemented",
                    description="Login form has CAPTCHA protection"
                )
            else:
                self.add_passed(
                    title="No Login Form Detected",
                    description="No public login form found on main page"
                )
                
        except Exception:
            pass
    
    def _test_password_policy(self):
        """Test for visible password policy indicators."""
        try:
            response = self.get(self.target_url)
            
            # Look for password fields and associated requirements
            password_fields = re.findall(
                r'<input[^>]*type=["\']password["\'][^>]*>',
                response.text,
                re.IGNORECASE
            )
            
            if password_fields:
                # Check for password requirements indicators
                policy_indicators = [
                    'password requirements', 'password policy',
                    'must contain', 'minimum length', 'at least 8',
                    'uppercase', 'lowercase', 'special character',
                    'pattern=', 'minlength='
                ]
                
                has_policy = any(
                    indicator in response.text.lower()
                    for indicator in policy_indicators
                )
                
                # Check for HTML5 pattern attribute
                has_pattern = 'pattern=' in str(password_fields)
                has_minlength = 'minlength=' in str(password_fields)
                
                if has_policy or has_pattern or has_minlength:
                    self.add_passed(
                        title="Password Policy Visible",
                        description="Password requirements are communicated to users"
                    )
                else:
                    self.add_finding(
                        title="No Visible Password Policy",
                        description="Password requirements not shown to users",
                        severity="LOW",
                        evidence="Password field found without visible policy",
                        remediation="Display password requirements to users. Add client-side validation."
                    )
                    
        except Exception:
            pass
    
    def _test_account_enumeration(self):
        """Test for account enumeration vulnerabilities."""
        try:
            # Look for login/register pages
            login_paths = ['/login', '/signin', '/auth', '/register', '/signup']
            
            enumeration_risk = False
            
            for path in login_paths:
                try:
                    url = self.build_url(path)
                    response = self.get(url)
                    
                    if response.status_code == 200:
                        # Try with invalid credentials
                        test_data = {
                            'username': 'definitelynotauser12345',
                            'email': 'notexist@test.local',
                            'password': 'wrongpassword'
                        }
                        
                        try:
                            post_response = self.post(url, data=test_data)
                            
                            # Check for user-specific error messages
                            enum_phrases = [
                                'user not found', 'user does not exist',
                                'no account', 'unknown user', 'invalid username',
                                'email not registered', 'account not found'
                            ]
                            
                            for phrase in enum_phrases:
                                if phrase in post_response.text.lower():
                                    enumeration_risk = True
                                    break
                                    
                        except Exception:
                            continue
                            
                except Exception:
                    continue
            
            if enumeration_risk:
                self.add_finding(
                    title="Account Enumeration Possible",
                    description="Application reveals whether accounts exist",
                    severity="MEDIUM",
                    evidence="Different error messages for existing vs non-existing users",
                    remediation="Use generic error messages like 'Invalid credentials'"
                )
            else:
                self.add_passed(
                    title="Account Enumeration Protected",
                    description="No obvious account enumeration found"
                )
                
        except Exception:
            pass
    
    def _test_session_management(self):
        """Test session management design."""
        try:
            response = self.get(self.target_url)
            issues = []
            
            # Check cookies
            for cookie in response.cookies:
                # Check for predictable session IDs
                if 'session' in cookie.name.lower() or 'sid' in cookie.name.lower():
                    if len(cookie.value) < 32:
                        issues.append("Short session ID (less than 32 chars)")
                    
                    # Check for sequential pattern
                    if cookie.value.isdigit():
                        issues.append("Numeric/predictable session ID")
            
            # Check for session in URL
            if 'session' in self.target_url.lower() or 'sid=' in self.target_url.lower():
                issues.append("Session ID in URL")
            
            # Check for token refresh indicators
            auth_headers = ['Authorization', 'X-Auth-Token', 'X-Access-Token']
            has_token_auth = any(h in response.headers for h in auth_headers)
            
            if issues:
                self.add_finding(
                    title="Session Management Issues",
                    description="Session management design has weaknesses",
                    severity="MEDIUM",
                    evidence="\n".join(issues),
                    remediation="Use cryptographically random session IDs. Regenerate on login."
                )
            else:
                self.add_passed(
                    title="Session Management Adequate",
                    description="No obvious session management flaws detected"
                )
                
        except Exception:
            pass
    
    def _test_security_questions(self):
        """Test for insecure security questions."""
        try:
            # Check common password reset pages
            reset_paths = [
                '/forgot-password', '/password-reset', '/reset-password',
                '/account/recover', '/forgot'
            ]
            
            weak_questions = False
            
            for path in reset_paths:
                try:
                    response = self.get(self.build_url(path))
                    
                    if response.status_code == 200:
                        # Check for common weak security questions
                        weak_question_patterns = [
                            "mother's maiden", "maiden name",
                            "pet's name", "pet name",
                            "born", "birthday", "birth city",
                            "school", "high school",
                            "favorite", "colour", "color",
                            "first car", "first job"
                        ]
                        
                        for pattern in weak_question_patterns:
                            if pattern in response.text.lower():
                                weak_questions = True
                                break
                                
                except Exception:
                    continue
            
            if weak_questions:
                self.add_finding(
                    title="Weak Security Questions",
                    description="Application uses easily guessable security questions",
                    severity="MEDIUM",
                    evidence="Common security questions detected on reset page",
                    remediation="Use 2FA or email-based recovery instead of security questions"
                )
            else:
                self.add_passed(
                    title="No Weak Security Questions",
                    description="No weak security questions detected"
                )
                
        except Exception:
            pass
    
    def _test_business_logic_flows(self):
        """Test for business logic vulnerabilities."""
        try:
            response = self.get(self.target_url)
            issues = []
            
            # Check for price/quantity fields
            price_patterns = [
                r'<input[^>]*name=["\'](?:price|amount|cost|total)["\'][^>]*>',
                r'<input[^>]*name=["\'](?:quantity|qty)["\'][^>]*type=["\']hidden["\']',
            ]
            
            for pattern in price_patterns:
                if re.search(pattern, response.text, re.IGNORECASE):
                    issues.append("Hidden price/quantity fields (potential manipulation)")
            
            # Check for step indicators that might be skippable
            step_patterns = [
                r'step[=_-]?\d', r'page[=_-]?\d', r'stage[=_-]?\d'
            ]
            
            for pattern in step_patterns:
                if re.search(pattern, response.text, re.IGNORECASE):
                    issues.append("Multi-step process detected (verify step enforcement)")
            
            # Check for client-side validation only
            if 'required' in response.text and 'novalidate' in response.text:
                issues.append("Form with novalidate attribute")
            
            if issues:
                self.add_finding(
                    title="Potential Business Logic Issues",
                    description="Design patterns that may have logic flaws",
                    severity="LOW",
                    evidence="\n".join(issues),
                    remediation="Validate all business logic server-side. Don't trust client data."
                )
            else:
                self.add_passed(
                    title="No Obvious Business Logic Issues",
                    description="No obvious business logic design flaws detected"
                )
                
        except Exception:
            pass
    
    def _test_trust_boundaries(self):
        """Test for trust boundary issues."""
        try:
            response = self.get(self.target_url)
            issues = []
            
            # Check for iframes from different origins
            iframe_pattern = r'<iframe[^>]*src=["\']([^"\']+)["\'][^>]*>'
            iframes = re.findall(iframe_pattern, response.text, re.IGNORECASE)
            
            external_iframes = []
            for iframe in iframes:
                if iframe.startswith(('http://', 'https://', '//')):
                    if self.parsed_url.netloc not in iframe:
                        external_iframes.append(iframe)
            
            if external_iframes:
                issues.append(f"External iframes: {len(external_iframes)}")
            
            # Check for postMessage usage without origin validation
            if 'postMessage' in response.text:
                if 'event.origin' not in response.text:
                    issues.append("postMessage without origin validation")
            
            # Check for JSONP endpoints
            if 'callback=' in self.target_url or 'callback=' in response.text:
                issues.append("JSONP callback pattern detected")
            
            if issues:
                self.add_finding(
                    title="Trust Boundary Concerns",
                    description="Potential trust boundary design issues",
                    severity="LOW",
                    evidence="\n".join(issues),
                    remediation="Validate origins in postMessage. Avoid JSONP. Sandbox iframes."
                )
            else:
                self.add_passed(
                    title="Trust Boundaries Adequate",
                    description="No obvious trust boundary issues detected"
                )
                
        except Exception:
            pass

