#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A10:2025 - Mishandling of Exceptional Conditions
Tests for error handling, exception management, fail-open scenarios, etc.
"""

from .base_test import BaseSecurityTest
import re
import time


class ExceptionalConditionsTest(BaseSecurityTest):
    """Test for Mishandling of Exceptional Conditions vulnerabilities."""
    
    def run(self) -> dict:
        """Execute Exceptional Conditions tests."""
        self._test_error_handling()
        self._test_timeout_handling()
        self._test_input_boundary_handling()
        self._test_resource_exhaustion()
        self._test_fail_open_behavior()
        self._test_null_byte_handling()
        self._test_unicode_handling()
        self._test_concurrent_requests()
        
        return self.get_results()
    
    def _test_error_handling(self):
        """Test general error handling behavior."""
        error_triggers = [
            # Invalid input types
            ("?id=abc", "Type confusion"),
            ("?id=-1", "Negative number"),
            ("?id=999999999999999999", "Large number"),
            ("?id=null", "Null value"),
            ("?id=undefined", "Undefined value"),
            ("?id=NaN", "NaN value"),
            ("?id=Infinity", "Infinity value"),
            # Empty values
            ("?id=", "Empty parameter"),
            ("?id", "Parameter without value"),
            # Special characters
            ("?id=%00", "Null byte"),
            ("?id=%0a%0d", "CRLF"),
            ("?id=<>\"'", "Special chars"),
        ]
        
        issues = []
        
        for trigger, description in error_triggers:
            try:
                url = self.target_url + trigger
                response = self.get(url)
                
                # Check for proper error handling
                if response.status_code == 500:
                    issues.append(f"500 error on {description}")
                
                # Check for stack traces
                stack_patterns = [
                    r'Traceback \(most recent call last\)',
                    r'at [\w\.$]+\([\w\.]+:\d+\)',
                    r'Fatal error:',
                    r'Parse error:',
                    r'Warning:.*on line \d+',
                    r'Exception in thread',
                    r'java\.lang\.\w+Exception',
                ]
                
                for pattern in stack_patterns:
                    if re.search(pattern, response.text):
                        issues.append(f"Stack trace leaked on {description}")
                        break
                        
            except Exception:
                continue
        
        if issues:
            # Deduplicate
            unique_issues = list(set(issues))
            
            self.add_finding(
                title="Poor Error Handling",
                description="Application exposes errors on exceptional input",
                severity="MEDIUM",
                evidence="\n".join(unique_issues[:5]),
                remediation="Implement comprehensive error handling. Return generic error messages."
            )
        else:
            self.add_passed(
                title="Error Handling Adequate",
                description="Application handles exceptional input gracefully"
            )
    
    def _test_timeout_handling(self):
        """Test timeout handling behavior."""
        try:
            # Test slow response handling
            start_time = time.time()
            
            # Request with delay parameter (common patterns)
            delay_params = ['delay', 'sleep', 'wait', 'timeout']
            timeout_issues = []
            
            for param in delay_params:
                try:
                    url = f"{self.target_url}?{param}=5"
                    response = self.get(url, timeout=3)
                    # If we get here within timeout, server didn't honor delay (good)
                except Exception as e:
                    if 'timeout' in str(e).lower():
                        timeout_issues.append(f"Server may honor {param} parameter")
            
            # Test what happens with extremely long query string
            long_param = "A" * 10000
            try:
                response = self.get(f"{self.target_url}?data={long_param}")
                
                if response.status_code == 200:
                    timeout_issues.append("Server processes extremely long parameters")
                elif response.status_code not in [400, 413, 414]:
                    timeout_issues.append(f"Unexpected status {response.status_code} on long parameter")
                    
            except Exception:
                pass
            
            if timeout_issues:
                self.add_finding(
                    title="Timeout Handling Issues",
                    description="Server may be vulnerable to timeout-based attacks",
                    severity="LOW",
                    evidence="\n".join(timeout_issues),
                    remediation="Implement request timeouts. Limit parameter lengths."
                )
            else:
                self.add_passed(
                    title="Timeout Handling OK",
                    description="Server handles timeout scenarios appropriately"
                )
                
        except Exception:
            pass
    
    def _test_input_boundary_handling(self):
        """Test handling of input boundaries."""
        boundary_tests = [
            # Length boundaries
            ("A" * 100, "100 chars"),
            ("A" * 1000, "1000 chars"),
            ("A" * 10000, "10000 chars"),
            # Array boundaries
            ("[]", "Empty array"),
            ("[" + ",".join(["1"] * 100) + "]", "Large array"),
            # Object boundaries
            ("{}", "Empty object"),
            ("{" + ",".join([f'"k{i}":"v"' for i in range(100)]) + "}", "Large object"),
            # Number boundaries
            ("0", "Zero"),
            ("-0", "Negative zero"),
            ("2147483647", "Max int32"),
            ("2147483648", "Int32 overflow"),
            ("9007199254740992", "JS safe integer limit"),
        ]
        
        issues = []
        
        for test_input, description in boundary_tests:
            try:
                url = f"{self.target_url}?input={test_input}"
                response = self.get(url)
                
                if response.status_code == 500:
                    issues.append(f"500 error on {description}")
                    
            except Exception:
                continue
        
        if issues:
            self.add_finding(
                title="Boundary Handling Issues",
                description="Application fails on input boundaries",
                severity="LOW",
                evidence="\n".join(issues[:5]),
                remediation="Implement input validation with proper boundary checks"
            )
        else:
            self.add_passed(
                title="Boundary Handling OK",
                description="Application handles input boundaries gracefully"
            )
    
    def _test_resource_exhaustion(self):
        """Test for resource exhaustion vulnerabilities."""
        issues = []
        
        # Test for zip bomb potential (by checking upload indicators)
        try:
            response = self.get(self.target_url)
            
            # Check for file upload
            upload_pattern = r'<input[^>]*type=["\']file["\'][^>]*>'
            has_upload = bool(re.search(upload_pattern, response.text, re.IGNORECASE))
            
            if has_upload:
                # Check for size limits
                if 'maxlength' not in response.text.lower() and 'max-size' not in response.text.lower():
                    issues.append("File upload without visible size limit")
            
            # Check for recursive data handling
            recursive_payloads = [
                '{"a":{"a":{"a":{"a":{"a":{"a":{}}}}}}}',  # Nested JSON
                '[[[[[[[[[]]]]]]]]]',  # Nested arrays
            ]
            
            for payload in recursive_payloads:
                try:
                    resp = self.post(
                        self.target_url,
                        json={"data": payload},
                        headers={"Content-Type": "application/json"}
                    )
                    
                    if resp.status_code == 500:
                        issues.append("Server error on deeply nested data")
                        break
                        
                except Exception:
                    continue
                    
        except Exception:
            pass
        
        # Test ReDoS potential (regex denial of service)
        redos_payloads = [
            "a" * 50 + "!",  # Catastrophic backtracking
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
        ]
        
        for payload in redos_payloads:
            try:
                start = time.time()
                response = self.get(f"{self.target_url}?email={payload}")
                duration = time.time() - start
                
                if duration > 5:
                    issues.append("Potential ReDoS vulnerability (slow response on regex input)")
                    break
                    
            except Exception:
                continue
        
        if issues:
            self.add_finding(
                title="Resource Exhaustion Risks",
                description="Potential resource exhaustion vulnerabilities",
                severity="MEDIUM",
                evidence="\n".join(issues),
                remediation="Implement input limits, recursion depth limits, regex timeouts"
            )
        else:
            self.add_passed(
                title="Resource Limits OK",
                description="No obvious resource exhaustion vulnerabilities"
            )
    
    def _test_fail_open_behavior(self):
        """Test for fail-open security behavior."""
        try:
            issues = []
            
            # Test with malformed authentication
            auth_tests = [
                {"Authorization": "Bearer invalid_token"},
                {"Authorization": "Basic "},
                {"Authorization": ""},
                {"Cookie": "session=invalid"},
                {"X-Auth-Token": "invalid"},
            ]
            
            # Get baseline response
            baseline = self.get(self.target_url)
            
            for headers in auth_tests:
                try:
                    response = self.get(self.target_url, headers=headers)
                    
                    # Check if we get more access with invalid auth
                    if len(response.text) > len(baseline.text) * 1.5:
                        issues.append(f"Different response with: {list(headers.keys())[0]}")
                        
                except Exception:
                    continue
            
            # Test disabled/missing features
            feature_params = [
                "?debug=true",
                "?admin=true",
                "?test=true",
                "?bypass=true",
                "?auth=false",
                "?secure=false",
            ]
            
            for param in feature_params:
                try:
                    response = self.get(self.target_url + param)
                    
                    if response.status_code == 200:
                        # Check for new functionality
                        if 'debug' in response.text.lower() and 'debug' not in baseline.text.lower():
                            issues.append(f"Debug mode enabled via {param}")
                            
                except Exception:
                    continue
            
            if issues:
                self.add_finding(
                    title="Fail-Open Behavior",
                    description="Application may fail open on errors",
                    severity="HIGH",
                    evidence="\n".join(issues[:5]),
                    remediation="Implement fail-secure behavior. Deny by default on errors."
                )
            else:
                self.add_passed(
                    title="Fail-Secure Behavior",
                    description="Application appears to fail securely"
                )
                
        except Exception:
            pass
    
    def _test_null_byte_handling(self):
        """Test null byte handling."""
        null_byte_tests = [
            ("file%00.txt", "Null byte in filename"),
            ("admin%00", "Null byte in parameter"),
            ("%00", "Standalone null byte"),
            ("test%00.php", "Null byte extension bypass"),
        ]
        
        issues = []
        
        for payload, description in null_byte_tests:
            try:
                url = f"{self.target_url}?file={payload}"
                response = self.get(url)
                
                # Check for successful bypass indicators
                if response.status_code == 200:
                    # Check if null byte was processed
                    if '\x00' in response.text or 'file' in response.text.lower():
                        pass  # Normal behavior
                        
                # Check for errors that leak info
                if 'null byte' in response.text.lower() or 'invalid character' in response.text.lower():
                    issues.append(f"Information leak on {description}")
                    
            except Exception:
                continue
        
        if issues:
            self.add_finding(
                title="Null Byte Handling Issues",
                description="Potential null byte injection issues",
                severity="MEDIUM",
                evidence="\n".join(issues),
                remediation="Sanitize null bytes from all input"
            )
        else:
            self.add_passed(
                title="Null Byte Handling OK",
                description="Application handles null bytes appropriately"
            )
    
    def _test_unicode_handling(self):
        """Test Unicode handling."""
        unicode_tests = [
            ("\uff41\uff44\uff4d\uff49\uff4e", "Fullwidth chars"),  # ａｄｍｉｎ
            ("admin\u0000", "Unicode null"),
            ("\u202e\u0041\u0044\u004d\u0049\u004e", "RTL override"),
            ("%C0%AE%C0%AE/", "Overlong UTF-8"),
            ("\uFEFF", "BOM"),
            ("\u0000\u0000\u0000", "Multiple nulls"),
        ]
        
        issues = []
        
        for payload, description in unicode_tests:
            try:
                url = f"{self.target_url}?input={payload}"
                response = self.get(url)
                
                if response.status_code == 500:
                    issues.append(f"500 error on {description}")
                    
            except Exception as e:
                if '500' in str(e) or 'error' in str(e).lower():
                    issues.append(f"Error on {description}")
        
        if issues:
            self.add_finding(
                title="Unicode Handling Issues",
                description="Application fails on special Unicode input",
                severity="LOW",
                evidence="\n".join(issues[:5]),
                remediation="Normalize Unicode input. Handle encoding errors gracefully."
            )
        else:
            self.add_passed(
                title="Unicode Handling OK",
                description="Application handles Unicode input appropriately"
            )
    
    def _test_concurrent_requests(self):
        """Test handling of concurrent requests."""
        try:
            import concurrent.futures
            
            issues = []
            responses = []
            
            def make_request():
                try:
                    return self.get(self.target_url)
                except Exception as e:
                    return str(e)
            
            # Make 10 concurrent requests
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                futures = [executor.submit(make_request) for _ in range(10)]
                responses = [f.result() for f in concurrent.futures.as_completed(futures)]
            
            # Check for inconsistent responses
            status_codes = set()
            content_lengths = set()
            
            for resp in responses:
                if hasattr(resp, 'status_code'):
                    status_codes.add(resp.status_code)
                    content_lengths.add(len(resp.text))
                else:
                    issues.append(f"Request failed: {str(resp)[:50]}")
            
            if len(status_codes) > 1:
                issues.append(f"Inconsistent status codes: {status_codes}")
            
            # Check for race condition indicators
            if len(content_lengths) > 2:
                issues.append("Highly variable response lengths (potential race condition)")
            
            if issues:
                self.add_finding(
                    title="Concurrency Issues",
                    description="Potential race conditions or concurrency problems",
                    severity="LOW",
                    evidence="\n".join(issues[:5]),
                    remediation="Implement proper locking and atomic operations"
                )
            else:
                self.add_passed(
                    title="Concurrency Handling OK",
                    description="Application handles concurrent requests consistently"
                )
                
        except ImportError:
            pass
        except Exception:
            pass

