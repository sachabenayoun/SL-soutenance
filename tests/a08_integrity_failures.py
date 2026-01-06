#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A08:2025 - Software or Data Integrity Failures
Tests for unsigned code, deserialization, CI/CD vulnerabilities, etc.
"""

from .base_test import BaseSecurityTest
import re
import json


class IntegrityFailuresTest(BaseSecurityTest):
    """Test for Software or Data Integrity Failure vulnerabilities."""
    
    def run(self) -> dict:
        """Execute Integrity Failures tests."""
        self._test_subresource_integrity()
        self._test_content_verification()
        self._test_deserialization_risks()
        self._test_update_mechanisms()
        self._test_cicd_exposure()
        self._test_code_signing_indicators()
        self._test_data_integrity_headers()
        
        return self.get_results()
    
    def _test_subresource_integrity(self):
        """Test for Subresource Integrity on external resources."""
        try:
            response = self.get(self.target_url)
            
            # Find script tags
            script_pattern = r'<script[^>]*src=["\']([^"\']+)["\'][^>]*>'
            scripts = re.findall(script_pattern, response.text, re.IGNORECASE)
            
            # Find link tags (stylesheets)
            link_pattern = r'<link[^>]*href=["\']([^"\']+\.css[^"\']*)["\'][^>]*>'
            links = re.findall(link_pattern, response.text, re.IGNORECASE)
            
            external_resources = []
            missing_sri = []
            
            for src in scripts + links:
                # Check if external (CDN, different domain)
                if src.startswith(('http://', 'https://', '//')):
                    if self.parsed_url.netloc not in src:
                        external_resources.append(src)
                        
                        # Check for integrity attribute
                        # Find the full tag for this resource
                        tag_pattern = rf'<(?:script|link)[^>]*(?:src|href)=["\']' + re.escape(src) + r'["\'][^>]*>'
                        tag_match = re.search(tag_pattern, response.text, re.IGNORECASE)
                        
                        if tag_match:
                            if 'integrity=' not in tag_match.group(0).lower():
                                missing_sri.append(src)
            
            if missing_sri:
                self.add_finding(
                    title="Missing Subresource Integrity",
                    description=f"{len(missing_sri)} external resources lack SRI hashes",
                    severity="MEDIUM",
                    evidence="\n".join(missing_sri[:5]),
                    remediation="Add integrity attribute with SHA-384/SHA-512 hash to all external resources"
                )
            elif external_resources:
                self.add_passed(
                    title="SRI Implemented",
                    description="External resources have integrity verification"
                )
            else:
                self.add_passed(
                    title="No External Resources",
                    description="No external scripts or stylesheets found"
                )
                
        except Exception:
            pass
    
    def _test_content_verification(self):
        """Test content verification mechanisms."""
        try:
            response = self.get(self.target_url)
            
            # Check Content-MD5 or Digest headers
            has_digest = 'digest' in response.headers or 'content-md5' in [h.lower() for h in response.headers]
            
            # Check for ETag (weak content verification)
            has_etag = 'etag' in [h.lower() for h in response.headers]
            
            # Check CSP for source restrictions
            csp = response.headers.get('Content-Security-Policy', '')
            has_strict_csp = csp and "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp
            
            issues = []
            
            if not has_strict_csp:
                if 'unsafe-inline' in csp:
                    issues.append("CSP allows unsafe-inline")
                if 'unsafe-eval' in csp:
                    issues.append("CSP allows unsafe-eval")
                if not csp:
                    issues.append("No Content-Security-Policy header")
            
            if issues:
                self.add_finding(
                    title="Weak Content Verification",
                    description="Content integrity verification is weak or missing",
                    severity="MEDIUM",
                    evidence="\n".join(issues),
                    remediation="Implement strict CSP. Remove unsafe-inline and unsafe-eval."
                )
            else:
                self.add_passed(
                    title="Content Verification Present",
                    description="Content verification mechanisms are in place"
                )
                
        except Exception:
            pass
    
    def _test_deserialization_risks(self):
        """Test for deserialization vulnerability indicators."""
        try:
            response = self.get(self.target_url)
            risks = []
            
            # Check Content-Type for serialization formats
            content_type = response.headers.get('Content-Type', '')
            
            risky_types = [
                'application/x-java-serialized-object',
                'application/x-php-serialized',
                'application/pickle',
            ]
            
            for risky_type in risky_types:
                if risky_type in content_type:
                    risks.append(f"Risky content-type: {risky_type}")
            
            # Check for base64 encoded serialized objects
            base64_pattern = r'[A-Za-z0-9+/]{50,}={0,2}'
            base64_matches = re.findall(base64_pattern, response.text)
            
            for match in base64_matches[:5]:
                # Check for Java serialization magic bytes (rO0A)
                if match.startswith('rO0A'):
                    risks.append("Java serialized object detected (base64)")
                # Check for PHP serialization
                if match.startswith('Tz'):  # O: in base64
                    risks.append("Potential PHP serialized object detected")
            
            # Check for pickle/marshal in Python apps
            if 'pickle' in response.text.lower() or 'marshal' in response.text.lower():
                risks.append("Python pickle/marshal reference detected")
            
            # Check for YAML parsing (potential for YAML deserialization attacks)
            if 'yaml' in response.text.lower():
                risks.append("YAML processing detected (potential deserialization risk)")
            
            # Check cookies for serialized data
            for cookie in response.cookies:
                value = cookie.value
                if len(value) > 50:
                    # Check for JSON
                    try:
                        decoded = json.loads(value)
                        if isinstance(decoded, dict) and len(decoded) > 3:
                            risks.append(f"Complex JSON in cookie: {cookie.name}")
                    except Exception:
                        pass
            
            if risks:
                self.add_finding(
                    title="Deserialization Risks Detected",
                    description="Potential unsafe deserialization patterns found",
                    severity="HIGH",
                    evidence="\n".join(risks[:5]),
                    remediation="Avoid deserializing untrusted data. Use safe formats like JSON."
                )
            else:
                self.add_passed(
                    title="No Deserialization Risks",
                    description="No obvious deserialization vulnerabilities detected"
                )
                
        except Exception:
            pass
    
    def _test_update_mechanisms(self):
        """Test for insecure update mechanisms."""
        try:
            response = self.get(self.target_url)
            issues = []
            
            # Check for update-related endpoints
            update_paths = [
                '/update', '/upgrade', '/download', '/install',
                '/api/update', '/api/version', '/version'
            ]
            
            for path in update_paths:
                try:
                    resp = self.get(self.build_url(path))
                    
                    if resp.status_code == 200:
                        # Check if update URL is HTTP
                        if 'http://' in resp.text and 'update' in resp.text.lower():
                            issues.append(f"HTTP update URL found in {path}")
                        
                        # Check for unsigned update indicators
                        if 'signature' not in resp.text.lower() and 'checksum' not in resp.text.lower():
                            if 'download' in resp.text.lower() or 'update' in resp.text.lower():
                                issues.append(f"Update without signature verification: {path}")
                                
                except Exception:
                    continue
            
            # Check for auto-update scripts
            auto_update_patterns = [
                r'curl\s+.*\|\s*(?:bash|sh)',
                r'wget\s+.*\|\s*(?:bash|sh)',
                r'auto[_-]?update',
            ]
            
            for pattern in auto_update_patterns:
                if re.search(pattern, response.text, re.IGNORECASE):
                    issues.append(f"Risky auto-update pattern: {pattern}")
            
            if issues:
                self.add_finding(
                    title="Insecure Update Mechanism",
                    description="Update process has security weaknesses",
                    severity="HIGH",
                    evidence="\n".join(issues[:5]),
                    remediation="Use HTTPS for updates. Verify signatures before installation."
                )
            else:
                self.add_passed(
                    title="No Update Issues",
                    description="No insecure update mechanisms detected"
                )
                
        except Exception:
            pass
    
    def _test_cicd_exposure(self):
        """Test for exposed CI/CD configuration."""
        cicd_files = [
            '/.github/workflows/',
            '/.gitlab-ci.yml',
            '/Jenkinsfile',
            '/.travis.yml',
            '/.circleci/config.yml',
            '/azure-pipelines.yml',
            '/bitbucket-pipelines.yml',
            '/.drone.yml',
            '/Dockerfile',
            '/docker-compose.yml',
            '/docker-compose.yaml',
            '/.dockerignore',
            '/kubernetes/',
            '/k8s/',
            '/helm/',
        ]
        
        exposed = []
        
        for file_path in cicd_files:
            try:
                response = self.get(self.build_url(file_path))
                
                if response.status_code == 200:
                    # Verify it's not a generic 404 page
                    if len(response.text) > 50:
                        exposed.append(file_path)
                        
            except Exception:
                continue
        
        if exposed:
            self.add_finding(
                title="CI/CD Configuration Exposed",
                description="CI/CD or container configuration files accessible",
                severity="HIGH",
                evidence="\n".join(exposed),
                remediation="Block access to CI/CD and container configuration files"
            )
        else:
            self.add_passed(
                title="CI/CD Files Protected",
                description="No CI/CD configuration files are accessible"
            )
    
    def _test_code_signing_indicators(self):
        """Test for code signing presence."""
        try:
            response = self.get(self.target_url)
            
            # Check for GPG/PGP signatures
            signing_indicators = [
                'gpg', 'pgp', 'signature', 'signed',
                '.asc', '.sig', 'verify'
            ]
            
            has_signing = any(ind in response.text.lower() for ind in signing_indicators)
            
            # Check for checksums
            checksum_patterns = [
                r'sha256[:\s]+[a-f0-9]{64}',
                r'sha512[:\s]+[a-f0-9]{128}',
                r'md5[:\s]+[a-f0-9]{32}',
            ]
            
            has_checksums = any(
                re.search(pattern, response.text, re.IGNORECASE)
                for pattern in checksum_patterns
            )
            
            # Check download pages specifically
            for path in ['/download', '/downloads', '/releases']:
                try:
                    resp = self.get(self.build_url(path))
                    if resp.status_code == 200:
                        for pattern in checksum_patterns:
                            if re.search(pattern, resp.text, re.IGNORECASE):
                                has_checksums = True
                                break
                except Exception:
                    continue
            
            if has_signing or has_checksums:
                self.add_passed(
                    title="Code Verification Present",
                    description="Signing or checksum verification detected"
                )
            else:
                # Only flag if there are downloads
                download_indicators = ['download', '.zip', '.tar', '.exe', '.dmg', '.pkg']
                has_downloads = any(ind in response.text.lower() for ind in download_indicators)
                
                if has_downloads:
                    self.add_finding(
                        title="No Code Verification",
                        description="Downloads lack signature/checksum verification",
                        severity="LOW",
                        evidence="Download content found without integrity hashes",
                        remediation="Provide checksums and GPG signatures for downloads"
                    )
                else:
                    self.add_passed(
                        title="No Downloads",
                        description="No downloadable content detected"
                    )
                    
        except Exception:
            pass
    
    def _test_data_integrity_headers(self):
        """Test for data integrity HTTP headers."""
        try:
            response = self.get(self.target_url)
            
            integrity_headers = {
                'Content-Security-Policy': response.headers.get('Content-Security-Policy'),
                'X-Content-Type-Options': response.headers.get('X-Content-Type-Options'),
                'Cache-Control': response.headers.get('Cache-Control'),
            }
            
            issues = []
            
            # Check X-Content-Type-Options
            if not integrity_headers['X-Content-Type-Options']:
                issues.append("Missing X-Content-Type-Options (MIME sniffing possible)")
            elif 'nosniff' not in integrity_headers['X-Content-Type-Options'].lower():
                issues.append("X-Content-Type-Options not set to 'nosniff'")
            
            # Check Cache-Control for sensitive pages
            cache = integrity_headers['Cache-Control'] or ''
            if any(word in response.text.lower() for word in ['password', 'credit card', 'ssn']):
                if 'no-store' not in cache.lower():
                    issues.append("Sensitive page may be cached (missing no-store)")
            
            # Check for require-sri-for in CSP
            csp = integrity_headers['Content-Security-Policy'] or ''
            if csp and 'require-sri-for' not in csp.lower():
                issues.append("CSP doesn't require SRI for scripts/styles")
            
            if issues:
                self.add_finding(
                    title="Data Integrity Headers Missing",
                    description="HTTP headers for data integrity are incomplete",
                    severity="LOW",
                    evidence="\n".join(issues),
                    remediation="Add X-Content-Type-Options: nosniff, proper Cache-Control"
                )
            else:
                self.add_passed(
                    title="Data Integrity Headers Present",
                    description="HTTP integrity headers are properly configured"
                )
                
        except Exception:
            pass

