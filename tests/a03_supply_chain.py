#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A03:2025 - Software Supply Chain Failures
Tests for vulnerable dependencies, outdated libraries, SRI failures, etc.
"""

from .base_test import BaseSecurityTest
import re
import json


class SupplyChainTest(BaseSecurityTest):
    """Test for Software Supply Chain vulnerabilities."""
    
    # Known vulnerable library patterns (simplified - real scanner would use NVD database)
    VULNERABLE_PATTERNS = {
        "jquery": {
            "pattern": r'jquery[.-]?(\d+\.\d+\.?\d*)',
            "vulnerable_below": "3.5.0",
            "severity": "MEDIUM",
            "cve": "CVE-2020-11022, CVE-2020-11023"
        },
        "angular": {
            "pattern": r'angular[.-]?(\d+\.\d+\.?\d*)',
            "vulnerable_below": "1.8.0",
            "severity": "HIGH",
            "cve": "Multiple XSS vulnerabilities"
        },
        "bootstrap": {
            "pattern": r'bootstrap[.-]?(\d+\.\d+\.?\d*)',
            "vulnerable_below": "4.3.1",
            "severity": "MEDIUM",
            "cve": "CVE-2019-8331"
        },
        "lodash": {
            "pattern": r'lodash[.-]?(\d+\.\d+\.?\d*)',
            "vulnerable_below": "4.17.21",
            "severity": "HIGH",
            "cve": "CVE-2021-23337"
        },
        "moment": {
            "pattern": r'moment[.-]?(\d+\.\d+\.?\d*)',
            "vulnerable_below": "2.29.4",
            "severity": "MEDIUM",
            "cve": "CVE-2022-24785"
        },
        "vue": {
            "pattern": r'vue[.-]?(\d+\.\d+\.?\d*)',
            "vulnerable_below": "2.6.14",
            "severity": "MEDIUM",
            "cve": "Template injection vulnerabilities"
        },
        "react": {
            "pattern": r'react[.-]?(\d+\.\d+\.?\d*)',
            "vulnerable_below": "16.13.0",
            "severity": "LOW",
            "cve": "Various security fixes"
        }
    }
    
    def run(self) -> dict:
        """Execute Supply Chain tests."""
        self._test_sri_integrity()
        self._test_external_resources()
        self._test_vulnerable_libraries()
        self._test_package_files()
        self._test_cdn_security()
        self._test_npm_audit_info()
        
        return self.get_results()
    
    def _test_sri_integrity(self):
        """Test for Subresource Integrity on external scripts."""
        try:
            response = self.get(self.target_url)
            
            # Find all script and link tags
            script_pattern = r'<script[^>]+src=["\']([^"\']+)["\'][^>]*>'
            link_pattern = r'<link[^>]+href=["\']([^"\']+)["\'][^>]*>'
            
            scripts = re.findall(script_pattern, response.text, re.IGNORECASE)
            links = re.findall(link_pattern, response.text, re.IGNORECASE)
            
            external_resources = []
            for src in scripts + links:
                if src.startswith(('http://', 'https://', '//')):
                    if self.parsed_url.netloc not in src:
                        external_resources.append(src)
            
            # Check for integrity attribute
            missing_sri = []
            for resource in external_resources:
                # Check if this resource has integrity attribute
                if f'integrity=' not in response.text.split(resource)[0][-200:]:
                    missing_sri.append(resource)
            
            if missing_sri:
                self.add_finding(
                    title="Missing Subresource Integrity",
                    description=f"{len(missing_sri)} external resources lack SRI",
                    severity="MEDIUM",
                    evidence="\n".join(missing_sri[:5]),
                    remediation="Add integrity attribute with SHA-384 hash to all external resources"
                )
            elif external_resources:
                self.add_passed(
                    title="SRI Properly Configured",
                    description="External resources have integrity checks"
                )
            else:
                self.add_passed(
                    title="No External Resources",
                    description="No external scripts or stylesheets detected"
                )
                
        except Exception:
            pass
    
    def _test_external_resources(self):
        """Test for resources loaded from untrusted sources."""
        try:
            response = self.get(self.target_url)
            
            # Find all external resources
            resource_patterns = [
                r'src=["\']([^"\']+)["\']',
                r'href=["\']([^"\']+)["\']',
                r'url\(["\']?([^"\')]+)["\']?\)',
            ]
            
            resources = []
            for pattern in resource_patterns:
                resources.extend(re.findall(pattern, response.text))
            
            # Check for HTTP resources on HTTPS page
            mixed_content = []
            if self.target_url.startswith('https'):
                for res in resources:
                    if res.startswith('http://'):
                        mixed_content.append(res)
            
            # Check for suspicious CDNs
            suspicious_cdns = []
            untrusted_domains = ['cdn.example.com', 'free-cdn.xyz', 'cdn-free.net']
            
            for res in resources:
                for domain in untrusted_domains:
                    if domain in res:
                        suspicious_cdns.append(res)
            
            if mixed_content:
                self.add_finding(
                    title="Mixed Content Detected",
                    description="HTTP resources loaded on HTTPS page",
                    severity="MEDIUM",
                    evidence="\n".join(mixed_content[:5]),
                    remediation="Load all resources over HTTPS"
                )
            else:
                self.add_passed(
                    title="No Mixed Content",
                    description="All resources loaded over secure connection"
                )
                
        except Exception:
            pass
    
    def _test_vulnerable_libraries(self):
        """Test for known vulnerable JavaScript libraries."""
        try:
            response = self.get(self.target_url)
            vulnerable_libs = []
            
            for lib_name, lib_info in self.VULNERABLE_PATTERNS.items():
                matches = re.findall(lib_info["pattern"], response.text, re.IGNORECASE)
                
                if matches:
                    for version in matches:
                        try:
                            # Simple version comparison
                            current = [int(x) for x in version.split('.')[:3]]
                            vulnerable = [int(x) for x in lib_info["vulnerable_below"].split('.')[:3]]
                            
                            # Pad lists to same length
                            while len(current) < 3:
                                current.append(0)
                            while len(vulnerable) < 3:
                                vulnerable.append(0)
                            
                            if current < vulnerable:
                                vulnerable_libs.append({
                                    "library": lib_name,
                                    "version": version,
                                    "vulnerable_below": lib_info["vulnerable_below"],
                                    "severity": lib_info["severity"],
                                    "cve": lib_info["cve"]
                                })
                        except Exception:
                            continue
            
            if vulnerable_libs:
                evidence = "\n".join([
                    f"{v['library']} {v['version']} (vulnerable < {v['vulnerable_below']}, {v['cve']})"
                    for v in vulnerable_libs
                ])
                
                max_severity = "CRITICAL" if any(v["severity"] == "CRITICAL" for v in vulnerable_libs) else \
                              "HIGH" if any(v["severity"] == "HIGH" for v in vulnerable_libs) else "MEDIUM"
                
                self.add_finding(
                    title="Vulnerable JavaScript Libraries",
                    description=f"Found {len(vulnerable_libs)} vulnerable libraries",
                    severity=max_severity,
                    evidence=evidence,
                    remediation="Update all libraries to their latest secure versions"
                )
            else:
                self.add_passed(
                    title="Libraries Appear Current",
                    description="No known vulnerable library versions detected"
                )
                
        except Exception:
            pass
    
    def _test_package_files(self):
        """Test for exposed package management files."""
        package_files = [
            "/package.json",
            "/package-lock.json",
            "/yarn.lock",
            "/composer.json",
            "/composer.lock",
            "/Gemfile",
            "/Gemfile.lock",
            "/requirements.txt",
            "/Pipfile",
            "/Pipfile.lock",
            "/pom.xml",
            "/build.gradle",
            "/go.mod",
            "/go.sum",
        ]
        
        exposed_files = []
        
        for file_path in package_files:
            try:
                response = self.get(self.build_url(file_path))
                
                if response.status_code == 200:
                    # Verify it looks like a real package file
                    if file_path.endswith('.json'):
                        try:
                            json.loads(response.text)
                            exposed_files.append(file_path)
                        except Exception:
                            pass
                    elif any(kw in response.text.lower() for kw in ['version', 'dependencies', 'require', 'gem']):
                        exposed_files.append(file_path)
                        
            except Exception:
                continue
        
        if exposed_files:
            self.add_finding(
                title="Package Files Exposed",
                description="Dependency files are publicly accessible",
                severity="MEDIUM",
                evidence="\n".join(exposed_files),
                remediation="Block access to package management files in web server configuration"
            )
        else:
            self.add_passed(
                title="Package Files Protected",
                description="No package management files are exposed"
            )
    
    def _test_cdn_security(self):
        """Test CDN security configurations."""
        try:
            response = self.get(self.target_url)
            
            # Known secure CDNs
            trusted_cdns = [
                'cdnjs.cloudflare.com',
                'cdn.jsdelivr.net',
                'unpkg.com',
                'ajax.googleapis.com',
                'code.jquery.com',
                'stackpath.bootstrapcdn.com',
                'maxcdn.bootstrapcdn.com',
                'fonts.googleapis.com',
                'fonts.gstatic.com'
            ]
            
            # Find all external URLs
            url_pattern = r'(?:src|href)=["\']?(https?://[^"\'\s>]+)["\']?'
            urls = re.findall(url_pattern, response.text, re.IGNORECASE)
            
            unknown_cdns = []
            for url in urls:
                is_trusted = any(cdn in url for cdn in trusted_cdns)
                is_same_origin = self.parsed_url.netloc in url
                
                if not is_trusted and not is_same_origin and url.startswith('http'):
                    unknown_cdns.append(url)
            
            if unknown_cdns:
                self.add_finding(
                    title="Unverified External Resources",
                    description="Resources loaded from unverified sources",
                    severity="LOW",
                    evidence="\n".join(list(set(unknown_cdns))[:5]),
                    remediation="Verify trustworthiness of all external resource sources"
                )
            else:
                self.add_passed(
                    title="External Resources Verified",
                    description="All external resources from known trusted sources"
                )
                
        except Exception:
            pass
    
    def _test_npm_audit_info(self):
        """Check for npm audit information endpoints."""
        npm_endpoints = [
            "/node_modules/",
            "/.npm/",
            "/.npmrc",
            "/npm-debug.log",
        ]
        
        exposed = []
        
        for endpoint in npm_endpoints:
            try:
                response = self.get(self.build_url(endpoint))
                if response.status_code == 200:
                    exposed.append(endpoint)
            except Exception:
                continue
        
        if exposed:
            self.add_finding(
                title="NPM Files Exposed",
                description="Node.js package management files/directories exposed",
                severity="MEDIUM",
                evidence="\n".join(exposed),
                remediation="Block access to node_modules and npm configuration files"
            )
        else:
            self.add_passed(
                title="NPM Files Protected",
                description="Node.js package files are not accessible"
            )

