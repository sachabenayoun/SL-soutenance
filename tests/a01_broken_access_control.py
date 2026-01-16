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

    # --- Helpers (nouveaux, non cassants) ---

    def _looks_like_login_page(self, text: str) -> bool:
        """Heuristique simple pour éviter de flagger une page login renvoyée en 200."""
        t = (text or "").lower()
        keywords = [
            "login", "sign in", "connexion", "mot de passe", "password",
            "username", "email", "auth", "sso", "forgot password", "csrf"
        ]
        return any(k in t for k in keywords)

    def _looks_like_soft_404(self, text: str) -> bool:
        """Heuristique simple pour détecter les 404 déguisées en 200."""
        t = (text or "").lower()
        keywords = [
            "404", "not found", "page not found", "introuvable", "doesn't exist",
            "requested url was not found"
        ]
        return any(k in t for k in keywords)

    def _is_probably_sensitive_content(self, path: str, response_text: str) -> bool:
        """
        Si le serveur renvoie 200, on essaie de déterminer si c'est vraiment du contenu sensible
        (et pas une page générique ou login).
        """
        text = response_text or ""
        t = text.lower()

        # Éviter faux positifs : login/soft404
        if self._looks_like_login_page(t) or self._looks_like_soft_404(t):
            return False

        # Signatures simples selon certains chemins
        if path == "/.git/HEAD":
            return "ref: refs/" in t or t.strip().startswith("ref:")
        if path.endswith("web.xml"):
            return "<web-app" in t
        if path.endswith("MANIFEST.MF"):
            return "manifest-version" in t
        if path.endswith("/.svn/entries"):
            # vieux SVN : souvent texte avec "dir" / "svn:" / etc.
            return "svn" in t or "dir" in t

        # Pour config/env : si ça contient des couples clé=valeur, c’est suspect
        if path in ["/.env", "/wp-config.php", "/config.php", "/configuration.php", "/settings.php"]:
            return ("=" in text) or ("db_" in t) or ("database" in t) or ("password" in t)

        # Par défaut : si c’est pas très petit et pas HTML d'erreur, c’est suspect
        return len(text.strip()) > 30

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

                # 200: vérifier que ce n'est pas login/soft404
                if response.status_code == 200:
                    if self._is_probably_sensitive_content(path, response.text):
                        accessible_paths.append(f"{path} (200)")

                # Redirect: vérifier que ça ne renvoie pas vers login/auth
                elif response.status_code in [301, 302, 303, 307, 308]:
                    location = response.headers.get('Location', '')
                    loc = (location or "").lower()
                    if 'login' not in loc and 'auth' not in loc:
                        accessible_paths.append(f"{path} ({response.status_code} -> {location})")

            except Exception:
                continue

        if accessible_paths:
            self.add_finding(
                title="Sensitive Paths Accessible",
                description=f"Found {len(accessible_paths)} accessible sensitive paths (filtered for login/soft-404)",
                severity="HIGH",
                evidence="\n".join(accessible_paths[:10]),
                remediation="Implement proper access controls and authentication for sensitive resources"
            )
        else:
            self.add_passed(
                title="Sensitive Paths Protected",
                description="No sensitive paths found to be publicly accessible (after filtering likely login/soft-404 pages)"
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

        # Regex plus robuste (Linux + Windows)
        linux_passwd_sig = re.compile(r"(?m)^root:.*:0:0:")
        win_hosts_sig = re.compile(r"(?im)^\s*127\.0\.0\.1\s+localhost\s*$")

        for param in test_params:
            if vulnerable:
                break
            for payload in traversal_payloads:
                try:
                    url = f"{self.target_url}?{param}={payload}"
                    response = self.get(url)

                    body = response.text or ""

                    if linux_passwd_sig.search(body) or "daemon:" in body:
                        vulnerable = True
                        self.add_finding(
                            title="Directory Traversal Vulnerability",
                            description=f"Parameter '{param}' appears vulnerable to path traversal (Linux file disclosure signature)",
                            severity="CRITICAL",
                            evidence=f"URL: {url}",
                            remediation="Validate and sanitize all file path inputs. Use allowlists for permitted files."
                        )
                        break

                    if win_hosts_sig.search(body):
                        vulnerable = True
                        self.add_finding(
                            title="Directory Traversal Vulnerability",
                            description=f"Parameter '{param}' appears vulnerable to path traversal (Windows hosts signature)",
                            severity="CRITICAL",
                            evidence=f"URL: {url}",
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
                if method in (allow_header or "").upper():
                    allowed_dangerous.append(method)

            # Direct test (interprete mieux)
            for method in dangerous_methods:
                try:
                    resp = self.request(method, self.target_url)

                    # 405/501 = pas supporté, 403/401 = protégé (pas forcément problème)
                    if resp.status_code in [405, 501]:
                        continue

                    # TRACE/CONNECT qui répondent 2xx/3xx : très suspect
                    if method in ["TRACE", "CONNECT"] and 200 <= resp.status_code < 400:
                        if method not in allowed_dangerous:
                            allowed_dangerous.append(method)
                        continue

                    # PUT/DELETE/PATCH qui ne sont pas clairement bloqués
                    if resp.status_code not in [403, 401]:
                        if method not in allowed_dangerous:
                            allowed_dangerous.append(method)

                except Exception:
                    continue

        except Exception:
            pass

        if allowed_dangerous:
            self.add_finding(
                title="Dangerous HTTP Methods Allowed",
                description="Server appears to allow potentially dangerous HTTP methods",
                severity="MEDIUM",
                evidence=f"Allowed/suspected methods: {', '.join(sorted(set(allowed_dangerous)))}",
                remediation="Disable unnecessary HTTP methods. Only allow the methods required by the application."
            )
        else:
            self.add_passed(
                title="HTTP Methods Restricted",
                description="Dangerous HTTP methods appear to be restricted"
            )

    def _test_idor_patterns(self):
        """Test for Insecure Direct Object Reference patterns."""
        try:
            response = self.get(self.target_url)
            body = response.text or ""

            for pattern in self.IDOR_PATTERNS:
                matches = re.findall(pattern, body)

                # Réduire le bruit : exiger au moins 2 IDs (ou un ID + pattern API sensible)
                if matches:
                    unique = list(dict.fromkeys(matches))  # conserve l'ordre, unique
                    if len(unique) >= 2 or "/api/" in pattern:
                        self.add_finding(
                            title="Potential IDOR Pattern Detected",
                            description="Found potentially sequential numeric IDs in response content (indicator, not proof)",
                            severity="MEDIUM",
                            evidence=f"Pattern: {pattern} | Example IDs: {unique[:5]}",
                            remediation="Use non-sequential identifiers (UUIDs) and enforce authorization checks on every object access."
                        )
                        return

            self.add_passed(
                title="No Obvious IDOR Patterns",
                description="No clear sequential ID patterns detected in responses"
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
                url = self.build_url(file_path)
                response = self.get(url)

                if response.status_code == 200:
                    # Filtrer les faux positifs (login/soft404 + signature attendue)
                    if self._is_probably_sensitive_content(file_path, response.text):
                        exposed_files.append(f"{file_path} (200)")

            except Exception:
                continue

        if exposed_files:
            self.add_finding(
                title="Version Control / Config Files Exposed",
                description="Source control or configuration files appear to be publicly accessible",
                severity="HIGH",
                evidence="\n".join(exposed_files[:10]),
                remediation="Block access to VCS directories and internal configuration files at the web server level."
            )
        else:
            self.add_passed(
                title="VCS/Config Files Protected",
                description="Version control and config files do not appear to be accessible"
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
                response = self.get(self.target_url, headers={"Origin": origin})

                acao = (response.headers.get("Access-Control-Allow-Origin", "") or "").strip()
                acac = (response.headers.get("Access-Control-Allow-Credentials", "") or "").strip().lower()

                # Combo très mauvais
                if acao == "*" and acac == "true":
                    cors_issues.append("ACAO='*' with ACAC='true' (dangerous combination)")
                    continue

                if acao == "*":
                    cors_issues.append("Wildcard ACAO: '*'")
                elif acao == origin or acao == "null":
                    if acac == "true":
                        cors_issues.append(f"Reflected origin with credentials: {origin}")
                    else:
                        cors_issues.append(f"Reflected origin: {origin}")

            except Exception:
                continue

        if cors_issues:
            self.add_finding(
                title="CORS Misconfiguration",
                description="Cross-Origin Resource Sharing appears misconfigured",
                severity="MEDIUM",
                evidence="\n".join(sorted(set(cors_issues))),
                remediation="Implement strict allowlist-based origin validation. Avoid ACAO='*' especially with credentials."
            )
        else:
            self.add_passed(
                title="CORS Properly Configured",
                description="No obvious CORS misconfigurations detected"
            )

    def _test_robots_sitemap(self):
        """Check robots.txt and sitemap for sensitive paths."""
        sensitive_in_robots = []

        try:
            response = self.get(self.build_url("/robots.txt"))
            if response.status_code == 200:
                lines = (response.text or "").lower().splitlines()
                for line in lines:
                    if 'disallow:' in line:
                        path = line.split('disallow:', 1)[1].strip()
                        if any(kw in path for kw in ['admin', 'config', 'backup', 'private', 'secret', 'api']):
                            sensitive_in_robots.append(f"robots.txt disallow: {path}")
        except Exception:
            pass

        try:
            response = self.get(self.build_url("/sitemap.xml"))
            if response.status_code == 200:
                txt = (response.text or "").lower()
                if 'admin' in txt or 'private' in txt or 'secret' in txt:
                    sensitive_in_robots.append("sitemap.xml appears to contain sensitive paths (admin/private/secret)")
        except Exception:
            pass

        if sensitive_in_robots:
            self.add_finding(
                title="Sensitive Paths in robots.txt/sitemap",
                description="robots.txt or sitemap.xml may reveal sensitive paths",
                severity="LOW",
                evidence="\n".join(sensitive_in_robots[:10]),
                remediation="Avoid listing sensitive paths in robots.txt/sitemap. Rely on proper authentication/authorization."
            )
        else:
            self.add_passed(
                title="robots.txt/sitemap Clean",
                description="No sensitive paths detected in robots.txt or sitemap.xml"
            )
