#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Report Generator for OWASP Top 10 2025 Scanner
Generates HTML, JSON, and TXT reports from scan results.
"""

import json
from datetime import datetime
from pathlib import Path
from jinja2 import Template


class ReportGenerator:
    """Generate security scan reports in various formats."""
    
    def __init__(self, target_url: str, results: dict, start_time: datetime, end_time: datetime):
        self.target_url = target_url
        self.results = results
        self.start_time = start_time
        self.end_time = end_time
        self.duration = (end_time - start_time).total_seconds()
        
    def _calculate_stats(self) -> dict:
        """Calculate summary statistics."""
        total_findings = 0
        total_passed = 0
        total_score = 0
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        
        for result in self.results.values():
            total_findings += len(result.get("findings", []))
            total_passed += len(result.get("passed", []))
            total_score += result.get("score", 0)
            
            for finding in result.get("findings", []):
                severity = finding.get("severity", "MEDIUM")
                if severity in severity_counts:
                    severity_counts[severity] += 1
        
        avg_score = total_score // len(self.results) if self.results else 0
        
        return {
            "total_findings": total_findings,
            "total_passed": total_passed,
            "avg_score": avg_score,
            "severity_counts": severity_counts,
            "risk_level": self._calculate_risk_level(severity_counts, avg_score)
        }
    
    def _calculate_risk_level(self, severity_counts: dict, avg_score: int) -> str:
        """Calculate overall risk level."""
        if severity_counts["CRITICAL"] > 0 or avg_score < 30:
            return "CRITICAL"
        elif severity_counts["HIGH"] > 2 or avg_score < 50:
            return "HIGH"
        elif severity_counts["MEDIUM"] > 3 or avg_score < 70:
            return "MEDIUM"
        elif severity_counts["LOW"] > 0 or avg_score < 90:
            return "LOW"
        else:
            return "SECURE"
    
    def generate_html(self, output_path: str):
        """Generate HTML report."""
        stats = self._calculate_stats()
        
        html_template = Template('''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OWASP Top 10 2025 Security Report</title>
    <style>
        :root {
            --bg-primary: #0d1117;
            --bg-secondary: #161b22;
            --bg-tertiary: #21262d;
            --text-primary: #f0f6fc;
            --text-secondary: #8b949e;
            --border-color: #30363d;
            --accent-green: #3fb950;
            --accent-yellow: #d29922;
            --accent-orange: #db6d28;
            --accent-red: #f85149;
            --accent-blue: #58a6ff;
            --accent-purple: #a371f7;
        }
        
        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 2rem;
        }
        
        .container {
            max-width: 1400px;
            margin: 0 auto;
        }
        
        header {
            text-align: center;
            padding: 2rem 0 3rem;
            border-bottom: 1px solid var(--border-color);
            margin-bottom: 2rem;
        }
        
        h1 {
            font-size: 2.5rem;
            background: linear-gradient(135deg, var(--accent-blue), var(--accent-purple));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            margin-bottom: 0.5rem;
        }
        
        .subtitle {
            color: var(--text-secondary);
            font-size: 1.1rem;
        }
        
        .meta-info {
            display: flex;
            justify-content: center;
            gap: 2rem;
            margin-top: 1.5rem;
            flex-wrap: wrap;
        }
        
        .meta-item {
            background: var(--bg-secondary);
            padding: 0.75rem 1.5rem;
            border-radius: 8px;
            border: 1px solid var(--border-color);
        }
        
        .meta-label {
            color: var(--text-secondary);
            font-size: 0.85rem;
        }
        
        .meta-value {
            font-weight: 600;
            color: var(--accent-blue);
        }
        
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        
        .summary-card {
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.5rem;
            text-align: center;
        }
        
        .summary-card h3 {
            color: var(--text-secondary);
            font-size: 0.9rem;
            margin-bottom: 0.5rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        
        .summary-value {
            font-size: 2.5rem;
            font-weight: 700;
        }
        
        .score-critical { color: var(--accent-red); }
        .score-high { color: var(--accent-orange); }
        .score-medium { color: var(--accent-yellow); }
        .score-low { color: var(--accent-green); }
        .score-secure { color: var(--accent-green); }
        
        .risk-badge {
            display: inline-block;
            padding: 0.5rem 1rem;
            border-radius: 20px;
            font-weight: 600;
            font-size: 0.9rem;
        }
        
        .risk-CRITICAL { background: var(--accent-red); color: white; }
        .risk-HIGH { background: var(--accent-orange); color: white; }
        .risk-MEDIUM { background: var(--accent-yellow); color: black; }
        .risk-LOW { background: var(--accent-green); color: white; }
        .risk-SECURE { background: var(--accent-green); color: white; }
        
        .category-section {
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            margin-bottom: 1.5rem;
            overflow: hidden;
        }
        
        .category-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1rem 1.5rem;
            background: var(--bg-tertiary);
            border-bottom: 1px solid var(--border-color);
            cursor: pointer;
        }
        
        .category-header:hover {
            background: #282e36;
        }
        
        .category-title {
            display: flex;
            align-items: center;
            gap: 1rem;
        }
        
        .category-id {
            background: var(--accent-purple);
            color: white;
            padding: 0.25rem 0.75rem;
            border-radius: 4px;
            font-weight: 600;
            font-size: 0.85rem;
        }
        
        .category-name {
            font-weight: 600;
        }
        
        .category-stats {
            display: flex;
            gap: 1.5rem;
            align-items: center;
        }
        
        .stat-badge {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.85rem;
            font-weight: 500;
        }
        
        .findings-badge {
            background: rgba(248, 81, 73, 0.2);
            color: var(--accent-red);
        }
        
        .passed-badge {
            background: rgba(63, 185, 80, 0.2);
            color: var(--accent-green);
        }
        
        .category-content {
            padding: 1.5rem;
        }
        
        .finding {
            background: var(--bg-tertiary);
            border-left: 4px solid var(--accent-red);
            border-radius: 0 8px 8px 0;
            padding: 1rem;
            margin-bottom: 1rem;
        }
        
        .finding.severity-HIGH { border-left-color: var(--accent-orange); }
        .finding.severity-MEDIUM { border-left-color: var(--accent-yellow); }
        .finding.severity-LOW { border-left-color: var(--accent-green); }
        
        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 0.75rem;
        }
        
        .finding-title {
            font-weight: 600;
            color: var(--text-primary);
        }
        
        .severity-tag {
            padding: 0.2rem 0.6rem;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 600;
        }
        
        .severity-CRITICAL { background: var(--accent-red); color: white; }
        .severity-HIGH { background: var(--accent-orange); color: white; }
        .severity-MEDIUM { background: var(--accent-yellow); color: black; }
        .severity-LOW { background: var(--accent-green); color: white; }
        
        .finding-description {
            color: var(--text-secondary);
            margin-bottom: 0.75rem;
        }
        
        .finding-evidence {
            background: var(--bg-primary);
            padding: 0.75rem;
            border-radius: 6px;
            font-family: monospace;
            font-size: 0.85rem;
            color: var(--accent-yellow);
            margin-bottom: 0.75rem;
            white-space: pre-wrap;
            overflow-x: auto;
        }
        
        .finding-remediation {
            padding: 0.75rem;
            background: rgba(63, 185, 80, 0.1);
            border-radius: 6px;
            border-left: 3px solid var(--accent-green);
        }
        
        .remediation-label {
            color: var(--accent-green);
            font-weight: 600;
            font-size: 0.85rem;
            margin-bottom: 0.25rem;
        }
        
        .passed-item {
            display: flex;
            align-items: center;
            gap: 0.75rem;
            padding: 0.75rem;
            background: rgba(63, 185, 80, 0.1);
            border-radius: 6px;
            margin-bottom: 0.5rem;
        }
        
        .passed-icon {
            color: var(--accent-green);
            font-size: 1.2rem;
        }
        
        .passed-text {
            color: var(--text-primary);
        }
        
        footer {
            text-align: center;
            padding: 2rem 0;
            border-top: 1px solid var(--border-color);
            margin-top: 2rem;
            color: var(--text-secondary);
        }
        
        .expand-icon {
            transition: transform 0.3s ease;
        }
        
        .collapsed .expand-icon {
            transform: rotate(-90deg);
        }
        
        @media (max-width: 768px) {
            body { padding: 1rem; }
            h1 { font-size: 1.8rem; }
            .meta-info { flex-direction: column; gap: 0.75rem; }
            .category-header { flex-direction: column; align-items: flex-start; gap: 1rem; }
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔒 OWASP Top 10 2025 Security Report</h1>
            <p class="subtitle">Comprehensive vulnerability assessment results</p>
            <div class="meta-info">
                <div class="meta-item">
                    <div class="meta-label">Target</div>
                    <div class="meta-value">{{ target_url }}</div>
                </div>
                <div class="meta-item">
                    <div class="meta-label">Scan Date</div>
                    <div class="meta-value">{{ scan_date }}</div>
                </div>
                <div class="meta-item">
                    <div class="meta-label">Duration</div>
                    <div class="meta-value">{{ duration }}s</div>
                </div>
            </div>
        </header>
        
        <div class="summary-grid">
            <div class="summary-card">
                <h3>Risk Level</h3>
                <span class="risk-badge risk-{{ stats.risk_level }}">{{ stats.risk_level }}</span>
            </div>
            <div class="summary-card">
                <h3>Security Score</h3>
                <div class="summary-value {% if stats.avg_score >= 80 %}score-secure{% elif stats.avg_score >= 50 %}score-medium{% else %}score-critical{% endif %}">
                    {{ stats.avg_score }}/100
                </div>
            </div>
            <div class="summary-card">
                <h3>Vulnerabilities</h3>
                <div class="summary-value score-{% if stats.total_findings == 0 %}secure{% elif stats.total_findings < 5 %}medium{% else %}critical{% endif %}">
                    {{ stats.total_findings }}
                </div>
            </div>
            <div class="summary-card">
                <h3>Tests Passed</h3>
                <div class="summary-value score-secure">{{ stats.total_passed }}</div>
            </div>
            <div class="summary-card">
                <h3>Critical</h3>
                <div class="summary-value score-critical">{{ stats.severity_counts.CRITICAL }}</div>
            </div>
            <div class="summary-card">
                <h3>High</h3>
                <div class="summary-value score-high">{{ stats.severity_counts.HIGH }}</div>
            </div>
        </div>
        
        <h2 style="margin-bottom: 1.5rem; color: var(--text-primary);">📋 Detailed Results</h2>
        
        {% for test_id, result in results.items() %}
        <div class="category-section">
            <div class="category-header" onclick="toggleCategory('{{ test_id }}')">
                <div class="category-title">
                    <span class="category-id">{{ test_id }}</span>
                    <span class="category-name">{{ result.name }}</span>
                </div>
                <div class="category-stats">
                    {% if result.findings %}
                    <span class="stat-badge findings-badge">⚠️ {{ result.findings|length }} findings</span>
                    {% endif %}
                    {% if result.passed %}
                    <span class="stat-badge passed-badge">✓ {{ result.passed|length }} passed</span>
                    {% endif %}
                    <span class="expand-icon">▼</span>
                </div>
            </div>
            <div class="category-content" id="content-{{ test_id }}">
                {% if result.findings %}
                <h4 style="color: var(--accent-red); margin-bottom: 1rem;">⚠️ Vulnerabilities Found</h4>
                {% for finding in result.findings %}
                <div class="finding severity-{{ finding.severity }}">
                    <div class="finding-header">
                        <span class="finding-title">{{ finding.title }}</span>
                        <span class="severity-tag severity-{{ finding.severity }}">{{ finding.severity }}</span>
                    </div>
                    <p class="finding-description">{{ finding.description }}</p>
                    {% if finding.evidence %}
                    <div class="finding-evidence">{{ finding.evidence }}</div>
                    {% endif %}
                    {% if finding.remediation %}
                    <div class="finding-remediation">
                        <div class="remediation-label">💡 Remediation</div>
                        <div>{{ finding.remediation }}</div>
                    </div>
                    {% endif %}
                </div>
                {% endfor %}
                {% endif %}
                
                {% if result.passed %}
                <h4 style="color: var(--accent-green); margin: 1.5rem 0 1rem;">✓ Passed Checks</h4>
                {% for check in result.passed %}
                <div class="passed-item">
                    <span class="passed-icon">✓</span>
                    <span class="passed-text"><strong>{{ check.title }}</strong>: {{ check.description }}</span>
                </div>
                {% endfor %}
                {% endif %}
            </div>
        </div>
        {% endfor %}
        
        <footer>
            <p>Generated by OWASP Top 10 2025 Scanner</p>
            <p style="margin-top: 0.5rem; font-size: 0.85rem;">
                Report generated on {{ generation_time }}
            </p>
        </footer>
    </div>
    
    <script>
        function toggleCategory(id) {
            const content = document.getElementById('content-' + id);
            const header = content.previousElementSibling;
            
            if (content.style.display === 'none') {
                content.style.display = 'block';
                header.classList.remove('collapsed');
            } else {
                content.style.display = 'none';
                header.classList.add('collapsed');
            }
        }
    </script>
</body>
</html>
        ''')
        
        html_content = html_template.render(
            target_url=self.target_url,
            scan_date=self.start_time.strftime('%Y-%m-%d %H:%M:%S'),
            duration=f"{self.duration:.2f}",
            stats=stats,
            results=self.results,
            generation_time=datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        )
        
        Path(output_path).write_text(html_content, encoding='utf-8')
    
    def generate_json(self, output_path: str):
        """Generate JSON report."""
        stats = self._calculate_stats()
        
        report = {
            "meta": {
                "target_url": self.target_url,
                "scan_start": self.start_time.isoformat(),
                "scan_end": self.end_time.isoformat(),
                "duration_seconds": self.duration,
                "scanner_version": "1.0.0",
                "generated_at": datetime.now().isoformat()
            },
            "summary": {
                "risk_level": stats["risk_level"],
                "security_score": stats["avg_score"],
                "total_findings": stats["total_findings"],
                "total_passed": stats["total_passed"],
                "severity_breakdown": stats["severity_counts"]
            },
            "results": {}
        }
        
        for test_id, result in self.results.items():
            report["results"][test_id] = {
                "name": result["name"],
                "severity": result["severity"],
                "score": result["score"],
                "status": result["status"],
                "findings": result["findings"],
                "passed": result["passed"]
            }
        
        Path(output_path).write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding='utf-8'
        )
    
    def generate_txt(self, output_path: str):
        """Generate plain text report."""
        stats = self._calculate_stats()
        
        lines = [
            "=" * 80,
            "OWASP TOP 10 2025 - SECURITY SCAN REPORT".center(80),
            "=" * 80,
            "",
            f"Target URL: {self.target_url}",
            f"Scan Start: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"Scan End: {self.end_time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"Duration: {self.duration:.2f} seconds",
            "",
            "-" * 80,
            "SUMMARY".center(80),
            "-" * 80,
            "",
            f"Risk Level: {stats['risk_level']}",
            f"Security Score: {stats['avg_score']}/100",
            f"Total Findings: {stats['total_findings']}",
            f"Tests Passed: {stats['total_passed']}",
            "",
            "Severity Breakdown:",
            f"  - Critical: {stats['severity_counts']['CRITICAL']}",
            f"  - High: {stats['severity_counts']['HIGH']}",
            f"  - Medium: {stats['severity_counts']['MEDIUM']}",
            f"  - Low: {stats['severity_counts']['LOW']}",
            "",
            "=" * 80,
            "DETAILED RESULTS".center(80),
            "=" * 80,
            ""
        ]
        
        for test_id, result in self.results.items():
            lines.extend([
                "-" * 80,
                f"{test_id}: {result['name']}",
                f"Score: {result['score']}/100 | Status: {result['status']}",
                "-" * 80,
                ""
            ])
            
            if result["findings"]:
                lines.append("VULNERABILITIES:")
                for finding in result["findings"]:
                    lines.extend([
                        f"  [{finding['severity']}] {finding['title']}",
                        f"    Description: {finding['description']}",
                    ])
                    if finding.get("evidence"):
                        lines.append(f"    Evidence: {finding['evidence'][:100]}...")
                    if finding.get("remediation"):
                        lines.append(f"    Remediation: {finding['remediation']}")
                    lines.append("")
            
            if result["passed"]:
                lines.append("PASSED CHECKS:")
                for check in result["passed"]:
                    lines.append(f"  [✓] {check['title']}: {check['description']}")
                lines.append("")
        
        lines.extend([
            "=" * 80,
            f"Report generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "=" * 80
        ])
        
        Path(output_path).write_text("\n".join(lines), encoding='utf-8')

