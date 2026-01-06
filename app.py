#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OWASP Top 10 2025 Security Scanner - Streamlit Interface
A beautiful and modern web interface for security scanning.
"""

import streamlit as st
import time
import json
from datetime import datetime
from io import StringIO
import base64

# Import scanner modules
from tests.a01_broken_access_control import BrokenAccessControlTest
from tests.a02_security_misconfiguration import SecurityMisconfigurationTest
from tests.a03_supply_chain import SupplyChainTest
from tests.a04_cryptographic_failures import CryptographicFailuresTest
from tests.a05_injection import InjectionTest
from tests.a06_insecure_design import InsecureDesignTest
from tests.a07_authentication_failures import AuthenticationFailuresTest
from tests.a08_integrity_failures import IntegrityFailuresTest
from tests.a09_logging_failures import LoggingFailuresTest
from tests.a10_exceptional_conditions import ExceptionalConditionsTest
from report_generator import ReportGenerator

# Page configuration
st.set_page_config(
    page_title="OWASP Scanner 2025",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for dark theme and modern styling
st.markdown("""
<style>
    /* Import Google Fonts */
    @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
    
    /* Root variables */
    :root {
        --bg-primary: #0a0a0f;
        --bg-secondary: #12121a;
        --bg-card: #1a1a24;
        --accent-purple: #8b5cf6;
        --accent-blue: #3b82f6;
        --accent-cyan: #06b6d4;
        --accent-green: #10b981;
        --accent-yellow: #f59e0b;
        --accent-orange: #f97316;
        --accent-red: #ef4444;
        --text-primary: #f1f5f9;
        --text-secondary: #94a3b8;
        --border-color: #2d2d3a;
    }
    
    /* Main container */
    .main .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
        max-width: 1400px;
    }
    
    /* Stacked sidebar */
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #12121a 0%, #0a0a0f 100%);
    }
    
    [data-testid="stSidebar"] > div:first-child {
        padding-top: 2rem;
    }
    
    /* Headers */
    h1, h2, h3 {
        font-family: 'Space Grotesk', sans-serif !important;
    }
    
    /* Custom title styling */
    .main-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 3rem;
        font-weight: 700;
        background: linear-gradient(135deg, #8b5cf6, #3b82f6, #06b6d4);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
        text-align: center;
        margin-bottom: 0.5rem;
    }
    
    .subtitle {
        text-align: center;
        color: #94a3b8;
        font-size: 1.1rem;
        margin-bottom: 2rem;
    }
    
    /* Metric cards */
    .metric-card {
        background: linear-gradient(135deg, #1a1a24 0%, #12121a 100%);
        border: 1px solid #2d2d3a;
        border-radius: 16px;
        padding: 1.5rem;
        text-align: center;
        transition: all 0.3s ease;
    }
    
    .metric-card:hover {
        border-color: #8b5cf6;
        box-shadow: 0 0 20px rgba(139, 92, 246, 0.2);
    }
    
    .metric-value {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 2.5rem;
        font-weight: 700;
    }
    
    .metric-label {
        color: #94a3b8;
        font-size: 0.9rem;
        text-transform: uppercase;
        letter-spacing: 1px;
        margin-top: 0.5rem;
    }
    
    /* Risk badge */
    .risk-badge {
        display: inline-block;
        padding: 0.5rem 1.5rem;
        border-radius: 30px;
        font-weight: 600;
        font-size: 1rem;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    
    .risk-CRITICAL { background: linear-gradient(135deg, #ef4444, #dc2626); color: white; }
    .risk-HIGH { background: linear-gradient(135deg, #f97316, #ea580c); color: white; }
    .risk-MEDIUM { background: linear-gradient(135deg, #f59e0b, #d97706); color: black; }
    .risk-LOW { background: linear-gradient(135deg, #10b981, #059669); color: white; }
    .risk-SECURE { background: linear-gradient(135deg, #10b981, #06b6d4); color: white; }
    
    /* Finding cards */
    .finding-card {
        background: #1a1a24;
        border-left: 4px solid #ef4444;
        border-radius: 0 12px 12px 0;
        padding: 1.25rem;
        margin-bottom: 1rem;
    }
    
    .finding-card.HIGH { border-left-color: #f97316; }
    .finding-card.MEDIUM { border-left-color: #f59e0b; }
    .finding-card.LOW { border-left-color: #10b981; }
    
    .finding-title {
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 600;
        font-size: 1.1rem;
        color: #f1f5f9;
        margin-bottom: 0.5rem;
    }
    
    .finding-desc {
        color: #94a3b8;
        font-size: 0.95rem;
        margin-bottom: 0.75rem;
    }
    
    .finding-evidence {
        background: #0a0a0f;
        padding: 0.75rem;
        border-radius: 8px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85rem;
        color: #f59e0b;
        margin-bottom: 0.75rem;
        overflow-x: auto;
    }
    
    .remediation-box {
        background: rgba(16, 185, 129, 0.1);
        border-left: 3px solid #10b981;
        padding: 0.75rem;
        border-radius: 0 8px 8px 0;
    }
    
    .remediation-label {
        color: #10b981;
        font-weight: 600;
        font-size: 0.85rem;
        margin-bottom: 0.25rem;
    }
    
    /* Passed item */
    .passed-item {
        display: flex;
        align-items: center;
        gap: 0.75rem;
        padding: 0.75rem;
        background: rgba(16, 185, 129, 0.1);
        border-radius: 8px;
        margin-bottom: 0.5rem;
    }
    
    .passed-icon {
        color: #10b981;
        font-size: 1.2rem;
    }
    
    /* Category header */
    .category-header {
        background: linear-gradient(135deg, #1a1a24 0%, #12121a 100%);
        border: 1px solid #2d2d3a;
        border-radius: 12px;
        padding: 1rem 1.5rem;
        margin-bottom: 1rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    
    .category-id {
        background: linear-gradient(135deg, #8b5cf6, #6d28d9);
        color: white;
        padding: 0.25rem 0.75rem;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.85rem;
        margin-right: 1rem;
    }
    
    .category-name {
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 600;
        font-size: 1.1rem;
    }
    
    /* Severity tags */
    .severity-tag {
        padding: 0.2rem 0.6rem;
        border-radius: 4px;
        font-size: 0.75rem;
        font-weight: 600;
    }
    
    .severity-CRITICAL { background: #ef4444; color: white; }
    .severity-HIGH { background: #f97316; color: white; }
    .severity-MEDIUM { background: #f59e0b; color: black; }
    .severity-LOW { background: #10b981; color: white; }
    
    /* Progress styling */
    .stProgress > div > div > div > div {
        background: linear-gradient(90deg, #8b5cf6, #3b82f6, #06b6d4);
    }
    
    /* Button styling */
    .stButton > button {
        background: linear-gradient(135deg, #8b5cf6, #6d28d9);
        color: white;
        border: none;
        padding: 0.75rem 2rem;
        font-weight: 600;
        border-radius: 8px;
        transition: all 0.3s ease;
    }
    
    .stButton > button:hover {
        background: linear-gradient(135deg, #a78bfa, #8b5cf6);
        box-shadow: 0 0 20px rgba(139, 92, 246, 0.4);
    }
    
    /* Input styling */
    .stTextInput > div > div > input {
        background: #1a1a24;
        border: 1px solid #2d2d3a;
        border-radius: 8px;
        color: #f1f5f9;
    }
    
    .stTextInput > div > div > input:focus {
        border-color: #8b5cf6;
        box-shadow: 0 0 0 2px rgba(139, 92, 246, 0.2);
    }
    
    /* Selectbox */
    .stSelectbox > div > div {
        background: #1a1a24;
        border-color: #2d2d3a;
    }
    
    /* Expander */
    .streamlit-expanderHeader {
        background: #1a1a24;
        border-radius: 8px;
    }
    
    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    
    .stTabs [data-baseweb="tab"] {
        background: #1a1a24;
        border-radius: 8px;
        padding: 0.5rem 1rem;
    }
    
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, #8b5cf6, #6d28d9);
    }
    
    /* Animations */
    @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.5; }
    }
    
    .scanning {
        animation: pulse 2s ease-in-out infinite;
    }
    
    /* Score circle */
    .score-circle {
        width: 150px;
        height: 150px;
        border-radius: 50%;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        margin: 0 auto;
        position: relative;
    }
    
    .score-circle::before {
        content: '';
        position: absolute;
        inset: 0;
        border-radius: 50%;
        padding: 4px;
        background: linear-gradient(135deg, #8b5cf6, #3b82f6, #06b6d4);
        -webkit-mask: linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0);
        -webkit-mask-composite: xor;
        mask-composite: exclude;
    }
    
    .score-value {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 2.5rem;
        font-weight: 700;
        color: #f1f5f9;
    }
    
    .score-label {
        color: #94a3b8;
        font-size: 0.85rem;
    }
    
    /* Hide Streamlit branding */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {visibility: hidden;}
</style>
""", unsafe_allow_html=True)

# OWASP Categories
OWASP_CATEGORIES = {
    "A01": {"name": "Broken Access Control", "class": BrokenAccessControlTest, "severity": "CRITICAL", "icon": "🔓"},
    "A02": {"name": "Security Misconfiguration", "class": SecurityMisconfigurationTest, "severity": "HIGH", "icon": "⚙️"},
    "A03": {"name": "Software Supply Chain Failures", "class": SupplyChainTest, "severity": "HIGH", "icon": "📦"},
    "A04": {"name": "Cryptographic Failures", "class": CryptographicFailuresTest, "severity": "CRITICAL", "icon": "🔐"},
    "A05": {"name": "Injection", "class": InjectionTest, "severity": "CRITICAL", "icon": "💉"},
    "A06": {"name": "Insecure Design", "class": InsecureDesignTest, "severity": "HIGH", "icon": "📐"},
    "A07": {"name": "Authentication Failures", "class": AuthenticationFailuresTest, "severity": "CRITICAL", "icon": "🔑"},
    "A08": {"name": "Software or Data Integrity Failures", "class": IntegrityFailuresTest, "severity": "HIGH", "icon": "✅"},
    "A09": {"name": "Security Logging and Alerting Failures", "class": LoggingFailuresTest, "severity": "MEDIUM", "icon": "📝"},
    "A10": {"name": "Mishandling of Exceptional Conditions", "class": ExceptionalConditionsTest, "severity": "MEDIUM", "icon": "⚠️"},
}


def normalize_url(url: str) -> str:
    """Normalize URL with proper scheme."""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    return url.rstrip('/')


def get_risk_level(severity_counts: dict, avg_score: int) -> str:
    """Calculate overall risk level."""
    if severity_counts.get("CRITICAL", 0) > 0 or avg_score < 30:
        return "CRITICAL"
    elif severity_counts.get("HIGH", 0) > 2 or avg_score < 50:
        return "HIGH"
    elif severity_counts.get("MEDIUM", 0) > 3 or avg_score < 70:
        return "MEDIUM"
    elif severity_counts.get("LOW", 0) > 0 or avg_score < 90:
        return "LOW"
    else:
        return "SECURE"


def run_scan(target_url: str, selected_tests: list, options: dict, progress_callback):
    """Run security scan with progress updates."""
    results = {}
    start_time = datetime.now()
    
    for i, test_id in enumerate(selected_tests):
        if test_id not in OWASP_CATEGORIES:
            continue
        
        category = OWASP_CATEGORIES[test_id]
        progress_callback(i / len(selected_tests), f"Testing {test_id}: {category['name']}...")
        
        try:
            test_instance = category["class"](target_url, options)
            result = test_instance.run()
            results[test_id] = {
                "name": category["name"],
                "severity": category["severity"],
                "icon": category["icon"],
                "findings": result.get("findings", []),
                "passed": result.get("passed", []),
                "status": result.get("status", "completed"),
                "score": result.get("score", 0),
            }
        except Exception as e:
            results[test_id] = {
                "name": category["name"],
                "severity": category["severity"],
                "icon": category["icon"],
                "findings": [],
                "passed": [],
                "status": "error",
                "score": 0,
                "error": str(e)
            }
    
    progress_callback(1.0, "Scan complete!")
    end_time = datetime.now()
    
    return results, start_time, end_time


def render_finding(finding: dict):
    """Render a single finding card."""
    severity = finding.get("severity", "MEDIUM")
    st.markdown(f"""
    <div class="finding-card {severity}">
        <div style="display: flex; justify-content: space-between; align-items: center;">
            <div class="finding-title">{finding['title']}</div>
            <span class="severity-tag severity-{severity}">{severity}</span>
        </div>
        <div class="finding-desc">{finding['description']}</div>
        {f'<div class="finding-evidence">{finding["evidence"][:500]}...</div>' if finding.get('evidence') and len(finding.get('evidence', '')) > 500 else f'<div class="finding-evidence">{finding.get("evidence", "")}</div>' if finding.get('evidence') else ''}
        {f'''<div class="remediation-box">
            <div class="remediation-label">💡 Remediation</div>
            <div style="color: #94a3b8;">{finding['remediation']}</div>
        </div>''' if finding.get('remediation') else ''}
    </div>
    """, unsafe_allow_html=True)


def render_passed(check: dict):
    """Render a passed check."""
    st.markdown(f"""
    <div class="passed-item">
        <span class="passed-icon">✓</span>
        <span style="color: #f1f5f9;"><strong>{check['title']}</strong>: {check['description']}</span>
    </div>
    """, unsafe_allow_html=True)


def generate_html_download(results, target_url, start_time, end_time):
    """Generate HTML report for download."""
    report_gen = ReportGenerator(target_url, results, start_time, end_time)
    
    # Create in-memory file
    import tempfile
    import os
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as f:
        report_gen.generate_html(f.name)
        f.seek(0)
        with open(f.name, 'r') as rf:
            html_content = rf.read()
        os.unlink(f.name)
    
    return html_content


def generate_json_download(results, target_url, start_time, end_time):
    """Generate JSON report for download."""
    report_gen = ReportGenerator(target_url, results, start_time, end_time)
    
    import tempfile
    import os
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        report_gen.generate_json(f.name)
        with open(f.name, 'r') as rf:
            json_content = rf.read()
        os.unlink(f.name)
    
    return json_content


# Main app
def main():
    # Sidebar
    with st.sidebar:
        st.markdown("""
        <div style="text-align: center; margin-bottom: 2rem;">
            <div style="font-size: 3rem;">🔒</div>
            <div style="font-family: 'Space Grotesk', sans-serif; font-size: 1.5rem; font-weight: 700; 
                        background: linear-gradient(135deg, #8b5cf6, #3b82f6);
                        -webkit-background-clip: text; -webkit-text-fill-color: transparent;">
                OWASP Scanner
            </div>
            <div style="color: #94a3b8; font-size: 0.9rem;">Top 10 2025 Edition</div>
        </div>
        """, unsafe_allow_html=True)
        
        st.markdown("---")
        
        # Target URL
        st.markdown("### 🎯 Target")
        target_url = st.text_input(
            "URL to scan",
            placeholder="https://example.com",
            help="Enter the target URL to scan"
        )
        
        st.markdown("---")
        
        # Test selection
        st.markdown("### 📋 Tests to Run")
        
        select_all = st.checkbox("Select All", value=True)
        
        selected_tests = []
        if select_all:
            selected_tests = list(OWASP_CATEGORIES.keys())
        else:
            for test_id, info in OWASP_CATEGORIES.items():
                if st.checkbox(f"{info['icon']} {test_id}: {info['name']}", value=False, key=test_id):
                    selected_tests.append(test_id)
        
        st.markdown("---")
        
        # Advanced options
        with st.expander("⚙️ Advanced Options"):
            timeout = st.slider("Request Timeout (s)", 5, 60, 10)
            verify_ssl = st.checkbox("Verify SSL", value=False)
            user_agent = st.text_input("User-Agent", value="OWASP-Scanner/1.0")
            
            st.markdown("**Custom Headers**")
            custom_headers = st.text_area(
                "Headers (one per line: Header:Value)",
                placeholder="Authorization:Bearer token\nX-Custom:value",
                height=80
            )
            
            st.markdown("**Cookies**")
            custom_cookies = st.text_input(
                "Cookies",
                placeholder="session=abc123;user=test"
            )
        
        st.markdown("---")
        
        # Scan button
        scan_button = st.button("🚀 Start Scan", use_container_width=True, type="primary")
    
    # Main content
    st.markdown('<h1 class="main-title">🔒 OWASP Top 10 2025 Scanner</h1>', unsafe_allow_html=True)
    st.markdown('<p class="subtitle">Comprehensive web application security assessment</p>', unsafe_allow_html=True)
    
    # Initialize session state
    if 'scan_results' not in st.session_state:
        st.session_state.scan_results = None
    if 'scan_target' not in st.session_state:
        st.session_state.scan_target = None
    if 'scan_times' not in st.session_state:
        st.session_state.scan_times = None
    
    # Run scan if button clicked
    if scan_button:
        if not target_url:
            st.error("❌ Please enter a target URL")
        elif not selected_tests:
            st.error("❌ Please select at least one test category")
        else:
            normalized_url = normalize_url(target_url)
            
            # Parse options
            options = {
                "timeout": timeout,
                "verify_ssl": verify_ssl,
                "user_agent": user_agent,
                "headers": {},
                "cookies": {}
            }
            
            # Parse custom headers
            if custom_headers:
                for line in custom_headers.strip().split('\n'):
                    if ':' in line:
                        key, value = line.split(':', 1)
                        options["headers"][key.strip()] = value.strip()
            
            # Parse cookies
            if custom_cookies:
                for cookie in custom_cookies.split(';'):
                    if '=' in cookie:
                        key, value = cookie.split('=', 1)
                        options["cookies"][key.strip()] = value.strip()
            
            # Create progress container
            progress_container = st.empty()
            status_container = st.empty()
            
            def update_progress(progress, status):
                progress_container.progress(progress)
                status_container.markdown(f"""
                <div style="text-align: center; color: #94a3b8;" class="scanning">
                    🔍 {status}
                </div>
                """, unsafe_allow_html=True)
            
            # Run scan
            with st.spinner("Initializing scan..."):
                results, start_time, end_time = run_scan(
                    normalized_url, 
                    selected_tests, 
                    options,
                    update_progress
                )
            
            # Clear progress
            progress_container.empty()
            status_container.empty()
            
            # Store results
            st.session_state.scan_results = results
            st.session_state.scan_target = normalized_url
            st.session_state.scan_times = (start_time, end_time)
            
            st.success("✅ Scan completed!")
            st.rerun()
    
    # Display results
    if st.session_state.scan_results:
        results = st.session_state.scan_results
        target = st.session_state.scan_target
        start_time, end_time = st.session_state.scan_times
        duration = (end_time - start_time).total_seconds()
        
        # Calculate statistics
        total_findings = sum(len(r.get("findings", [])) for r in results.values())
        total_passed = sum(len(r.get("passed", [])) for r in results.values())
        total_score = sum(r.get("score", 0) for r in results.values())
        avg_score = total_score // len(results) if results else 0
        
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for result in results.values():
            for finding in result.get("findings", []):
                sev = finding.get("severity", "MEDIUM")
                if sev in severity_counts:
                    severity_counts[sev] += 1
        
        risk_level = get_risk_level(severity_counts, avg_score)
        
        # Target info
        st.markdown(f"""
        <div style="text-align: center; margin-bottom: 2rem;">
            <div style="color: #94a3b8; font-size: 0.9rem;">Target</div>
            <div style="font-family: 'JetBrains Mono', monospace; color: #3b82f6; font-size: 1.1rem;">{target}</div>
            <div style="color: #64748b; font-size: 0.85rem; margin-top: 0.5rem;">
                Scanned on {start_time.strftime('%Y-%m-%d %H:%M:%S')} • Duration: {duration:.1f}s
            </div>
        </div>
        """, unsafe_allow_html=True)
        
        # Summary metrics
        col1, col2, col3, col4, col5 = st.columns(5)
        
        with col1:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Risk Level</div>
                <div style="margin-top: 0.5rem;">
                    <span class="risk-badge risk-{risk_level}">{risk_level}</span>
                </div>
            </div>
            """, unsafe_allow_html=True)
        
        with col2:
            score_color = "#10b981" if avg_score >= 80 else "#f59e0b" if avg_score >= 50 else "#ef4444"
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-value" style="color: {score_color};">{avg_score}</div>
                <div class="metric-label">Security Score</div>
            </div>
            """, unsafe_allow_html=True)
        
        with col3:
            finding_color = "#10b981" if total_findings == 0 else "#f59e0b" if total_findings < 5 else "#ef4444"
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-value" style="color: {finding_color};">{total_findings}</div>
                <div class="metric-label">Vulnerabilities</div>
            </div>
            """, unsafe_allow_html=True)
        
        with col4:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-value" style="color: #10b981;">{total_passed}</div>
                <div class="metric-label">Tests Passed</div>
            </div>
            """, unsafe_allow_html=True)
        
        with col5:
            st.markdown(f"""
            <div class="metric-card">
                <div style="display: flex; justify-content: center; gap: 0.5rem; margin-top: 0.5rem;">
                    <span class="severity-tag severity-CRITICAL">{severity_counts['CRITICAL']}</span>
                    <span class="severity-tag severity-HIGH">{severity_counts['HIGH']}</span>
                    <span class="severity-tag severity-MEDIUM">{severity_counts['MEDIUM']}</span>
                    <span class="severity-tag severity-LOW">{severity_counts['LOW']}</span>
                </div>
                <div class="metric-label" style="margin-top: 0.75rem;">By Severity</div>
            </div>
            """, unsafe_allow_html=True)
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Download buttons
        col_dl1, col_dl2, col_dl3 = st.columns([1, 1, 1])
        
        with col_dl1:
            html_report = generate_html_download(results, target, start_time, end_time)
            st.download_button(
                "📄 Download HTML Report",
                html_report,
                file_name=f"owasp_report_{start_time.strftime('%Y%m%d_%H%M%S')}.html",
                mime="text/html",
                use_container_width=True
            )
        
        with col_dl2:
            json_report = generate_json_download(results, target, start_time, end_time)
            st.download_button(
                "📊 Download JSON Report",
                json_report,
                file_name=f"owasp_report_{start_time.strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json",
                use_container_width=True
            )
        
        with col_dl3:
            if st.button("🔄 New Scan", use_container_width=True):
                st.session_state.scan_results = None
                st.session_state.scan_target = None
                st.session_state.scan_times = None
                st.rerun()
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Detailed results with tabs
        st.markdown("### 📋 Detailed Results")
        
        # Create tabs for each category
        tab_labels = [f"{OWASP_CATEGORIES[tid]['icon']} {tid}" for tid in results.keys()]
        tabs = st.tabs(tab_labels)
        
        for tab, (test_id, result) in zip(tabs, results.items()):
            with tab:
                category = OWASP_CATEGORIES[test_id]
                
                # Category header
                findings_count = len(result.get("findings", []))
                passed_count = len(result.get("passed", []))
                
                st.markdown(f"""
                <div class="category-header">
                    <div style="display: flex; align-items: center;">
                        <span class="category-id">{test_id}</span>
                        <span class="category-name">{category['name']}</span>
                    </div>
                    <div style="display: flex; gap: 1rem; align-items: center;">
                        <span style="color: {'#ef4444' if findings_count > 0 else '#94a3b8'};">
                            ⚠️ {findings_count} findings
                        </span>
                        <span style="color: #10b981;">✓ {passed_count} passed</span>
                        <span style="color: {'#10b981' if result['score'] >= 80 else '#f59e0b' if result['score'] >= 50 else '#ef4444'};">
                            Score: {result['score']}/100
                        </span>
                    </div>
                </div>
                """, unsafe_allow_html=True)
                
                if result.get("error"):
                    st.error(f"Error during test: {result['error']}")
                
                # Findings
                if result.get("findings"):
                    st.markdown("#### ⚠️ Vulnerabilities Found")
                    for finding in result["findings"]:
                        render_finding(finding)
                
                # Passed checks
                if result.get("passed"):
                    with st.expander(f"✅ Passed Checks ({passed_count})", expanded=False):
                        for check in result["passed"]:
                            render_passed(check)
    
    else:
        # Welcome screen
        st.markdown("""
        <div style="text-align: center; padding: 3rem 0;">
            <div style="font-size: 4rem; margin-bottom: 1rem;">🛡️</div>
            <h2 style="color: #f1f5f9; margin-bottom: 1rem;">Ready to Scan</h2>
            <p style="color: #94a3b8; max-width: 500px; margin: 0 auto;">
                Enter a target URL in the sidebar and click "Start Scan" to begin
                a comprehensive security assessment based on OWASP Top 10 2025.
            </p>
        </div>
        """, unsafe_allow_html=True)
        
        # Feature cards
        st.markdown("<br>", unsafe_allow_html=True)
        
        cols = st.columns(3)
        features = [
            ("🔍", "Comprehensive Testing", "10 categories covering the most critical web security risks"),
            ("📊", "Detailed Reports", "Export results as HTML or JSON for documentation and CI/CD"),
            ("💡", "Remediation Advice", "Get actionable recommendations for each vulnerability"),
        ]
        
        for col, (icon, title, desc) in zip(cols, features):
            with col:
                st.markdown(f"""
                <div class="metric-card" style="min-height: 150px;">
                    <div style="font-size: 2.5rem; margin-bottom: 0.5rem;">{icon}</div>
                    <div style="font-weight: 600; color: #f1f5f9; margin-bottom: 0.5rem;">{title}</div>
                    <div style="color: #94a3b8; font-size: 0.9rem;">{desc}</div>
                </div>
                """, unsafe_allow_html=True)
        
        st.markdown("<br><br>", unsafe_allow_html=True)
        
        # Categories preview
        st.markdown("### 📋 Vulnerability Categories")
        
        cols = st.columns(2)
        for i, (test_id, info) in enumerate(OWASP_CATEGORIES.items()):
            severity_color = {
                "CRITICAL": "#ef4444",
                "HIGH": "#f97316",
                "MEDIUM": "#f59e0b",
                "LOW": "#10b981"
            }.get(info["severity"], "#94a3b8")
            
            with cols[i % 2]:
                st.markdown(f"""
                <div style="display: flex; align-items: center; padding: 0.75rem; 
                            background: #1a1a24; border-radius: 8px; margin-bottom: 0.5rem;
                            border: 1px solid #2d2d3a;">
                    <span style="font-size: 1.5rem; margin-right: 0.75rem;">{info['icon']}</span>
                    <div style="flex: 1;">
                        <span style="background: linear-gradient(135deg, #8b5cf6, #6d28d9);
                                    color: white; padding: 0.15rem 0.5rem; border-radius: 4px;
                                    font-size: 0.75rem; font-weight: 600; margin-right: 0.5rem;">
                            {test_id}
                        </span>
                        <span style="color: #f1f5f9; font-weight: 500;">{info['name']}</span>
                    </div>
                    <span style="color: {severity_color}; font-size: 0.75rem; font-weight: 600;">
                        {info['severity']}
                    </span>
                </div>
                """, unsafe_allow_html=True)


if __name__ == "__main__":
    main()

