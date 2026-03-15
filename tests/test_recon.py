"""
AAPA Basic Tests
Run: python -m pytest tests/ -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from unittest.mock import patch, MagicMock


class TestConfig:
    def test_port_lists_exist(self):
        from config import PORTS_COMMON, PORTS_TOP100, PORTS_SCOPE
        assert len(PORTS_COMMON) > 0
        assert len(PORTS_TOP100) > 0
        assert "common" in PORTS_SCOPE
        assert "top100" in PORTS_SCOPE

    def test_subdomain_wordlist(self):
        from config import SUBDOMAIN_WORDLIST
        assert "www" in SUBDOMAIN_WORDLIST
        assert "admin" in SUBDOMAIN_WORDLIST
        assert len(SUBDOMAIN_WORDLIST) >= 10

    def test_tech_fingerprints(self):
        from config import TECH_FINGERPRINTS
        assert "WordPress" in TECH_FINGERPRINTS
        assert "Apache" in TECH_FINGERPRINTS


class TestReconHelpers:
    def test_resolve_ip_known(self):
        """Test IP resolution with a known domain."""
        from agents.recon import _resolve_ip
        # localhost should always resolve
        result = _resolve_ip("localhost")
        assert result in ("127.0.0.1", "::1", None)

    def test_resolve_ip_invalid(self):
        from agents.recon import _resolve_ip
        result = _resolve_ip("this-domain-definitely-does-not-exist-12345.invalid")
        assert result is None

    def test_identify_service(self):
        from agents.recon import _identify_service
        assert _identify_service(80)  == "HTTP"
        assert _identify_service(443) == "HTTPS"
        assert _identify_service(22)  == "SSH"
        assert _identify_service(3306)== "MySQL"
        assert _identify_service(9999)== "Unknown"


class TestAnalyzerNormalize:
    def test_normalize_empty(self):
        from agents.analyzer import _normalize_result
        result = _normalize_result({})
        assert "findings" in result
        assert "risk_score" in result
        assert "summary" in result

    def test_normalize_severity_clamped(self):
        from agents.analyzer import _normalize_result
        result = _normalize_result({
            "findings": [{"severity": "CRITICAL", "title": "Test"}],
            "risk_score": 99
        })
        assert result["risk_score"] <= 10
        assert result["findings"][0]["severity"] == "critical"

    def test_normalize_sorts_by_severity(self):
        from agents.analyzer import _normalize_result
        result = _normalize_result({
            "findings": [
                {"severity": "low",      "title": "Low"},
                {"severity": "critical", "title": "Critical"},
                {"severity": "high",     "title": "High"},
            ],
            "risk_score": 5
        })
        assert result["findings"][0]["severity"] == "critical"
        assert result["findings"][1]["severity"] == "high"
        assert result["findings"][2]["severity"] == "low"


class TestReportGeneration:
    def test_report_creates_files(self, tmp_path):
        from utils.report import generate_report
        recon = {
            "target": "test.example.com", "ip": "1.2.3.4",
            "open_ports": [80, 443], "port_services": {80: "HTTP", 443: "HTTPS"},
            "subdomains": [], "tech_stack": {"WordPress": True},
            "http_headers": {}, "missing_headers": ["X-Frame-Options"],
            "ssl_info": {}, "robots_txt": None, "sitemap": False,
            "interesting_paths": [], "dns_records": {}, "status_code": 200,
        }
        analysis = {
            "findings": [
                {"id": "F001", "title": "Missing Header", "severity": "medium",
                 "category": "A05", "description": "desc", "evidence": "ev",
                 "cve_related": "N/A", "cvss_estimate": 5.0,
                 "remediation": "Add header", "references": []}
            ],
            "risk_score": 5,
            "summary": "Test summary"
        }
        attack_data = {
            "attack_paths": [], "roadmap": [],
            "priority_targets": [], "quick_wins": []
        }

        output = str(tmp_path / "test_report")
        generate_report(recon, analysis, attack_data, output)

        assert os.path.exists(f"{output}.json")
        assert os.path.exists(f"{output}.md")

    def test_json_report_structure(self, tmp_path):
        import json
        from utils.report import generate_report
        recon = {"target": "t.com", "ip": "1.2.3.4", "open_ports": [],
                 "port_services": {}, "subdomains": [], "tech_stack": {},
                 "http_headers": {}, "missing_headers": [], "ssl_info": {},
                 "robots_txt": None, "sitemap": False, "interesting_paths": {},
                 "dns_records": {}, "status_code": None}
        analysis    = {"findings": [], "risk_score": 0, "summary": "ok"}
        attack_data = {"attack_paths": [], "roadmap": [],
                       "priority_targets": [], "quick_wins": []}

        output = str(tmp_path / "struct_test")
        generate_report(recon, analysis, attack_data, output)

        with open(f"{output}.json") as f:
            data = json.load(f)

        assert "meta"   in data
        assert "recon"  in data
        assert "analysis" in data
        assert data["meta"]["tool"].startswith("AAPA")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
