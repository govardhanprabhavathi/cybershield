"""Unit tests for Intelligence Plane Gemini LLM reasoner and graceful deterministic fallback."""

import pytest

from security.orchestrator.llm_reasoner import GeminiSecurityReasoner
from security.orchestrator.rca_engine import RootCauseAnalyzer


@pytest.mark.asyncio
async def test_gemini_reasoner_disabled_with_placeholder_key():
    reasoner = GeminiSecurityReasoner(api_key="mock-key-for-local-dev", model="gemini-1.5-pro")
    assert reasoner.is_enabled is False
    result = await reasoner.enrich_rca(
        cwe_id="CWE-89",
        normalized_route="/api/v1/products",
        baseline_summary="Dynamic SQL query constructed via string interpolation.",
    )
    assert result is None


@pytest.mark.asyncio
async def test_generate_rca_with_llm_falls_back_cleanly(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GEMINI_API_KEY", "your-gemini-api-key-here")
    rca = await RootCauseAnalyzer.generate_rca_with_llm(
        cwe_id="CWE-89",
        normalized_route="/api/v1/products",
        vulnerable_file="apps/ecommerce-backend/app/services/product_service.py",
    )
    assert rca.cwe_id == "CWE-89"
    assert "SQL" in rca.cwe_title
    assert len(rca.preventive_recommendations) >= 1
