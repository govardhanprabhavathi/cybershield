"""Asynchronous Gemini LLM reasoning helper for CyberShield's Intelligence Plane.

Strictly invoked in background orchestration/RCA synthesis—never in the synchronous HTTP fast path.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

import httpx

logger = logging.getLogger(__name__)

_PLACEHOLDER_KEYS = {"", "mock-key-for-local-dev", "your-gemini-api-key-here"}


class GeminiSecurityReasoner:
    """Async Gemini client that enriches deterministic RCA narratives when a real API key is configured."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 6.0,
    ):
        resolved_key = api_key
        resolved_model = model
        if resolved_key is None or resolved_model is None:
            try:
                from app.core.config import get_settings

                settings = get_settings()
                resolved_key = resolved_key if resolved_key is not None else settings.GEMINI_API_KEY
                resolved_model = resolved_model if resolved_model is not None else settings.LLM_MODEL
            except Exception:  # noqa: BLE001
                resolved_key = resolved_key or os.getenv("GEMINI_API_KEY", "")
                resolved_model = resolved_model or os.getenv("LLM_MODEL", "gemini-1.5-pro")

        self.api_key = (resolved_key or "").strip()
        self.model = (resolved_model or "gemini-1.5-pro").strip()
        self.timeout_seconds = timeout_seconds

    @property
    def is_enabled(self) -> bool:
        """Return True only when a non-placeholder Gemini API key is configured."""
        return self.api_key not in _PLACEHOLDER_KEYS

    async def enrich_rca(
        self,
        cwe_id: str,
        normalized_route: str,
        baseline_summary: str,
        attack_payload: str | None = None,
        vulnerable_file: str | None = None,
    ) -> dict[str, Any] | None:
        """Query Gemini REST API for concise root-cause enrichment; return None when unconfigured or on error."""
        if not self.is_enabled:
            return None

        prompt = (
            "You are CyberShield's Incident RCA analyst. Given this security incident, respond with JSON "
            'containing keys "root_cause_summary" (1-2 sentences) and "preventive_recommendations" (array of 3 short strings).\n'
            f"CWE: {cwe_id}\n"
            f"Endpoint: {normalized_route}\n"
            f"File: {vulnerable_file or 'unknown'}\n"
            f"Payload: {attack_payload or 'N/A'}\n"
            f"Baseline Summary: {baseline_summary}"
        )

        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
        }

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.post(url, params={"key": self.api_key}, json=payload)
                if resp.status_code != 200:
                    logger.warning(f"Gemini RCA enrichment returned HTTP {resp.status_code}; using deterministic RCA.")
                    return None
                data = resp.json()
                text_out = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                )
                parsed = json.loads(text_out)
                if isinstance(parsed, dict):
                    return parsed
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Gemini RCA enrichment failed ({exc}); falling back to deterministic RCA.")
        return None
