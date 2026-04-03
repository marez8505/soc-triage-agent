"""
Configuration management for SOC Triage Agent.

Loads environment variables from .env file and provides typed configuration
via Pydantic settings. Falls back to sensible defaults when credentials are
not available, enabling a fully-functional demo mode.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Load .env from project root
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(_PROJECT_ROOT / ".env")


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # ── IBM watsonx.ai ──────────────────────────────────────────────────
    watsonx_api_key: Optional[str] = Field(
        default=None,
        alias="WATSONX_API_KEY",
        description="IBM watsonx.ai API key",
    )
    watsonx_project_id: Optional[str] = Field(
        default=None,
        alias="WATSONX_PROJECT_ID",
        description="IBM watsonx.ai project ID",
    )
    watsonx_url: str = Field(
        default="https://us-south.ml.cloud.ibm.com",
        alias="WATSONX_URL",
        description="IBM watsonx.ai service URL",
    )
    watsonx_model_id: str = Field(
        default="ibm/granite-3-8b-instruct",
        alias="WATSONX_MODEL_ID",
        description="Granite model identifier",
    )

    # ── Model parameters (tuned for deterministic triage) ───────────────
    model_temperature: float = Field(default=0.0, description="LLM temperature")
    model_max_new_tokens: int = Field(default=2048, description="Max generation tokens")
    model_top_p: float = Field(default=1.0, description="Nucleus sampling parameter")
    model_repetition_penalty: float = Field(default=1.05, description="Repetition penalty")

    # ── Optional threat-intelligence API keys ───────────────────────────
    virustotal_api_key: Optional[str] = Field(
        default=None,
        alias="VIRUSTOTAL_API_KEY",
        description="VirusTotal API key (optional)",
    )
    abuseipdb_api_key: Optional[str] = Field(
        default=None,
        alias="ABUSEIPDB_API_KEY",
        description="AbuseIPDB API key (optional)",
    )

    # ── Paths ───────────────────────────────────────────────────────────
    project_root: Path = _PROJECT_ROOT
    sample_alerts_path: Path = _PROJECT_ROOT / "data" / "sample_alerts.json"

    # ── Runtime flags ───────────────────────────────────────────────────
    verbose: bool = Field(default=False, description="Enable verbose logging")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        populate_by_name=True,
        extra="ignore",
    )

    # ── Helpers ──────────────────────────────────────────────────────────

    @property
    def watsonx_available(self) -> bool:
        """Return True when watsonx credentials are fully configured."""
        return bool(self.watsonx_api_key and self.watsonx_project_id)

    @property
    def virustotal_available(self) -> bool:
        """Return True when a VirusTotal key is set (and not a placeholder)."""
        return bool(
            self.virustotal_api_key
            and self.virustotal_api_key != "optional_api_key"
        )

    @property
    def abuseipdb_available(self) -> bool:
        """Return True when an AbuseIPDB key is set (and not a placeholder)."""
        return bool(
            self.abuseipdb_api_key
            and self.abuseipdb_api_key != "optional_api_key"
        )

    @property
    def model_parameters(self) -> dict:
        """Return watsonx model parameters as a dict."""
        return {
            "temperature": self.model_temperature,
            "max_new_tokens": self.model_max_new_tokens,
            "top_p": self.model_top_p,
            "repetition_penalty": self.model_repetition_penalty,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached singleton of application settings."""
    return Settings()
