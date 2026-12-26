"""Embedded AI assistance (config generation, folder mapping, and failure diagnosis)."""

from __future__ import annotations

from mailmigrate.ai.client import AiBackendConfig, AiClient, detect_ai_backend
from mailmigrate.ai.config_gen import GeneratedConfigResult, generate_config_from_prompt
from mailmigrate.ai.diagnose import DiagnosisResult, diagnose_staging_or_log
from mailmigrate.ai.folder_mapper import FolderMappingSuggestion, suggest_folder_mapping

__all__ = [
    "AiBackendConfig",
    "AiClient",
    "DiagnosisResult",
    "FolderMappingSuggestion",
    "GeneratedConfigResult",
    "detect_ai_backend",
    "diagnose_staging_or_log",
    "generate_config_from_prompt",
    "suggest_folder_mapping",
]
