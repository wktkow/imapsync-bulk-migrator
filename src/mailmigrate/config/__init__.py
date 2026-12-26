"""Unified v2 configuration models, presets, loader, upgrader, and JSON Schema."""

from __future__ import annotations

from mailmigrate.config.loader import (
    DEFAULT_CONFIG_CANDIDATES,
    discover_config_path,
    load_config,
    parse_config_dict,
    upgrade_config_to_v2_yaml,
)
from mailmigrate.config.models import (
    AccountConfig,
    AuthConfig,
    EndpointConfig,
    LimitsConfig,
    MigrationConfig,
    MigrationPolicy,
    PanelConfig,
    WorkspaceAdminAuthConfig,
    WorkspaceAliasesConfig,
)
from mailmigrate.config.presets import (
    PRESET_NAMES,
    PROVIDER_DEFAULT_HOSTS,
    default_folder_map_for_pair,
    render_preset_yaml,
)
from mailmigrate.config.schema import (
    cli_output_json_schema,
    config_json_schema,
    dump_config_yaml,
)

__all__ = [
    "DEFAULT_CONFIG_CANDIDATES",
    "PRESET_NAMES",
    "PROVIDER_DEFAULT_HOSTS",
    "AccountConfig",
    "AuthConfig",
    "EndpointConfig",
    "LimitsConfig",
    "MigrationConfig",
    "MigrationPolicy",
    "PanelConfig",
    "WorkspaceAdminAuthConfig",
    "WorkspaceAliasesConfig",
    "cli_output_json_schema",
    "config_json_schema",
    "default_folder_map_for_pair",
    "discover_config_path",
    "dump_config_yaml",
    "load_config",
    "parse_config_dict",
    "render_preset_yaml",
    "upgrade_config_to_v2_yaml",
]
