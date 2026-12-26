"""Google REST, Gmail API, Google Workspace Directory, and hosting panel integrations."""

from __future__ import annotations

from mailmigrate.integrations.gmail_api import (
    GmailApiClient,
    GmailFilterSpec,
    GmailProvisionPlan,
    plan_gmail_configuration,
    reconcile_filters,
    reconcile_labels,
)
from mailmigrate.integrations.gmail_provisioning import (
    GmailConfigurationPlan,
    GmailVerificationResult,
    build_gmail_api_client,
    discover_gmail_configuration,
    gmail_api_required,
    provision_gmail_filters,
    provision_gmail_labels,
    require_gmail_configuration_plan,
    save_gmail_configuration_plan,
    verify_gmail_configuration,
)
from mailmigrate.integrations.http_google import GoogleHttpClient
from mailmigrate.integrations.panels import (
    CPanelClient,
    DirectAdminClient,
    PanelClient,
    build_panel_client,
    index_panel_accounts,
    provision_accounts_panel,
    reset_accounts_panel,
)
from mailmigrate.integrations.workspace_aliases import (
    WorkspaceAliasPlan,
    WorkspaceDirectoryClient,
    build_workspace_directory_client,
    discover_workspace_alias_plan,
    provision_workspace_aliases,
    verify_workspace_aliases,
)

__all__ = [
    "CPanelClient",
    "DirectAdminClient",
    "GmailApiClient",
    "GmailConfigurationPlan",
    "GmailFilterSpec",
    "GmailProvisionPlan",
    "GmailVerificationResult",
    "GoogleHttpClient",
    "PanelClient",
    "WorkspaceAliasPlan",
    "WorkspaceDirectoryClient",
    "build_gmail_api_client",
    "build_panel_client",
    "build_workspace_directory_client",
    "discover_gmail_configuration",
    "discover_workspace_alias_plan",
    "gmail_api_required",
    "index_panel_accounts",
    "plan_gmail_configuration",
    "provision_accounts_panel",
    "provision_gmail_filters",
    "provision_gmail_labels",
    "provision_workspace_aliases",
    "reconcile_filters",
    "reconcile_labels",
    "require_gmail_configuration_plan",
    "reset_accounts_panel",
    "save_gmail_configuration_plan",
    "verify_gmail_configuration",
    "verify_workspace_aliases",
]
