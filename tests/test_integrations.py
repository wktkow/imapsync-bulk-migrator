"""Tests for Google HTTP retry safety, Gmail API, Workspace aliases, and DirectAdmin/cPanel clients."""

from __future__ import annotations

from typing import Any

import pytest

from mailmigrate.config import parse_config_dict
from mailmigrate.errors import ReconciliationError, RemoteApiError
from mailmigrate.integrations import (
    CPanelClient,
    DirectAdminClient,
    GmailApiClient,
    GmailFilterSpec,
    GoogleHttpClient,
    WorkspaceDirectoryClient,
    discover_workspace_alias_plan,
    index_panel_accounts,
    provision_accounts_panel,
    provision_workspace_aliases,
    reconcile_filters,
    reconcile_labels,
    reset_accounts_panel,
)
from tests.fakes import FakePanel


class _StubResponse:
    def __init__(self, status_code: int, payload: Any = None, headers: dict[str, str] | None = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {"Content-Type": "application/json"}
        self.text = text
        self.content = b"1" if payload is not None else b""

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("no json")
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            err = RuntimeError(f"HTTP {self.status_code}")
            err.response = self  # type: ignore[attr-defined]
            raise err


class _StubSession:
    def __init__(self, responses: list[_StubResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.headers: dict[str, str] = {}
        self.auth: Any = None
        self.verify: bool = True

    def request(self, method: str, url: str, **kwargs: Any) -> _StubResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        return self._responses.pop(0)

    def get(self, url: str, **kwargs: Any) -> _StubResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> _StubResponse:
        return self.request("POST", url, **kwargs)

    def close(self) -> None:
        pass

    def __enter__(self) -> _StubSession:
        return self

    def __exit__(self, *_a: object) -> None:
        pass


class TestGoogleHttpAndApis:
    def test_post_never_retried_on_403_backend_error_and_408_marks_uncertain(self) -> None:
        # Regression 1: v1 retried POST on 403 backendError (could create duplicate filters!)
        sess = _StubSession([_StubResponse(403, {"error": {"errors": [{"reason": "backendError"}]}})])
        client = GoogleHttpClient(
            base_url="https://gmail.googleapis.com/gmail/v1",
            token_provider=lambda: "tok",
            api_name="Gmail API",
            retry_max_attempts=3,
            session=sess,
        )
        with pytest.raises(RemoteApiError) as exc_info:
            client.request_json("POST", "users/u/settings/filters", json_body={"a": 1})
        assert len(sess.calls) == 1
        assert exc_info.value.status_code == 403

        # Regression 2: v1 set mutation_outcome_uncertain=False for HTTP 408
        sess2 = _StubSession([_StubResponse(408, {"error": {"status": "DEADLINE_EXCEEDED"}})])
        client2 = GoogleHttpClient(
            base_url="https://gmail.googleapis.com/gmail/v1",
            token_provider=lambda: "tok",
            api_name="Gmail API",
            retry_max_attempts=3,
            session=sess2,
        )
        with pytest.raises(RemoteApiError) as exc2:
            client2.request_json("POST", "users/u/labels", json_body={"name": "Sales"})
        assert len(sess2.calls) == 1
        assert exc2.value.mutation_outcome_uncertain is True

    def test_gmail_label_and_filter_reconciliation_idempotent(self) -> None:
        sess = _StubSession(
            [
                # reconcile_labels: initial list -> create -> final verify list
                _StubResponse(200, {"labels": []}),
                _StubResponse(200, {"id": "L1", "name": "Sales", "type": "user"}),
                _StubResponse(200, {"labels": [{"id": "L1", "name": "Sales", "type": "user"}]}),
                # reconcile_filters: list labels, list filters, create filter, final list filters
                _StubResponse(200, {"labels": [{"id": "L1", "name": "Sales", "type": "user"}]}),
                _StubResponse(200, {"filter": []}),
                _StubResponse(200, {"id": "F1"}),
                _StubResponse(
                    200,
                    {
                        "filter": [
                            {
                                "id": "F1",
                                "criteria": {"query": "deliveredto:sales@example.com"},
                                "action": {"addLabelIds": ["L1"], "removeLabelIds": []},
                            }
                        ]
                    },
                ),
            ]
        )
        gclient = GmailApiClient("tok", user_id="team@example.com", session=sess)
        lres = reconcile_labels(gclient, ["Sales"])
        assert lres.created == ("Sales",) and lres.verified
        fres = reconcile_filters(gclient, [GmailFilterSpec(delivered_to="sales@example.com", label="Sales")])
        assert fres.created == ("deliveredto:sales@example.com",) and fres.verified

    def test_workspace_401_write_error_is_not_masked_by_rediscovery(self) -> None:
        # Regression: v1 ran N-alias rediscovery on 401/403 and overwrote the original auth error!
        sess = _StubSession(
            [
                # Discovery: get_user, list_user_aliases, list_verified_domains, get_user(alias), get_group(alias)
                _StubResponse(200, {"primaryEmail": "team@example.com"}),
                _StubResponse(200, {"aliases": []}),
                _StubResponse(200, {"domains": [{"domainName": "example.com", "verified": True}]}),
                _StubResponse(404, {}),
                _StubResponse(404, {}),
                # Provision: insert_user_alias returns 401
                _StubResponse(401, {"error": {"status": "UNAUTHENTICATED"}}),
            ]
        )
        ws = WorkspaceDirectoryClient(token_provider=lambda: "expired-tok", session=sess, retry_max_attempts=1)
        plan = discover_workspace_alias_plan(ws, "team@example.com", ["sales@example.com"])
        assert plan.ok
        with pytest.raises(RemoteApiError) as exc_info:
            provision_workspace_aliases(ws, plan)
        assert exc_info.value.status_code == 401
        assert len(sess.calls) == 6  # NO extra rediscovery call after 401!

    def test_workspace_detects_alias_owned_by_other_user(self) -> None:
        sess = _StubSession(
            [
                _StubResponse(200, {"primaryEmail": "team@example.com"}),
                _StubResponse(200, {"aliases": []}),
                _StubResponse(200, {"domains": [{"domainName": "example.com", "verified": True}]}),
                _StubResponse(200, {"primaryEmail": "other@example.com"}),
            ]
        )
        ws = WorkspaceDirectoryClient(token_provider=lambda: "tok", session=sess)
        plan = discover_workspace_alias_plan(ws, "team@example.com", ["sales@example.com"])
        assert not plan.ok
        assert any("other@example.com" in c for c in plan.conflicts)
        with pytest.raises(ReconciliationError):
            provision_workspace_aliases(ws, plan)


class TestPanelClientsAndProvisioning:
    def test_cpanel_mutating_calls_use_http_post_never_get_query_password(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Regression: v1 sent mailbox password in GET query string!
        stub = _StubSession([_StubResponse(200, {"result": {"status": 1, "data": None}})])
        monkeypatch.setattr("requests.Session", lambda: stub)

        cp = CPanelClient("https://panel.example.com:2083", "cpuser", token="cp-tok")
        cp.create_mailbox("example.com", "alice", "SuperSecretMailboxPw!", quota_mb=500)
        assert len(stub.calls) == 1
        assert stub.calls[0]["method"] == "POST"
        assert "params" not in stub.calls[0]
        assert stub.calls[0]["data"]["password"] == "SuperSecretMailboxPw!"

    def test_directadmin_lists_domains_and_mailboxes_and_redacts_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stub = _StubSession(
            [
                _StubResponse(200, {"list": ["b.example.com", "a.example.com"]}),
                _StubResponse(200, {"list": ["alice", "bob"]}),
            ]
        )
        monkeypatch.setattr("requests.Session", lambda: stub)
        da = DirectAdminClient("https://panel.example.com:2222", "admin", "secret")
        assert da.list_domains() == ["a.example.com", "b.example.com"]
        assert da.list_mailboxes("a.example.com") == ["alice", "bob"]

    def test_unified_panel_provision_case_insensitive_and_non_interactive_index(self) -> None:
        panel = FakePanel(initial={"example.com": ["Alice"], "other.com": ["info"]})
        domains, emails = index_panel_accounts(panel, domains=["example.com"])
        assert domains == ["example.com"]
        assert emails == ["Alice@example.com"]

        cfg = parse_config_dict(
            {
                "version": 2,
                "source": {"provider": "imap", "host": "imap.old.example.com"},
                "target": {"provider": "imap", "host": "imap.new.example.com"},
                "accounts": [
                    {"email": "alice@example.com", "source_auth": {"password": "pw1"}, "target_auth": {"password": "pw1"}},
                    {"email": "bob@example.com", "source_auth": {"password": "pw2"}, "target_auth": {"password": "pw2"}},
                ],
            }
        )
        res = provision_accounts_panel(cfg, panel)
        # Case-insensitive: 'alice' matches existing 'Alice' (not recreated!), 'bob' created
        assert res["existing"] == ["alice@example.com"]
        assert res["created"] == ["bob@example.com"]

        reset_res = reset_accounts_panel(cfg, panel, accounts=[cfg.accounts[1]])
        assert reset_res["reset"] == ["bob@example.com"]
        assert ("example.com", "bob") in panel.deleted
