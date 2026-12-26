"""Single canonical protocol-accurate test fakes (IMAP, Gmail API, Workspace Directory, Panels, AI)."""

from __future__ import annotations

import contextlib
import dataclasses
from collections.abc import Iterator, Sequence
from typing import Any

from mailmigrate.config.models import AccountConfig, MigrationConfig
from mailmigrate.imap.codec import (
    decode_imap_utf7,
    encode_imap_utf7,
    extract_message_id_header,
    normalize_internaldate,
    parse_gmail_labels_tokens,
)
from mailmigrate.imap.protocol import ImapSession
from mailmigrate.integrations.gmail_api import GmailFilterRecord, GmailFilterSpec, GmailLabelRecord


@dataclasses.dataclass
class StoredMessage:
    uid: int
    raw: bytes
    flags: list[str]
    internaldate: str
    gmail_msgid: str | None = None
    gmail_labels: list[str] = dataclasses.field(default_factory=list)
    reported_size: int | None = None  # optional mismatched RFC822.SIZE for regression testing


@dataclasses.dataclass
class FakeMailbox:
    name: str
    delimiter: str = "/"
    attributes: tuple[str, ...] = ()
    uidvalidity: str = "1001"
    next_uid: int = 1
    messages: list[StoredMessage] = dataclasses.field(default_factory=list)
    permanent_flags: tuple[str, ...] = ("\\Seen", "\\Answered", "\\Flagged", "\\Deleted", "\\Draft", "\\*")


class FakeImapMailboxStore:
    """In-memory stateful IMAP server (supports standard IMAP and Gmail X-GM-EXT-1)."""

    def __init__(
        self,
        *,
        gmail_mode: bool = False,
        all_mail_name: str = "[Gmail]/All Mail",
        important_name: str = "[Gmail]/Important",
        mirror_spam_trash_in_all: bool = True,
    ) -> None:
        self.gmail_mode = gmail_mode
        self.all_mail_name = all_mail_name
        self.important_name = important_name
        self.mirror_spam_trash_in_all = mirror_spam_trash_in_all
        self.mailboxes: dict[str, FakeMailbox] = {}
        self._next_gmid = 1000000000000000001
        self.append_calls: int = 0
        self.fail_after_append_n: int | None = None
        self.add_mailbox("INBOX", attributes=("\\Inbox",))
        if gmail_mode:
            self.add_mailbox(all_mail_name, attributes=("\\All",))
            self.add_mailbox("[Gmail]/Sent Mail", attributes=("\\Sent",))
            self.add_mailbox("[Gmail]/Drafts", attributes=("\\Drafts",))
            self.add_mailbox("[Gmail]/Trash", attributes=("\\Trash",))
            self.add_mailbox("[Gmail]/Spam", attributes=("\\Junk",))
            self.add_mailbox(important_name, attributes=("\\Important",))

    def add_mailbox(
        self,
        name: str,
        *,
        delimiter: str = "/",
        attributes: tuple[str, ...] = (),
        uidvalidity: str = "1001",
        permanent_flags: tuple[str, ...] = ("\\Seen", "\\Answered", "\\Flagged", "\\Deleted", "\\Draft", "\\*"),
    ) -> FakeMailbox:
        if name not in self.mailboxes:
            self.mailboxes[name] = FakeMailbox(
                name=name,
                delimiter=delimiter,
                attributes=attributes,
                uidvalidity=uidvalidity,
                permanent_flags=permanent_flags,
            )
        return self.mailboxes[name]

    def inject_message(
        self,
        mailbox: str,
        raw: bytes,
        *,
        flags: Sequence[str] = ("\\Seen",),
        internaldate: str = "15-Jan-2026 10:00:00 +0000",
        gmail_labels: Sequence[str] = (),
        gmail_msgid: str | None = None,
        reported_size: int | None = None,
    ) -> StoredMessage:
        mb = self.add_mailbox(mailbox)
        gmid = gmail_msgid
        if self.gmail_mode and gmid is None:
            gmid = str(self._next_gmid)
            self._next_gmid += 1
        msg = StoredMessage(
            uid=mb.next_uid,
            raw=raw,
            flags=list(flags),
            internaldate=normalize_internaldate(internaldate),
            gmail_msgid=gmid,
            gmail_labels=list(gmail_labels),
            reported_size=reported_size,
        )
        mb.next_uid += 1
        mb.messages.append(msg)
        # In Gmail mode, also expose message in All Mail if injected elsewhere (except Spam/Trash when realistic)
        mb_attrs_l = {a.casefold() for a in mb.attributes}
        is_spam_or_trash = bool(mb_attrs_l & {"\\junk", "\\spam", "\\trash"})
        if (
            self.gmail_mode
            and mailbox != self.all_mail_name
            and (self.mirror_spam_trash_in_all or not is_spam_or_trash)
        ):
            all_mb = self.add_mailbox(self.all_mail_name, attributes=("\\All",))
            if not any(m.gmail_msgid == gmid for m in all_mb.messages):
                all_msg = StoredMessage(
                    uid=all_mb.next_uid,
                    raw=raw,
                    flags=list(flags),
                    internaldate=msg.internaldate,
                    gmail_msgid=gmid,
                    gmail_labels=list(gmail_labels),
                    reported_size=reported_size,
                )
                all_mb.next_uid += 1
                all_mb.messages.append(all_msg)
        return msg

    def session(self) -> FakeImapSession:
        return FakeImapSession(self)


def _unquote_mailbox(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        s = s[1:-1].replace(r"\"", '"').replace("\\\\", "\\")
    return decode_imap_utf7(s)


_List = list


class FakeImapSession:
    """Protocol-conformant `ImapSession` backed by `FakeImapMailboxStore`."""

    def __init__(self, store: FakeImapMailboxStore) -> None:
        self.store = store
        self.capabilities: tuple[str, ...] = (
            ("IMAP4REV1", "X-GM-EXT-1", "SPECIAL-USE") if store.gmail_mode else ("IMAP4REV1", "SPECIAL-USE")
        )
        self.untagged_responses: dict[str, _List[Any]] = {}
        self._selected: FakeMailbox | None = None
        self.closed = False

    def capability(self) -> tuple[str, _List[Any]]:
        return "OK", [" ".join(self.capabilities).encode("ascii")]

    def list(self, directory: str = '""', pattern: str = "*") -> tuple[str, _List[Any]]:
        _ = (directory, pattern)
        lines: _List[bytes] = []
        for mb in self.store.mailboxes.values():
            attrs = " ".join(mb.attributes)
            enc_name = encode_imap_utf7(mb.name).replace("\\", "\\\\").replace('"', r"\"")
            lines.append(f'({attrs}) "{mb.delimiter}" "{enc_name}"'.encode("ascii"))
        return "OK", lines

    def _find_mailbox(self, raw_name: str) -> FakeMailbox | None:
        name = _unquote_mailbox(raw_name)
        if name.upper() == "INBOX":
            return self.store.mailboxes.get("INBOX")
        return self.store.mailboxes.get(name)

    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> tuple[str, _List[Any]]:
        mb = self._find_mailbox(mailbox)
        if mb is None:
            return "NO", [b"Mailbox does not exist"]
        self._selected = mb
        # RFC 3501 §6.3.2: EXAMINE (readonly=True) returns PERMANENTFLAGS ()!
        perm_str = "" if readonly else " ".join(mb.permanent_flags)
        self.untagged_responses = {
            "UIDVALIDITY": [mb.uidvalidity.encode("ascii")],
            "OK": [f"[PERMANENTFLAGS ({perm_str})]".encode("ascii")],
        }
        return "OK", [str(len(mb.messages)).encode("ascii")]

    def create(self, mailbox: str) -> tuple[str, _List[Any]]:
        name = _unquote_mailbox(mailbox)
        if name in self.store.mailboxes:
            return "NO", [b"[ALREADYEXISTS] Mailbox already exists"]
        self.store.add_mailbox(name)
        return "OK", [b"CREATE completed"]

    def subscribe(self, mailbox: str) -> tuple[str, _List[Any]]:
        _ = mailbox
        return "OK", [b"SUBSCRIBE completed"]

    def uid(self, command: str, *args: str) -> tuple[str, _List[Any]]:
        assert self._selected is not None, "SELECT must be called before UID"
        cmd = command.upper()
        if cmd == "SEARCH":
            return self._uid_search(*args)
        if cmd == "FETCH":
            return self._uid_fetch(args[0], args[1])
        if cmd == "STORE":
            return self._uid_store(args[0], args[1], args[2])
        return "BAD", [f"Unsupported UID command {cmd}".encode("ascii")]

    def _uid_search(self, *args: str) -> tuple[str, _List[Any]]:
        assert self._selected is not None
        tokens = [str(a) for a in args if a is not None]
        if tokens == ["ALL"]:
            uids = [str(m.uid) for m in self._selected.messages]
            return "OK", [" ".join(uids).encode("ascii")]
        if len(tokens) >= 3 and tokens[0].upper() == "HEADER" and tokens[1].upper() == "MESSAGE-ID":
            wanted = tokens[2].strip('"').replace(r"\"", '"').replace("\\\\", "\\").strip()
            uids = [
                str(m.uid)
                for m in self._selected.messages
                if extract_message_id_header(m.raw) == wanted
            ]
            return "OK", [" ".join(uids).encode("ascii")]
        return "OK", [b""]

    def _uid_fetch(self, uid_set: str, spec: str) -> tuple[str, _List[Any]]:
        assert self._selected is not None
        wanted_uids = {int(part) for part in str(uid_set).split(",") if part.strip().isdigit()}
        spec_up = spec.upper()
        include_body = "BODY.PEEK[]" in spec_up or "RFC822]" in spec_up or "BODY[]" in spec_up
        include_gm = "X-GM-MSGID" in spec_up or "X-GM-LABELS" in spec_up

        out: _List[Any] = []
        for seq, msg in enumerate(self._selected.messages, start=1):
            if msg.uid not in wanted_uids:
                continue
            size = msg.reported_size if msg.reported_size is not None else len(msg.raw)
            flags_str = " ".join(msg.flags)
            parts = [f"UID {msg.uid}", f"RFC822.SIZE {size}", f"FLAGS ({flags_str})"]
            if msg.internaldate:
                parts.append(f'INTERNALDATE "{msg.internaldate}"')
            if include_gm and self.store.gmail_mode:
                if msg.gmail_msgid:
                    parts.append(f"X-GM-MSGID {msg.gmail_msgid}")
                lbl_tokens = " ".join(f'"{encode_imap_utf7(lbl)}"' for lbl in msg.gmail_labels)
                parts.append(f"X-GM-LABELS ({lbl_tokens})")
            if include_body:
                head = f"{seq} ({' '.join(parts)} BODY[] {{{len(msg.raw)}}}".encode()
                out.append((head, msg.raw))
                out.append(b")")
            else:
                out.append(f"{seq} ({' '.join(parts)})".encode())
        return "OK", out

    def _uid_store(self, uid_str: str, op: str, value: str) -> tuple[str, _List[Any]]:
        assert self._selected is not None
        uid = int(uid_str)
        target = next((m for m in self._selected.messages if m.uid == uid), None)
        if target is None:
            return "NO", [b"Message not found"]
        if op.upper() == "+X-GM-LABELS":
            labels = list(parse_gmail_labels_tokens(f"X-GM-LABELS {value}"))
            for lbl in labels:
                if lbl not in target.gmail_labels:
                    target.gmail_labels.append(lbl)
            # Mirror labels on matching Gmail message in All Mail / other folders,
            # and expose in INBOX when \Inbox is added (matching real Gmail IMAP behavior)
            if self.store.gmail_mode and target.gmail_msgid:
                for mb in self.store.mailboxes.values():
                    for other in mb.messages:
                        if other.gmail_msgid == target.gmail_msgid:
                            for lbl in labels:
                                if lbl not in other.gmail_labels:
                                    other.gmail_labels.append(lbl)
                for lbl in labels:
                    dest_mb: FakeMailbox | None = None
                    if lbl.casefold() == "\\inbox":
                        dest_mb = self.store.mailboxes.get("INBOX")
                    elif not lbl.startswith("\\"):
                        dest_mb = self.store.add_mailbox(lbl)
                    if dest_mb is not None and not any(m.gmail_msgid == target.gmail_msgid for m in dest_mb.messages):
                        uid_in = dest_mb.next_uid
                        dest_mb.next_uid += 1
                        dest_mb.messages.append(
                            StoredMessage(
                                uid=uid_in,
                                raw=target.raw,
                                flags=list(target.flags),
                                internaldate=target.internaldate,
                                gmail_msgid=target.gmail_msgid,
                                gmail_labels=list(target.gmail_labels),
                            )
                        )
        elif op.upper() == "+FLAGS":
            add_flags = [tok for tok in value.strip().strip("()").split() if tok]
            for fl in add_flags:
                if fl not in target.flags:
                    target.flags.append(fl)
            if self.store.gmail_mode and target.gmail_msgid:
                for mb in self.store.mailboxes.values():
                    for other in mb.messages:
                        if other.gmail_msgid == target.gmail_msgid:
                            for fl in add_flags:
                                if fl not in other.flags:
                                    other.flags.append(fl)
        return "OK", [b"STORE completed"]

    def append(self, mailbox: str, flags: str, date_time: Any, message: bytes) -> tuple[str, _List[Any]]:
        mb = self._find_mailbox(mailbox)
        if mb is None:
            return "NO", [b"[TRYCREATE] Mailbox does not exist"]
        self.store.append_calls += 1
        parsed_flags = [tok for tok in flags.strip().strip("()").split() if tok]
        if self.store.gmail_mode:
            parsed_flags = [f for f in parsed_flags if f.upper() != "\\DELETED"]
        date_str = normalize_internaldate(str(date_time or ""))
        self.store.inject_message(mb.name, message, flags=parsed_flags, internaldate=date_str)
        if self.store.fail_after_append_n is not None and self.store.append_calls == self.store.fail_after_append_n:
            raise ConnectionResetError("simulated crash immediately after IMAP APPEND")
        return "OK", [b"APPEND completed"]

    def logout(self) -> tuple[str, _List[Any]]:
        self.closed = True
        return "BYE", [b"Logged out"]

    def shutdown(self) -> None:
        self.closed = True


def make_imap_factory(
    sources: dict[str, FakeImapMailboxStore],
    targets: dict[str, FakeImapMailboxStore],
) -> Any:
    """Build an `ImapFactory` serving per-account `FakeImapMailboxStore` instances."""

    @contextlib.contextmanager
    def factory(config: MigrationConfig, account: AccountConfig, role: str) -> Iterator[ImapSession]:
        _ = config
        store = sources[account.source_email] if role == "source" else targets[account.target_email]
        sess = store.session()
        try:
            yield sess
        finally:
            sess.logout()

    return factory


class FakeGmailApi:
    """In-memory GmailApiClient fake supporting labels and filters."""

    def __init__(self, initial_labels: Sequence[str] = ()) -> None:
        self._next_label_id = 1
        self._next_filter_id = 1
        self.labels: dict[str, GmailLabelRecord] = {}
        self.filters: dict[str, GmailFilterRecord] = {}
        for name in initial_labels:
            self.create_label(name)

    def close(self) -> None:
        pass

    def __enter__(self) -> FakeGmailApi:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def list_labels(self) -> list[GmailLabelRecord]:
        return list(self.labels.values())

    def create_label(self, name: str) -> GmailLabelRecord:
        lid = f"Label_{self._next_label_id}"
        self._next_label_id += 1
        rec = GmailLabelRecord(label_id=lid, name=name, label_type="user")
        self.labels[lid] = rec
        return rec

    def list_filters(self) -> list[GmailFilterRecord]:
        return list(self.filters.values())

    def create_filter(self, spec: GmailFilterSpec, *, label_id: str) -> GmailFilterRecord:
        fid = f"Filter_{self._next_filter_id}"
        self._next_filter_id += 1
        rem: list[str] = []
        if spec.inbox == "archive":
            rem.append("INBOX")
        if spec.mark_read:
            rem.append("UNREAD")
        rec = GmailFilterRecord(
            filter_id=fid,
            query=spec.query,
            add_label_ids=(label_id,),
            remove_label_ids=tuple(rem),
            raw_criteria={"query": spec.query},
        )
        self.filters[fid] = rec
        return rec

    def delete_filter(self, filter_id: str) -> None:
        self.filters.pop(filter_id, None)


class FakeWorkspaceDirectory:
    """In-memory WorkspaceDirectoryClient fake."""

    def __init__(
        self,
        *,
        users: dict[str, list[str]],
        verified_domains: Sequence[str],
        groups: Sequence[str] = (),
    ) -> None:
        self.users = {k.lower(): list(v) for k, v in users.items()}
        self.verified_domains = {d.lower() for d in verified_domains}
        self.groups = {g.lower() for g in groups}

    def close(self) -> None:
        pass

    def __enter__(self) -> FakeWorkspaceDirectory:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def get_user(self, user_key: str) -> dict[str, Any] | None:
        key = user_key.lower()
        if key in self.users:
            return {"primaryEmail": key}
        for primary, aliases in self.users.items():
            if key in [a.lower() for a in aliases]:
                return {"primaryEmail": primary}
        return None

    def list_user_aliases(self, user_key: str) -> list[str]:
        return sorted(self.users.get(user_key.lower(), []))

    def get_group(self, group_key: str) -> dict[str, Any] | None:
        return {"email": group_key.lower()} if group_key.lower() in self.groups else None

    def list_verified_domains(self, customer: str = "my_customer") -> set[str]:
        _ = customer
        return set(self.verified_domains)

    def insert_user_alias(self, user_key: str, alias: str) -> dict[str, Any]:
        key = user_key.lower()
        if alias.lower() not in [a.lower() for a in self.users[key]]:
            self.users[key].append(alias.lower())
        return {"alias": alias.lower()}


class FakePanel:
    """In-memory PanelClient fake."""

    panel_name = "fake-panel"

    def __init__(self, initial: dict[str, list[str]] | None = None) -> None:
        self.mailboxes: dict[str, list[str]] = {k.lower(): list(v) for k, v in (initial or {}).items()}
        self.created: list[tuple[str, str]] = []
        self.deleted: list[tuple[str, str]] = []

    def list_domains(self) -> list[str]:
        return sorted(self.mailboxes)

    def list_mailboxes(self, domain: str) -> list[str]:
        return list(self.mailboxes.get(domain.lower(), []))

    def create_mailbox(self, domain: str, local_part: str, password: str, quota_mb: int = 0, *, allow_existing: bool = True) -> None:
        _ = (password, quota_mb, allow_existing)
        dom = domain.lower()
        self.mailboxes.setdefault(dom, [])
        if local_part.lower() not in [u.lower() for u in self.mailboxes[dom]]:
            self.mailboxes[dom].append(local_part)
        self.created.append((dom, local_part))

    def delete_mailbox(self, domain: str, local_part: str) -> None:
        dom = domain.lower()
        self.mailboxes[dom] = [u for u in self.mailboxes.get(dom, []) if u.lower() != local_part.lower()]
        self.deleted.append((dom, local_part))
