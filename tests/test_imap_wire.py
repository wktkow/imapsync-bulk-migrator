"""Real localhost TCP IMAP4rev1 wire tests exercising real `imaplib.IMAP4` framing & codecs."""

from __future__ import annotations

import contextlib
import imaplib
import re
import socketserver
import threading
from typing import Any

from mailmigrate.imap.codec import (
    encode_imap_utf7,
    imap_wire_bytes,
    internaldate_for_append,
    parse_batch_fetch_responses,
)
from mailmigrate.imap.protocol import (
    fetch_all_uids_and_uidvalidity,
    list_selectable_mailboxes,
)
from tests.conftest import make_eml


class _MiniImapHandler(socketserver.StreamRequestHandler):
    """Minimal real RFC 3501 IMAP4rev1 TCP responder for wire-level testing."""

    def handle(self) -> None:
        server: _MiniImapTcpServer = self.server  # type: ignore[assignment]
        self.wfile.write(b"* OK [CAPABILITY IMAP4rev1 SPECIAL-USE] MiniWireIMAP ready\r\n")
        self.wfile.flush()
        selected = "INBOX"

        while True:
            raw_line = self.rfile.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line:
                continue
            parts = line.split(" ", 2)
            tag = parts[0]
            cmd = parts[1].upper() if len(parts) > 1 else ""
            rest = parts[2] if len(parts) > 2 else ""

            if cmd == "CAPABILITY":
                self.wfile.write(b"* CAPABILITY IMAP4rev1 SPECIAL-USE\r\n")
                self.wfile.write(f"{tag} OK CAPABILITY completed\r\n".encode())
            elif cmd == "LOGIN":
                self.wfile.write(f"{tag} OK LOGIN completed\r\n".encode())
            elif cmd == "LIST":
                for mb_name, mb_data in server.mailboxes.items():
                    enc = encode_imap_utf7(mb_name)
                    attrs = " ".join(mb_data["attrs"])
                    self.wfile.write(f'* LIST ({attrs}) "/" "{enc}"\r\n'.encode("ascii"))
                self.wfile.write(f"{tag} OK LIST completed\r\n".encode())
            elif cmd in {"SELECT", "EXAMINE"}:
                selected = rest.strip().strip('"')
                msgs = server.mailboxes.get(selected, {}).get("messages", [])
                self.wfile.write(f"* {len(msgs)} EXISTS\r\n".encode())
                self.wfile.write(b"* OK [UIDVALIDITY 4242] UIDs valid\r\n")
                self.wfile.write(b"* OK [PERMANENTFLAGS (\\Seen \\Flagged \\*)] Limited\r\n")
                self.wfile.write(f"{tag} OK [READ-WRITE] {cmd} completed\r\n".encode())
            elif cmd == "UID":
                sub_parts = rest.split(" ", 1)
                sub = sub_parts[0].upper()
                sub_rest = sub_parts[1] if len(sub_parts) > 1 else ""
                msgs = server.mailboxes.get(selected, {}).get("messages", [])
                if sub == "SEARCH":
                    uids = " ".join(str(m["uid"]) for m in msgs)
                    self.wfile.write(f"* SEARCH {uids}\r\n".encode())
                    self.wfile.write(f"{tag} OK UID SEARCH completed\r\n".encode())
                elif sub == "FETCH":
                    uid_set = sub_rest.split(" ", 1)[0]
                    wanted = {int(u) for u in uid_set.split(",") if u.isdigit()}
                    for seq, m in enumerate(msgs, start=1):
                        if m["uid"] not in wanted:
                            continue
                        body: bytes = m["raw"]
                        header = (
                            f'* {seq} FETCH (UID {m["uid"]} RFC822.SIZE {len(body)} '
                            f'FLAGS ({m["flags"]}) INTERNALDATE "{m["date"]}" BODY[] {{{len(body)}}}\r\n'
                        ).encode()
                        self.wfile.write(header + body + b")\r\n")
                    self.wfile.write(f"{tag} OK UID FETCH completed\r\n".encode())
            elif cmd == "APPEND":
                lit_m = re.search(r"\{(\d+)\}$", rest)
                assert lit_m is not None
                lit_len = int(lit_m.group(1))
                self.wfile.write(b"+ Ready for literal data\r\n")
                self.wfile.flush()
                payload = self.rfile.read(lit_len)
                self.rfile.readline()  # trailing CRLF
                mb_match = re.match(r'^"([^"]+)"', rest)
                mb_name = mb_match.group(1) if mb_match else "INBOX"
                server.mailboxes.setdefault(mb_name, {"attrs": (), "messages": []})
                msgs = server.mailboxes[mb_name]["messages"]
                next_uid = max((m["uid"] for m in msgs), default=0) + 1
                msgs.append(
                    {
                        "uid": next_uid,
                        "raw": payload,
                        "flags": "\\Seen",
                        "date": "15-Jan-2026 10:00:00 +0000",
                    }
                )
                self.wfile.write(f"{tag} OK APPEND completed\r\n".encode())
            elif cmd == "LOGOUT":
                self.wfile.write(b"* BYE MiniWireIMAP signing off\r\n")
                self.wfile.write(f"{tag} OK LOGOUT completed\r\n".encode())
                self.wfile.flush()
                break
            else:
                self.wfile.write(f"{tag} BAD Unknown command\r\n".encode())
            self.wfile.flush()


class _MiniImapTcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self, mailboxes: dict[str, dict[str, Any]]) -> None:
        self.mailboxes = mailboxes
        super().__init__(("127.0.0.1", 0), _MiniImapHandler)


def test_real_imaplib_tcp_wire_list_utf7_batched_fetch_and_append() -> None:
    """Exercise real stdlib `imaplib.IMAP4` over localhost TCP with UTF-7, batched UID FETCH, and APPEND."""
    eml1 = make_eml(subject="Wire 1", message_id="<w1@example.com>")
    eml2 = make_eml(subject="Wire 2", message_id="<w2@example.com>")
    server = _MiniImapTcpServer(
        {
            "INBOX": {
                "attrs": ("\\Inbox",),
                "messages": [
                    {"uid": 1, "raw": eml1, "flags": "\\Seen", "date": "15-Jan-2026 10:00:00 +0000"},
                    {"uid": 2, "raw": eml2, "flags": "\\Seen \\Flagged", "date": "15-Jan-2026 11:00:00 +0000"},
                ],
            },
            "Zażółć": {"attrs": (), "messages": []},
        }
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host = str(server.server_address[0])
    port = int(server.server_address[1])
    try:
        imap = imaplib.IMAP4(host, port, timeout=5.0)
        try:
            st_login, _ = imap.login("alice@example.com", "pw")
            assert st_login == "OK"

            # Real UTF-7 LIST decoding over wire!
            mbs = list_selectable_mailboxes(imap)
            names = [m.name for m in mbs]
            assert "INBOX" in names and "Zażółć" in names

            # Real SELECT + UIDVALIDITY + UID SEARCH ALL over wire!
            uids, uv = fetch_all_uids_and_uidvalidity(imap, "INBOX")
            assert uids == [1, 2]
            assert uv == "4242"

            # Real batched UID FETCH 1,2 over wire!
            st_fetch, data = imap.uid("fetch", "1,2", "(UID RFC822.SIZE FLAGS INTERNALDATE BODY.PEEK[])")
            assert st_fetch == "OK"
            parsed = parse_batch_fetch_responses(data)
            assert len(parsed) == 2
            assert parsed[0].uid == 1 and parsed[0].message_bytes == eml1
            assert parsed[1].uid == 2 and parsed[1].message_bytes == eml2

            # Real APPEND with CRLF normalization + INTERNALDATE over wire!
            eml3 = b"Subject: Appended\nMessage-ID: <w3@example.com>\n\nLine1\nLine2\n"
            wire = imap_wire_bytes(eml3)
            st_app, _ = imap.append('"INBOX"', "(\\Seen)", internaldate_for_append("15-Jan-2026 10:00:00 +0000"), wire)
            assert st_app == "OK"
            uids_after, _ = fetch_all_uids_and_uidvalidity(imap, "INBOX")
            assert uids_after == [1, 2, 3]
        finally:
            try:
                with contextlib.suppress(Exception):
                    imap.logout()
            finally:
                with contextlib.suppress(Exception):
                    imap.shutdown()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
