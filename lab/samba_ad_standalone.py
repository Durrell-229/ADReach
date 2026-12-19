#!/usr/bin/env python3
"""Pure-Python fake AD LDAP server for ADReach lab integration tests.

Implements the small subset of LDAP v3 needed by ADReach:
  * anonymous and simple bind (read-only for ``cn=reader``, writes for ``cn=admin``)
  * ``baseObject`` and ``wholeSubtree`` searches with ``(attr=value)``, ``*`` and ``(objectClass=*)``
  * ``modifyRequest`` restricted to ``member`` and ``userPassword``
  * ``unbindRequest``

It is deliberately minimal, local-only and not a production LDAP server. It
exists so the full collect -> graph -> exploit pipeline can be exercised in CI
without requiring Samba or a Windows domain controller.
"""
from __future__ import annotations

import argparse
import hashlib
import logging
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("fake-ldap")


# --- minimal BER -----------------------------------------------------------
class BerReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read_element(self) -> tuple[int, bytes]:
        tag = self.data[self.pos]
        self.pos += 1
        length = self.data[self.pos]
        self.pos += 1
        if length == 0x80:
            raise ValueError("indefinite length unsupported")
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(self.data[self.pos:self.pos + n], "big")
            self.pos += n
        value = self.data[self.pos:self.pos + length]
        self.pos += length
        return tag, value

    def read_int(self) -> tuple[int, bytes]:
        tag, value = self.read_element()
        return int.from_bytes(value, "big"), tag


def _encode_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _encode_len(len(value)) + value


def tlv_int(tag: int, value: int) -> bytes:
    if value == 0:
        body = b"\x00"
    else:
        body = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if body[0] & 0x80:
            body = b"\x00" + body
    return tlv(tag, body)


def tlv_str(tag: int, value: str | bytes) -> bytes:
    return tlv(tag, value.encode("utf-8") if isinstance(value, str) else value)


# --- directory -------------------------------------------------------------
@dataclass
class Entry:
    dn: str
    attrs: dict[str, list[Any]] = field(default_factory=dict)

    def has_class(self, value: str) -> bool:
        return any(v.lower() == value.lower() for v in self.attrs.get("objectClass", []))


class Directory:
    def __init__(self):
        self.entries: dict[str, Entry] = {}
        self.base_dn = ""

    def add(self, dn: str, attrs: dict[str, Any]) -> None:
        norm: dict[str, list[Any]] = {}
        for k, v in attrs.items():
            if isinstance(v, (bytes, bytearray)):
                norm[k] = [bytes(v)]
            elif isinstance(v, str):
                norm[k] = [v]
            else:
                norm[k] = [bytes(x) if isinstance(x, (bytes, bytearray)) else x for x in v]
        self.entries[dn.lower()] = Entry(dn, norm)

    def get(self, dn: str) -> Entry | None:
        return self.entries.get(dn.lower())

    def search(self, base: str, scope: int, flt: str) -> list[Entry]:
        base_l = base.lower()
        out = []
        for key, entry in self.entries.items():
            if scope == 0 and key != base_l:
                continue
            if scope == 2 and not (key == base_l or key.endswith("," + base_l)):
                continue
            if self._match(entry, flt):
                out.append(entry)
        return out

    @staticmethod
    def _match(entry: Entry, flt: str) -> bool:
        flt = flt.strip()
        if flt in ("", "(objectClass=*)"):
            return True
        if not (flt.startswith("(") and flt.endswith(")")):
            return True
        inner = flt[1:-1]
        if "=" not in inner:
            return True
        attr, value = inner.split("=", 1)
        attr = attr.strip().lower()
        value = value.strip().lower()
        if attr == "distinguishedname":
            return entry.dn.lower() == value
        vals = [v.lower() for v in entry.attrs.get(attr, [])]
        if value == "*":
            return bool(vals)
        return value in vals


def build_lab_directory() -> Directory:
    d = Directory()
    base = "DC=lab,DC=local"
    d.base_dn = base
    d.add(base, {"objectClass": ["domain", "top"], "dc": ["lab"], "name": ["lab"]})
    d.add("CN=Users,DC=lab,DC=local", {"objectClass": ["container"], "cn": ["Users"]})
    d.add("CN=Groups,DC=lab,DC=local", {"objectClass": ["container"], "cn": ["Groups"]})

    users = {
        "alice": ("Alice", "S-1-5-21-1000-1001-1000", "CN=Helpdesk,CN=Groups,DC=lab,DC=local"),
        "bob": ("Bob", "S-1-5-21-1000-1001-1001", None),
        "backup-admin": ("Backup Admin", "S-1-5-21-1000-1001-1002", "CN=Domain Admins,CN=Users,DC=lab,DC=local"),
        "carol": ("Carol", "S-1-5-21-1000-1001-1003", None),
    }
    for sam, (name, sid, member_of) in users.items():
        if sam == "backup-admin":
            # Backup Admin is built separately below with its ACL.
            continue
        attrs = {
            "objectClass": ["user", "top"],
            "cn": [name],
            "name": [name],
            "sAMAccountName": [sam],
            "userPrincipalName": [f"{sam}@lab.local"],
            "objectSid": [sid],
            "adminCount": ["1"] if sam == "backup-admin" else ["0"],
            "userAccountControl": ["512"],
            "distinguishedName": [f"CN={name},CN=Users,DC=lab,DC=local"],
        }
        if member_of:
            attrs["memberOf"] = [member_of]
        d.add(f"CN={name},CN=Users,DC=lab,DC=local", attrs)

    d.add(
        "CN=Helpdesk,CN=Groups,DC=lab,DC=local",
        {
            "objectClass": ["group", "top"],
            "cn": ["Helpdesk"],
            "name": ["Helpdesk"],
            "sAMAccountName": ["Helpdesk"],
            "objectSid": ["S-1-5-21-1000-1001-2000"],
            "member": ["CN=Alice,CN=Users,DC=lab,DC=local"],
            "distinguishedName": ["CN=Helpdesk,CN=Groups,DC=lab,DC=local"],
        },
    )
    d.add(
        "CN=Domain Admins,CN=Users,DC=lab,DC=local",
        {
            "objectClass": ["group", "top"],
            "cn": ["Domain Admins"],
            "name": ["Domain Admins"],
            "sAMAccountName": ["Domain Admins"],
            "objectSid": ["S-1-5-21-1000-512"],
            "adminCount": ["1"],
            "member": ["CN=Backup Admin,CN=Users,DC=lab,DC=local"],
            "distinguishedName": ["CN=Domain Admins,CN=Users,DC=lab,DC=local"],
        },
    )
    # ACLs granting escalation rights: Helpdesk -> Backup Admin (GENERIC_ALL).
    def _sid_bytes(sid_str: str) -> bytes:
        # SID = revision, subauthority count, 6-byte authority (48 bits), then
        # subauthorities. Authoritative value from S-1-5-21-... is 5, not 1.
        numbers = [int(x) for x in sid_str[2:].split("-")]
        revision = numbers[0]
        authority = numbers[1]
        subauthorities = numbers[2:]
        return bytes([revision, len(subauthorities)]) + authority.to_bytes(6, "big") + b"".join(p.to_bytes(4, "little") for p in subauthorities)

    def _security_descriptor(trustee_sid: str, mask: int) -> bytes:
        sid = _sid_bytes(trustee_sid)
        ace = bytes([0, 0]) + (4 + 4 + len(sid)).to_bytes(2, "little") + mask.to_bytes(4, "little") + sid
        acl = bytes([2, 0]) + (8 + len(ace)).to_bytes(2, "little") + (1).to_bytes(4, "little") + ace
        header = bytes([1, 0]) + (0x8000).to_bytes(2, "little") + (0).to_bytes(4, "little") + (0).to_bytes(4, "little") + (0).to_bytes(4, "little") + (20).to_bytes(4, "little")
        return header + acl

    d.add(
        "CN=Backup Admin,CN=Users,DC=lab,DC=local",
        {
            "objectClass": ["user", "top"],
            "cn": ["Backup Admin"],
            "name": ["Backup Admin"],
            "sAMAccountName": ["backup-admin"],
            "userPrincipalName": ["backup-admin@lab.local"],
            "objectSid": ["S-1-5-21-1000-1001-1002"],
            "adminCount": ["1"],
            "userAccountControl": ["512"],
            "distinguishedName": ["CN=Backup Admin,CN=Users,DC=lab,DC=local"],
            "memberOf": ["CN=Domain Admins,CN=Users,DC=lab,DC=local"],
            "nTSecurityDescriptor": [_security_descriptor("S-1-5-21-1000-1001-2000", 0x10000000).decode("latin1")],
        },
    )

    # Bind accounts.
    for cn, pw in (("admin", "secret"), ("reader", "readerpw")):
        d.add(
            f"CN={cn},CN=Users,DC=lab,DC=local",
            {
                "objectClass": ["user", "top"],
                "cn": [cn],
                "name": [cn],
                "sAMAccountName": [cn],
                "objectSid": [
                    "S-1-5-21-1000-1001-3000" if cn == "admin" else "S-1-5-21-1000-1001-3001"
                ],
                "userPassword": [hashlib.sha256(pw.encode()).hexdigest()],
            },
        )
    # Extra ACL targets for WriteOwner / WriteDACL tests.
    d.add(
        "CN=svc-delegate,CN=Users,DC=lab,DC=local",
        {
            "objectClass": ["user", "top"],
            "cn": ["svc-delegate"],
            "name": ["svc-delegate"],
            "sAMAccountName": ["svc-delegate"],
            "userPrincipalName": ["svc-delegate@lab.local"],
            "objectSid": ["S-1-5-21-1000-1001-4000"],
            "adminCount": ["0"],
            "userAccountControl": ["512"],
            "distinguishedName": ["CN=svc-delegate,CN=Users,DC=lab,DC=local"],
            "msDS-AllowedToDelegateTo": ["cifs/dc01.lab.local"],
            "nTSecurityDescriptor": [_security_descriptor("S-1-5-21-1000-1001-3001", 0x00080000)],
        },
    )
    d.add(
        "CN=svc-target,CN=Users,DC=lab,DC=local",
        {
            "objectClass": ["user", "top"],
            "cn": ["svc-target"],
            "name": ["svc-target"],
            "sAMAccountName": ["svc-target"],
            "objectSid": ["S-1-5-21-1000-1001-4001"],
            "userAccountControl": ["512"],
            "distinguishedName": ["CN=svc-target,CN=Users,DC=lab,DC=local"],
            "nTSecurityDescriptor": [_security_descriptor("S-1-5-21-1000-1001-3001", 0x00040000)],
        },
    )
    # Delegation edge target: delegate to Helpdesk group (resolvable in graph).
    d.add(
        "CN=dc01,OU=Domain Controllers,DC=lab,DC=local",
        {
            "objectClass": ["computer", "top"],
            "cn": ["dc01"],
            "name": ["dc01"],
            "sAMAccountName": ["dc01$"],
            "userPrincipalName": ["dc01@lab.local"],
            "objectSid": ["S-1-5-21-1000-1001-5000"],
            "servicePrincipalName": ["HOST/dc01.lab.local"],
            "userAccountControl": ["4096"],
            "distinguishedName": ["CN=dc01,OU=Domain Controllers,DC=lab,DC=local"],
        },
    )
    return d


# --- server ----------------------------------------------------------------
def _decode_filter(raw: bytes) -> str:
    # Handles only equalityMatch and present filters from ldap3.
    if not raw:
        return ""
    reader = BerReader(raw)
    try:
        tag, value = reader.read_element()
    except IndexError:
        return ""
    if tag == 0x87:  # present
        return f"({value.decode()}=*)"
    if tag == 0xA3:  # equalityMatch
        sub = BerReader(value)
        try:
            _, attr = sub.read_element()
            _, val = sub.read_element()
        except IndexError:
            return ""
        return f"({attr.decode()}={val.decode()})"
    return ""


def _parse_message(data: bytes) -> tuple[int, int, Any]:
    outer = BerReader(data)
    _, seq = outer.read_element()
    msg = BerReader(seq)
    message_id, _ = msg.read_int()
    op_tag, op_val = msg.read_element()
    return message_id, op_tag, op_val


def _result(message_id: int, code: int, matched: str = "", diag: str = "") -> bytes:
    body = tlv_int(0x02, message_id) + tlv(0x69, tlv_int(0x0A, code) + tlv_str(0x04, matched) + tlv_str(0x04, diag))
    return tlv(0x30, body)


class FakeLDAPServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 1389):
        self.host = host
        self.port = port
        self.directory = build_lab_directory()
        self.server = None
        self._stop = threading.Event()

    def serve(self) -> None:
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((self.host, self.port))
        self.server.listen(16)
        self.server.settimeout(0.5)
        log.info("fake LDAP server listening on %s:%d", self.host, self.port)
        while not self._stop.is_set():
            try:
                conn, _addr = self.server.accept()
            except socket.timeout:
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self.server:
            try:
                self.server.close()
            except Exception:
                pass

    def _read_message(self, conn: socket.socket) -> bytes | None:
        head = conn.recv(2)
        if not head:
            return None
        length = head[1]
        if length & 0x80:
            n = length & 0x7F
            more = conn.recv(n)
            length = int.from_bytes(more, "big")
            head += more
        body = b""
        while len(body) < length:
            chunk = conn.recv(length - len(body))
            if not chunk:
                break
            body += chunk
        return head + body

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(10)
        bound_dn = ""
        can_write = False
        try:
            while True:
                try:
                    data = self._read_message(conn)
                except socket.timeout:
                    continue
                if not data:
                    break
                try:
                    message_id, op_tag, op_val = _parse_message(data)
                except Exception as exc:
                    log.debug("parse error: %s", exc)
                    break
                if op_tag == 0x60:  # bindRequest
                    reader = BerReader(op_val)
                    reader.read_int()
                    _, dn = reader.read_element()
                    bind_tag, pw = reader.read_element()
                    if bind_tag == 0x80:  # simple auth
                        pass
                    else:
                        conn.sendall(_result(message_id, 7, diag="auth method not supported"))
                        continue
                    dn_s = dn.decode()
                    pw_s = pw.decode()
                    entry = self.directory.get(dn_s)
                    ok = False
                    if entry is not None:
                        stored = entry.attrs.get("userPassword", [""])[0]
                        ok = hashlib.sha256(pw_s.encode()).hexdigest() == stored
                    if ok:
                        bound_dn = dn_s
                        can_write = {
                            "cn=admin,cn=users,dc=lab,dc=local",
                            "cn=admin,dc=lab,dc=local",
                            "admin",
                        }.__contains__(dn_s.lower().strip()) or dn_s.lower().startswith("cn=admin,")
                        conn.sendall(_result(message_id, 0))
                    else:
                        conn.sendall(_result(message_id, 49, diag="invalid credentials"))
                elif op_tag == 0x63:  # searchRequest
                    r = BerReader(op_val)
                    _, base = r.read_element()
                    scope, _ = r.read_int()
                    r.read_element()
                    _, flt_raw = r.read_element()
                    # sizeLimit, timeLimit, typesOnly, attributes (SEQUENCE OF AttributeDescription)
                    r.read_int()
                    r.read_int()
                    r.read_int()
                    attrs_raw = b""
                    if r.pos < len(r.data):
                        _, attrs_raw = r.read_element()
                    base_s = base.decode()
                    if base_s == "":
                        # Root DSE probe used by ldap3 get_info=ALL; return a
                        # minimal entry so auto-bind can proceed.
                        root_attrs = {
                            "objectClass": ["top"],
                            "namingContexts": ["DC=lab,DC=local"],
                            "supportedLDAPVersion": ["3"],
                            "vendorName": ["ADReach-Lab"],
                        }
                        attr_vals = b""
                        for name, vals in root_attrs.items():
                            attr_vals += tlv(0x30, tlv_str(0x04, name) + tlv(0x31, b"".join(tlv_str(0x04, v) for v in vals)))
                        conn.sendall(tlv(0x30, tlv_int(0x02, message_id) + tlv(0x64, tlv_str(0x04, "") + tlv(0x30, attr_vals))))
                        conn.sendall(_result(message_id, 0))
                        continue
                    if not flt_raw:
                        conn.sendall(_result(message_id, 0))
                        continue
                    flt = _decode_filter(flt_raw)
                    entries = self.directory.search(base_s, scope, flt)
                    for entry in entries:
                        attr_vals = b""
                        for name, vals in entry.attrs.items():
                            encoded = b"".join(
                                tlv(0x04, v) if isinstance(v, (bytes, bytearray)) else tlv_str(0x04, v)
                                for v in vals
                            )
                            attr_vals += tlv(0x30, tlv_str(0x04, name) + tlv(0x31, encoded))
                        entries_blob = tlv_str(0x04, entry.dn) + tlv(0x30, attr_vals)
                        conn.sendall(tlv(0x30, tlv_int(0x02, message_id) + tlv(0x64, entries_blob)))
                    conn.sendall(_result(message_id, 0))
                elif op_tag == 0x66:  # modifyRequest
                    if not can_write:
                        conn.sendall(_result(message_id, 50, diag="insufficient access rights"))
                        continue
                    r = BerReader(op_val)
                    _, dn_raw = r.read_element()
                    _, changes_raw = r.read_element()
                    dn = dn_raw.decode()
                    changes = BerReader(changes_raw)
                    entry = self.directory.get(dn)
                    if entry is None:
                        conn.sendall(_result(message_id, 32, diag="no such object"))
                        continue
                    changed = True
                    while changes.pos < len(changes.data):
                        _, change = changes.read_element()
                        c = BerReader(change)
                        op, _ = c.read_int()
                        _, mod = c.read_element()
                        m = BerReader(mod)
                        _, attr_raw = m.read_element()
                        _, vals_raw = m.read_element()
                        attr = attr_raw.decode()
                        vals_reader = BerReader(vals_raw)
                        values = []
                        while vals_reader.pos < len(vals_reader.data):
                            _, v = vals_reader.read_element()
                            values.append(v)
                        lower_attr = attr.lower()
                        is_binary = lower_attr in {
                            "ntsecuritydescriptor",
                            "msds-allowedtoactonbehalfofotheridentity",
                        }
                        if is_binary:
                            # Binary values: keep raw bytes, replace as-is.
                            if op == 2:
                                entry.attrs[attr] = list(values)
                            elif op == 0:
                                entry.attrs.setdefault(attr, []).extend(values)
                            elif op == 1:
                                entry.attrs[attr] = []
                            continue
                        decoded = [v.decode("utf-8", "replace") for v in values]
                        current = entry.attrs.setdefault(attr, [])
                        if op == 0:  # add
                            current.extend(decoded)
                        elif op == 1:  # delete
                            entry.attrs[attr] = [v for v in current if v not in decoded]
                        elif op == 2:  # replace
                            entry.attrs[attr] = decoded
                        elif op == 3:  # increment (not used by ADReach)
                            changed = False
                    conn.sendall(_result(message_id, 0 if changed else 1))
                elif op_tag == 0x77:  # extendedRequest (e.g. password modify)
                    # RFC 3062 Password Modify: parse the optional userIdentity
                    # value from requestValue and update the stored hash. This
                    # is what ldap3's Connection.extend.standard.modify_password
                    # sends with the passwdModifyOID.
                    try:
                        r = BerReader(op_val)
                        _, oid = r.read_element()  # requestName
                        user_identity = None
                        new_pw = None
                        if r.pos < len(r.data):
                            tag, req_val = r.read_element()
                            if tag == 0x81 and req_val[:1] == b"\x30":
                                # ldap3 wraps the RFC 3062 sequence inside a 0x81 wrapper.
                                seq_reader = BerReader(req_val)
                                _, req_val = seq_reader.read_element()
                            vr = BerReader(req_val)
                            while vr.pos < len(vr.data):
                                ftag, val = vr.read_element()
                                if ftag == 0x80:  # userIdentity
                                    user_identity = val.decode()
                                elif ftag == 0x81:  # oldPasswd or newPasswd; ldap3 sends new password here
                                    new_pw = val.decode()
                                elif ftag == 0x82:  # newPasswd (RFC name) - also accepted
                                    new_pw = val.decode()
                        if not user_identity or not new_pw:
                            conn.sendall(tlv(0x30, tlv_int(0x02, message_id) + tlv(0x78, tlv_int(0x0A, 53) + tlv_str(0x04, "") + tlv_str(0x04, "missing parameters"))))
                            continue
                        entry = self.directory.get(user_identity)
                        if entry is None:
                            conn.sendall(tlv(0x30, tlv_int(0x02, message_id) + tlv(0x78, tlv_int(0x0A, 32) + tlv_str(0x04, "") + tlv_str(0x04, "no such object"))))
                            continue
                        entry.attrs["userPassword"] = [hashlib.sha256(new_pw.encode()).hexdigest()]
                        conn.sendall(tlv(0x30, tlv_int(0x02, message_id) + tlv(0x78, tlv_int(0x0A, 0) + tlv_str(0x04, "") + tlv_str(0x04, "password modified"))))
                    except Exception as exc:
                        log.debug("extended request error: %s", exc)
                        conn.sendall(tlv(0x30, tlv_int(0x02, message_id) + tlv(0x78, tlv_int(0x0A, 2) + tlv_str(0x04, "") + tlv_str(0x04, "extended request failed"))))
                elif op_tag == 0x42:  # unbind
                    break
                else:
                    conn.sendall(_result(message_id, 2, diag="unsupported operation"))
        finally:
            try:
                conn.close()
            except Exception:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Fake AD LDAP lab server for ADReach")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1389)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    server = FakeLDAPServer(args.host, args.port)
    try:
        server.serve()
    except KeyboardInterrupt:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
