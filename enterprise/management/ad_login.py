"""Authenticate explicitly mapped AD operators with certificate-validated LDAPS."""
import os

from ldap3 import Connection
from ldap3.core.exceptions import LDAPException

from ad_sync import read_directory, sid_string


def verify_ad(sid, password):
    if not password or os.environ.get("YESDESK_AD_LOGIN") != "1":
        return False

    try:
        parts = [int(part) for part in sid.split("-")[2:]]
        binary = bytes([1, len(parts) - 1]) + parts[0].to_bytes(6, "big")
        binary += b"".join(part.to_bytes(4, "little") for part in parts[1:])
    except (ValueError, OverflowError, IndexError):
        return False
    escaped = "".join(f"\\{byte:02x}" for byte in binary)

    def verify(client, base, _rules):
        active_user = (
            f"(&(objectCategory=person)(objectClass=user)(objectSid={escaped})"
            "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        )
        if not client.search(base, active_user, attributes=["objectSid"], size_limit=2):
            return False
        entries = [entry for entry in client.response if entry["type"] == "searchResEntry"]
        if len(entries) != 1 or sid_string(entries[0]["raw_attributes"]["objectSid"][0]) != sid:
            return False
        account = Connection(client.server, user=entries[0]["dn"], password=password,
                             auto_referrals=False, read_only=True, receive_timeout=5)
        try:
            return account.bind()
        finally:
            if not account.closed:
                account.unbind()

    try:
        return read_directory(verify)
    except (LDAPException, OSError, ValueError, OverflowError, KeyError):
        return False
