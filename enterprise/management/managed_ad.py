"""Live, certificate-validated Active Directory checks for the managed rollout."""
from functools import lru_cache
import os
import time
from uuid import UUID

from ldap3 import Connection
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from ad_sync import dn_parts, normalized, read_directory, sid_string


ADMIN_GROUP = "YESDesk-IT-Admins"
DOMAIN = "mcm.ru"
DOMAIN_DN = "DC=mcm,DC=ru"
IN_CHAIN = "1.2.840.113556.1.4.1941"
ENABLED = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
LOOKUP_ERRORS = (LDAPException, OSError, ValueError, KeyError, IndexError, TypeError, OverflowError)


def rollout():
    value = os.getenv("YESDESK_MANAGED_ACCESS", "off")
    if value not in ("off", "domain"):
        raise ValueError("YESDESK_MANAGED_ACCESS must be off or domain")
    if value == "domain":
        domain = normalized(dn_parts(DOMAIN_DN))
        base = normalized(dn_parts(os.environ["YESDESK_AD_BASE"]))
        ou = normalized(dn_parts(os.environ["YESDESK_MANAGED_COMPUTER_OU"]))
        if (base[:len(domain)] != domain or ou[:len(base)] != base or len(ou) <= len(domain)
                or any(len(rdn) != 1 or rdn[0][0] != "ou" for rdn in ou[len(domain):])):
            raise ValueError("Configure a managed computer OU within the mcm.ru directory snapshot")
    return value


def unique(client, base, query, attributes):
    client.search(base, query, attributes=attributes, size_limit=2, time_limit=3)
    entries = [item for item in client.response if item["type"] == "searchResEntry"]
    return entries[0] if len(entries) == 1 else None


def group_dn(client, base, name):
    group = unique(client, base,
                   "(&(objectCategory=group)"
                   "(groupType:1.2.840.113556.1.4.803:=2147483648)"
                   f"(sAMAccountName={escape_filter_chars(name)}))", ["objectGUID"])
    return escape_filter_chars(group["dn"]) if group else None


def sid_filter(sid):
    revision, authority, *subauthorities = map(int, sid.removeprefix("S-").split("-"))
    binary = bytes([revision, len(subauthorities)]) + authority.to_bytes(6, "big")
    binary += b"".join(part.to_bytes(4, "little") for part in subauthorities)
    return "".join(f"\\{byte:02x}" for byte in binary)


def operator_lookup(identity_filter, password=None):
    if rollout() == "off":
        return None

    def lookup(client, base, _rules):
        group = group_dn(client, DOMAIN_DN, ADMIN_GROUP)
        if not group:
            return None
        entry = unique(client, DOMAIN_DN, "(&(objectCategory=person)(objectClass=user)"
                       f"{ENABLED}{identity_filter}(memberOf:{IN_CHAIN}:={group}))",
                       ["objectSid", "displayName", "sAMAccountName"])
        if not entry:
            return None
        if password is not None:
            if not password:
                return None
            account = Connection(client.server, user=entry["dn"], password=password,
                                 auto_referrals=False, read_only=True, receive_timeout=5)
            try:
                if not account.bind():
                    return None
            finally:
                if not account.closed:
                    account.unbind()
                elif account.socket is not None:
                    account.socket.close()
        attributes = entry["attributes"]
        return (sid_string(entry["raw_attributes"]["objectSid"][0]),
                str(attributes["displayName"] or attributes["sAMAccountName"])[:128])

    try:
        return read_directory(lookup, timeout=1)
    except LOOKUP_ERRORS:
        return None


def authenticate_operator(login, password):
    if login.endswith("@mcm.ru"):
        login = login.removesuffix("@mcm.ru")
    if not login or "@" in login or "\\" in login:
        return None
    return operator_lookup(f"(sAMAccountName={escape_filter_chars(login)})", password)


@lru_cache(maxsize=2048)
def cached_operator_allowed(sid, time_bucket):
    return operator_lookup(f"(objectSid={sid_filter(sid)})") is not None


def operator_allowed(sid):
    return rollout() != "off" and cached_operator_allowed(sid, int(time.monotonic()) // 5)


def computer_scope(account_name, fqdn, sid):
    if rollout() == "off" or not fqdn.endswith("." + DOMAIN):
        return None

    def lookup(client, base, _rules):
        entry = unique(client, base, "(&(objectCategory=computer)(objectClass=computer)"
                       f"{ENABLED}(userAccountControl:1.2.840.113556.1.4.803:=4096)"
                       f"(sAMAccountName={escape_filter_chars(account_name)})"
                       f"(dNSHostName={escape_filter_chars(fqdn)})(objectSid={sid_filter(sid)}))",
                       ["objectGUID"])
        if entry:
            ou = normalized(dn_parts(os.environ["YESDESK_MANAGED_COMPUTER_OU"]))
            parent = normalized(dn_parts(entry["dn"]))[:-1]
            return UUID(bytes_le=entry["raw_attributes"]["objectGUID"][0]), parent[:len(ou)] == ou

    try:
        return read_directory(lookup, timeout=5)
    except LOOKUP_ERRORS:
        return None


def device_lease(db, device_id, agent_hash, public_key=None):
    return db.execute(
        """SELECT 1 FROM managed_device_leases m JOIN ad_workstations a ON a.object_id=m.ad_id
           JOIN devices d ON d.id=m.device_id
           WHERE m.device_id=%(device)s AND m.agent_hash=%(agent)s AND m.valid_until>clock_timestamp()
             AND a.account_enabled AND a.computer_sid=d.computer_sid AND a.dns_name=d.dns_name
             AND d.dns_name LIKE '%%.mcm.ru'
             AND (%(key)s::bytea IS NULL OR m.public_key=%(key)s)""",
        dict(device=device_id, agent=agent_hash, key=public_key),
    ).fetchone() is not None
