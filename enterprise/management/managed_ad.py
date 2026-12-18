"""Live, certificate-validated Active Directory checks for the managed rollout."""
import os
import re
from uuid import UUID

from ldap3 import BASE, Connection
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from ad_sync import dn_parts, normalized, organizational_path, read_directory, sid_string


def session_permissions(user):
    """Only permissions established by the authenticated AD + MFA session."""
    return user.get("permissions", ()) if user.get("managed_ad") and user.get("ad_mfa") else ()


OPERATOR_GROUPS = {
    "workstations": ("YESDESK_AD_WORKSTATION_GROUP", "YESDesk-IT-Admins"),
    "deployment": ("YESDESK_AD_DEPLOYMENT_GROUP", "YESDesk-Deployment-Admins"),
    "servers": ("YESDESK_AD_SERVER_GROUP", "YESDesk-Server-Admins"),
}
ACTIVE_ROLES = frozenset(OPERATOR_GROUPS)
IT_PERMISSIONS = {"windows_files", "windows_terminal", "windows_security", "audit"}
DOMAIN = "mcm.ru"
DOMAIN_DN = "DC=mcm,DC=ru"
ENABLED = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
ACCOUNT_DISABLED = 0x0002
INTERDOMAIN_TRUST_ACCOUNT = 0x0800
WORKSTATION_TRUST_ACCOUNT = 0x1000
SERVER_TRUST_ACCOUNT = 0x2000
PARTIAL_SECRETS_ACCOUNT = 0x04000000  # Read-only domain controller.
EXCLUDED_ACCOUNT_FLAGS = (
    ACCOUNT_DISABLED | INTERDOMAIN_TRUST_ACCOUNT | SERVER_TRUST_ACCOUNT | PARTIAL_SECRETS_ACCOUNT
)
SERVER_OUS = {"server", "servers", "domain controllers"}
INFRASTRUCTURE_OU = re.compile(
    r"(?:^|[^\w])(?:servers?|domain[ -]+controllers?|nas|hypervisors?|hyper[ -]?v|vmware|esxi?|"
    r"сервер\w*|контроллер\w*[ -]+домен\w*|гипервизор\w*|виртуализац\w*)(?:$|[^\w])",
    re.IGNORECASE,
)


def workstation_policy_ou(path):
    return not any(INFRASTRUCTURE_OU.search(unit.replace("_", " ")) for unit in path)
WINDOWS_CLIENT_OS = re.compile(rb"windows (?:10|11)(?: .+)?")
LOOKUP_ERRORS = (LDAPException, OSError, ValueError, KeyError, IndexError, TypeError, OverflowError)


class DirectoryUnavailable(Exception):
    """AD could not determine the operator's entitlement."""


def rollout():
    value = os.getenv("YESDESK_MANAGED_ACCESS", "off")
    if value not in ("off", "domain"):
        raise ValueError("YESDESK_MANAGED_ACCESS must be off or domain")
    if value == "domain":
        base = normalized(dn_parts(os.environ["YESDESK_AD_BASE"]))
        if base != normalized(dn_parts(DOMAIN_DN)):
            raise ValueError("Configure the mcm.ru domain root as YESDESK_AD_BASE")
    return value


def ad_only():
    value = os.getenv("YESDESK_AD_ONLY", "0")
    if value not in ("0", "1"):
        raise ValueError("YESDESK_AD_ONLY must be 0 or 1")
    return value == "1"


def unique(client, base, query, attributes):
    client.search(base, query, attributes=attributes, size_limit=2, time_limit=3)
    entries = [item for item in client.response if item["type"] == "searchResEntry"]
    return entries[0] if len(entries) == 1 else None


def entitlement_entries(client, base, query, attributes, *, scope=None, limit):
    options = {} if scope is None else {"search_scope": scope}
    client.search(base, query, attributes=attributes, size_limit=limit, time_limit=3, **options)
    if (client.result or {}).get("result") != 0:
        raise ValueError("Incomplete operator authorization search")
    return [entry for entry in client.response if entry["type"] == "searchResEntry"]


def single_value(raw, attribute):
    values = raw[attribute]
    if len(values) != 1:
        raise ValueError(f"Invalid AD {attribute}")
    return values[0]


def security_roles(client, base, dn, object_sid):
    groups = {}
    for role, (variable, default) in OPERATOR_GROUPS.items():
        name = os.getenv(variable, default).strip().casefold()
        if name:
            if name in groups:
                raise ValueError("Administrative groups must be distinct")
            groups[name] = {role}
    if not groups:
        return set()

    names = "".join(f"(sAMAccountName={escape_filter_chars(name)})" for name in groups)
    entries = entitlement_entries(
        client, base, f"(&(objectCategory=group)(groupType:1.2.840.113556.1.4.803:=2147483648)(|{names}))",
        ["sAMAccountName", "objectSid"], limit=len(groups) + 1,
    )
    group_roles = {}
    seen = set()
    for entry in entries:
        raw = entry["raw_attributes"]
        name = single_value(raw, "sAMAccountName").decode("utf-8").casefold()
        sid = sid_string(single_value(raw, "objectSid"))
        if name in seen or name not in groups or sid in group_roles:
            raise ValueError("Ambiguous AD security group")
        seen.add(name)
        group_roles[sid] = groups[name]
    if not group_roles:
        return set()

    # tokenGroups is computed by AD for a BASE lookup and includes transitive
    # security membership. Recheck the account binding and enabled state there.
    accounts = entitlement_entries(
        client, dn, f"(&(objectCategory=person)(objectClass=user){ENABLED}(objectSid={sid_filter(object_sid)}))",
        ["tokenGroups"], scope=BASE, limit=1,
    )
    if not accounts:
        return set()
    raw = accounts[0]["raw_attributes"]
    if not raw.get("tokenGroups") or any(key.lower().startswith("tokengroups;") for key in raw):
        raise ValueError("Incomplete AD tokenGroups")
    roles = set()
    for raw_sid in raw["tokenGroups"]:
        roles.update(group_roles.get(sid_string(raw_sid), ()))
    if "workstations" in roles:
        roles.update(IT_PERMISSIONS)
    return roles


def sid_filter(sid):
    revision, authority, *subauthorities = map(int, sid.removeprefix("S-").split("-"))
    binary = bytes([revision, len(subauthorities)]) + authority.to_bytes(6, "big")
    binary += b"".join(part.to_bytes(4, "little") for part in subauthorities)
    return "".join(f"\\{byte:02x}" for byte in binary)


def operator_lookup(identity_filter, password=None):
    if rollout() == "off":
        return None

    def lookup(client, base, _rules):
        entries = entitlement_entries(
            client, base, f"(&(objectCategory=person)(objectClass=user){ENABLED}{identity_filter})",
            ["objectSid", "displayName", "sAMAccountName"], limit=2,
        )
        if len(entries) != 1:
            return None
        entry = entries[0]
        raw = entry["raw_attributes"]
        sid = sid_string(single_value(raw, "objectSid"))
        roles = security_roles(client, base, entry["dn"], sid)
        if not roles & ACTIVE_ROLES:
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
        # LDAP without schema metadata may expose even single-valued attributes
        # as lists. Read the raw values, not their Python list representation.
        logins = raw.get("sAMAccountName", [])
        names = raw.get("displayName", [])
        if len(logins) != 1 or len(names) > 1:
            raise ValueError("Invalid operator identity attributes")
        login = logins[0].decode("utf-8").strip().lower()
        if not login:
            raise ValueError("Empty operator login")
        display_name = names[0].decode("utf-8").strip() if names else ""
        return (sid, (display_name or login)[:128], login), roles

    try:
        return read_directory(lookup, timeout=1)
    except LOOKUP_ERRORS as error:
        raise DirectoryUnavailable(type(error).__name__) from error


def authenticate_operator(login, password):
    if login.endswith("@mcm.ru"):
        login = login.removesuffix("@mcm.ru")
    if not login or "@" in login or "\\" in login:
        return None
    try:
        result = operator_lookup(f"(sAMAccountName={escape_filter_chars(login)})", password)
        return result[0] if result else None
    except DirectoryUnavailable:
        return None


def operator_roles(sid):
    if not sid:
        return set()
    try:
        identity_filter = f"(objectSid={sid_filter(sid)})"
    except (ValueError, TypeError, OverflowError) as error:
        raise DirectoryUnavailable("Invalid operator SID") from error
    result = operator_lookup(identity_filter)
    return result[1] if result else set()


def is_workstation(raw, parent):
    controls = raw.get("userAccountControl", [])
    operating_systems = raw.get("operatingSystem", [])
    if len(controls) != 1 or len(operating_systems) != 1:
        return False
    try:
        control = int(controls[0])
    except (ValueError, TypeError):
        return False
    if not 0 <= control <= 0xFFFFFFFF or not control & WORKSTATION_TRUST_ACCOUNT or control & EXCLUDED_ACCOUNT_FLAGS:
        return False

    operating_system = b" ".join(operating_systems[0].lower().split())
    return (WINDOWS_CLIENT_OS.fullmatch(operating_system) is not None
            and b"server" not in operating_system
            and SERVER_OUS.isdisjoint(organizational_path(parent)))


def computer_scope(account_name, fqdn, sid):
    if rollout() == "off" or not fqdn.endswith("." + DOMAIN):
        return None

    def lookup(client, base, _rules):
        entry = unique(client, base, "(&(objectCategory=computer)(objectClass=computer)"
                       f"{ENABLED}(userAccountControl:1.2.840.113556.1.4.803:={WORKSTATION_TRUST_ACCOUNT})"
                       f"(sAMAccountName={escape_filter_chars(account_name)})"
                       f"(dNSHostName={escape_filter_chars(fqdn)})(objectSid={sid_filter(sid)}))",
                       ["objectGUID", "operatingSystem", "userAccountControl"])
        if entry:
            parent = normalized(dn_parts(entry["dn"]))[:-1]
            raw = entry["raw_attributes"]
            return UUID(bytes_le=raw["objectGUID"][0]), is_workstation(raw, parent)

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
             AND (a.device_class IS NULL OR a.device_class='workstation')
             AND NOT EXISTS (SELECT FROM managed_rds_hosts r WHERE r.ad_id=a.object_id OR r.device_id=d.id)
             AND d.dns_name LIKE '%%.mcm.ru'
             AND (%(key)s::bytea IS NULL OR m.public_key=%(key)s)""",
        dict(device=device_id, agent=agent_hash, key=public_key),
    ).fetchone() is not None
