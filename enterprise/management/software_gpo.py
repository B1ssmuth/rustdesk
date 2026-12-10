"""Read-only LDAP verification for Microsoft Group Policy Software Installation."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import HTTPException, Query
from ldap3 import BASE
from ldap3.protocol.microsoft import security_descriptor_control
from ldap3.utils.conv import escape_filter_chars
from ldap3.core.exceptions import LDAPException, LDAPNoSuchObjectResult
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

from ad_sync import dn_parts, normalized, read_directory, search, sid_string
from software_deployment import PREFIX, msi_version, package_file, package_hash, pilot_scope_id, pilot_storage, storage

MAX_TARGETS = 500
WORKSTATION = re.compile(r"Windows (?:10|11)(?:\s|$)", re.I)
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                  r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,48}$")
    label: str = Field(min_length=1, max_length=100)
    gpo: UUID
    link_ou: str
    group: str
    pilot: bool = False


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    package: UUID
    scope: str
    action: Literal["install", "upgrade", "remove"] = "install"
    computers: list[UUID] = Field(default_factory=list, max_length=MAX_TARGETS)
    hotel: str | None = Field(default=None, max_length=128)
    ou: list[str] = Field(default_factory=list, max_length=20)


class Confirmation(Selection):
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")


def domain_dn(value):
    return normalized(dn_parts(value))


def below(dn, base):
    parts = domain_dn(dn)
    return len(parts) > len(base) and parts[:len(base)] == base


def configuration():
    path = os.environ.get("YESDESK_SOFTWARE_GPO_CONFIG")
    if not path:
        return None, []
    try:
        config = json.loads(Path(path).read_text(encoding="utf-8"))
        domain = config["domain_dn"]
        base = domain_dn(domain)
        if not base or any(len(rdn) != 1 or rdn[0][0] != "dc"
                           or not re.fullmatch(r"[a-z0-9-]+", rdn[0][1]) for rdn in base):
            raise ValueError("Invalid domain")
        scopes = [Scope.model_validate(entry) for entry in config["scopes"]]
        for field in ("id", "gpo", "group"):
            if len({str(getattr(scope, field)).casefold() for scope in scopes}) != len(scopes):
                raise ValueError("Duplicate integration scope")
        if not all(below(scope.group, base) and below(scope.link_ou, base)
                   and domain_dn(scope.link_ou)[-1][0][0] == "ou" for scope in scopes):
            raise ValueError("Scope is outside the domain")
        return domain, scopes
    except (OSError, ValueError, KeyError, TypeError, LDAPException):
        raise HTTPException(503, "Invalid GPSI scope configuration") from None


def read_one(client, dn, object_class, attributes, controls=None):
    client.search(dn, f"(objectClass={object_class})", BASE,
                  attributes=attributes, controls=controls)
    entries = [item["raw_attributes"] for item in client.response if item["type"] == "searchResEntry"]
    if (client.result or {}).get("result") != 0 or len(entries) != 1:
        raise ValueError("Missing or unreadable AD object")
    return entries[0]


def value(row, key, default=""):
    return row.get(key, [])[0].decode("utf-8") if row.get(key) else default


def active_link(links, gpo_dn):
    for linked, flags in re.findall(r"\[LDAP://([^;]+);([0-9]+)\]", links, flags=re.I):
        if domain_dn(linked) == domain_dn(gpo_dn) and not (int(flags) & 1):
            return True
    return False



def exact_policy_acl(descriptor, group_sid):
    # MS-DTYP self-relative descriptor, ACL and access ACE structures.
    apply_right = UUID("edacfd8f-ffb3-11d1-b41d-00a0c968f939")
    dacl = struct.unpack_from("<I", descriptor, 16)[0]
    if not dacl or not struct.unpack_from("<H", descriptor, 2)[0] & 4:
        return False
    size, entries = struct.unpack_from("<HH", descriptor, dacl + 2)
    if dacl + size > len(descriptor):
        return False
    position = dacl + 8
    apply = False
    read_mask = 0
    for _ in range(entries):
        kind, flags, length, mask = struct.unpack_from("<BBHI", descriptor, position)
        end = position + length
        if length < 16 or end > dacl + size or kind not in (0, 1, 5, 6):
            return False
        ace = descriptor[position:end]
        position = end
        if flags & 8:  # inherit only
            continue
        sid_offset = 8
        object_type = None
        if kind in (5, 6):
            object_flags = struct.unpack_from("<I", ace, 8)[0]
            sid_offset = 12
            if object_flags & 1:
                object_type = UUID(bytes_le=ace[12:28])
                sid_offset += 16
            if object_flags & 2:
                sid_offset += 16
        sid = sid_string(ace[sid_offset:])
        can_apply = bool(mask & (0x100 | 0x10000000)) and object_type in (None, apply_right)
        if kind in (1, 6):
            if can_apply or sid == group_sid:
                return False
        elif sid == group_sid:
            apply |= can_apply
            if object_type is None:
                read_mask |= mask
        elif can_apply and sid not in {"S-1-5-18", "S-1-5-32-544"}:
            # Standard GPO ACLs grant administration to these privileged domain groups.
            domain = group_sid.rsplit("-", 1)[0]
            if sid not in {domain + "-512", domain + "-519"}:
                return False
    return apply and bool(read_mask & 0x90000000 or read_mask & 0x20010 == 0x20010)

def live_scope(domain, scope):
    def read(client, _base, _rules):
        gpo_dn = f"CN={{{str(scope.gpo).upper()}}},CN=Policies,CN=System,{domain}"
        gpo = read_one(client, gpo_dn, "groupPolicyContainer",
                       ["displayName", "flags", "versionNumber", "gPCMachineExtensionNames", "nTSecurityDescriptor"],
                       controls=security_descriptor_control(sdflags=4))
        ou = read_one(client, scope.link_ou, "organizationalUnit", ["gPLink"])
        group = read_one(client, scope.group, "group", ["member", "groupType", "objectSid"])
        if not (int(value(group, "groupType", "0")) & 0x80000000):
            raise ValueError("Scope must be a security group")
        members = group.get("member", [])
        if any(key.lower().startswith("member;range=") and rows for key, rows in group.items()) or len(members) > MAX_TARGETS:
            raise ValueError("Scope exceeds preview size")
        targets = []
        member_dns = {domain_dn(raw.decode("utf-8")) for raw in members}
        if member_dns:
            ldap_filter = f"(&(objectCategory=computer)(memberOf={escape_filter_chars(scope.group)}))"
            attributes = ["objectGUID", "dNSHostName", "operatingSystem", "userAccountControl", "primaryGroupID"]
            for entry in search(client, scope.link_ou, ldap_filter, attributes):
                if domain_dn(entry["dn"]) not in member_dns:
                    continue
                row = entry["raw_attributes"]
                control = int(value(row, "userAccountControl", "0"))
                host = value(row, "dNSHostName").rstrip(".").lower()
                if (not WORKSTATION.match(value(row, "operatingSystem")) or not HOST.fullmatch(host)
                        or not control & 4096 or control & (2 | 8192)
                        or value(row, "primaryGroupID") != "515"):
                    raise ValueError("Group contains an ineligible computer")
                targets.append((UUID(bytes_le=row["objectGUID"][0]), host))
        if len(targets) != len(member_dns):
            raise ValueError("Group contains nested groups or accounts outside the workstation OU")
        if len({host for _, host in targets}) != len(targets):
            raise ValueError("Duplicate computer DNS name")
        container = f"CN=Packages,CN=Class Store,CN=Machine,{gpo_dn}"
        packages = []
        try:
            packages = [entry["raw_attributes"] for entry in search(
                client, container, "(objectClass=packageRegistration)",
                ["productCode", "packageFlags", "packageType", "msiScriptName", "msiFileList", "revision"],
            )]
        except LDAPNoSuchObjectResult:
            pass
        return {"name": value(gpo, "displayName"), "version": int(value(gpo, "versionNumber", "0")),
                "acl": exact_policy_acl(gpo["nTSecurityDescriptor"][0], sid_string(group["objectSid"][0])),
                "linked": active_link(value(ou, "gPLink"), gpo_dn) and
                not int(value(gpo, "flags", "0")) & 2,
                "gpsi": "c6dc5466-785a-11d2-84d0-00c04fb169f7" in
                value(gpo, "gPCMachineExtensionNames").lower(),
                "targets": sorted(targets), "packages": packages}
    try:
        return read_directory(read, timeout=5)
    except (LDAPException, OSError, ValueError, TypeError, KeyError, UnicodeError, IndexError, struct.error):
        raise HTTPException(503, "GPSI scope or directory unavailable; check the linked OU and workstation group") from None


def find_registration(policy, product_code, unc, action):
    relevant = [row for row in policy["packages"]
                if value(row, "productCode").strip("{}").lower() == str(product_code)]
    if not relevant:
        return None
    if len(relevant) != 1:
        raise HTTPException(409, "Multiple registrations for this ProductCode in the GPO")
    row = relevant[0]
    paths = [raw.decode("utf-8").casefold() for raw in row.get("msiFileList", [])]
    if paths != ["0:" + unc.casefold()] or value(row, "packageType") != "5":
        raise HTTPException(409, "GPO registration refers to a different payload or transforms")
    flags = int(value(row, "packageFlags", "0"))
    if not policy["gpsi"] or not flags & 0x10 or flags & (0x8 | 0x80):
        return None
    if action == "remove":
        return int(value(row, "revision", "0")) if flags & 0x100 and value(row, "msiScriptName") == "R" else None
    return (int(value(row, "revision", "0"))
            if flags & 0x400 and not flags & 0x100 and value(row, "msiScriptName") == "A" else None)


def package(db, identifier):
    row = db.execute(
        """SELECT k.*,p.name,p.archived_at FROM software_packages k JOIN software_products p ON p.id=k.product_id
           WHERE k.id=%s AND (k.approved_at IS NOT NULL OR k.pilot_approved_at IS NOT NULL) AND k.kind='msi'""", (identifier,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "Approved MSI unavailable")
    return row


def asset(row, verify=False, pilot=False):
    if pilot:
        volume, share = pilot_storage()
        path = volume / f'{row["sha256"]}.msi'
    else:
        volume, share = storage()
        path = package_file(volume, row["sha256"], "msi", published=True)
    if verify and package_hash(path) != row["sha256"]:
        raise HTTPException(409, "Published package digest changed")
    return share + "\\" + path.name


def require_pilot_scope(row, scope, using_pilot):
    if not using_pilot:
        return
    if not (scope.pilot and scope.id == pilot_scope_id() == row["pilot_scope"]):
        raise HTTPException(409, "The package requires independent approval for this scope")


def eligible_rows(db, targets, product_code):
    if not targets:
        return []
    lookup = dict(targets)
    result = db.execute(
        """SELECT a.object_id AS ad_id,a.hostname,lower(rtrim(a.dns_name,'.')) AS host,
                  a.ou_path,a.hotel,d.last_heartbeat,d.agent_hash IS NOT NULL AS registered,
                  COALESCE(d.last_heartbeat>clock_timestamp()-interval '2 minutes',false) AS online,
                  m.metrics->>'software_received_at' AS inventory_at,
                  m.metrics->>'programs_truncated' AS inventory_truncated,
                  matches.version AS installed_version
           FROM ad_workstations a
           LEFT JOIN LATERAL (
                SELECT d.* FROM devices d WHERE d.enabled AND a.computer_sid=d.computer_sid
                AND lower(rtrim(d.dns_name,'.'))=lower(rtrim(a.dns_name,'.'))
                ORDER BY d.last_heartbeat DESC NULLS LAST LIMIT 1
           ) d ON true
           LEFT JOIN windows_monitoring m ON m.device_id=d.id
           LEFT JOIN LATERAL (
                SELECT entry->>'version' AS version FROM jsonb_array_elements(
                    COALESCE(NULLIF(m.metrics->'programs','null'::jsonb),'[]'::jsonb)) entry
                WHERE lower(entry->>'product_code')=%s LIMIT 1
           ) matches ON true
           WHERE a.object_id=ANY(%s) AND a.account_enabled
           ORDER BY a.hostname,a.object_id""", (str(product_code), list(lookup)),
    ).fetchall()
    if (len(result) != len(targets) or any(row["host"] != lookup[row["ad_id"]] for row in result)):
        raise HTTPException(409, "The AD catalog does not match the live group; synchronize it first")
    return result


def selection_preview(db, payload, verify=False):
    row = package(db, payload.package)
    if row["archived_at"] and payload.action != "remove":
        raise HTTPException(409, "Product is archived")
    domain, scopes = configuration()
    scope = next((scope for scope in scopes if scope.id == payload.scope), None)
    if not scope:
        raise HTTPException(404, "Deployment scope unavailable")
    pilot = row["approved_at"] is None
    require_pilot_scope(row, scope, pilot)
    unc = asset(row, verify, pilot=pilot)
    policy = live_scope(domain, scope)
    if not policy["linked"] or not policy["acl"]:
        raise HTTPException(409, "Check the GPO link, computer settings and security filtering in GPMC")
    targets = eligible_rows(db, policy["targets"], row["msi_product_code"])
    computers = set(payload.computers)
    matches = [
        target for target in targets
        if (not computers or target["ad_id"] in computers)
        and (payload.hotel is None or target["hotel"] == payload.hotel)
        and (not payload.ou or target["ou_path"][:len(payload.ou)] == payload.ou)
    ]
    exact = bool(matches) and len(matches) == len(targets) and (
        not computers or computers == {target["ad_id"] for target in matches})
    revision = find_registration(policy, row["msi_product_code"], unc, payload.action)
    managed = db.execute(
        """SELECT EXISTS(SELECT 1 FROM software_jobs WHERE package_id=%s AND gpo_id=%s
                     AND operation IN ('install','upgrade') AND assigned_at IS NOT NULL) AS exists""",
        (payload.package, scope.gpo),
    ).fetchone()["exists"]
    if payload.action == "remove" and not managed:
        raise HTTPException(409, "No verified managed installation for removal")
    upgrade_from = None
    if payload.action == "upgrade":
        versions = db.execute(
            """SELECT version FROM software_packages WHERE product_id=%s AND msi_upgrade_code=%s
               AND architecture=%s AND approved_at IS NOT NULL""",
            (row["product_id"], row["msi_upgrade_code"], row["architecture"]),
        ).fetchall()
        current = msi_version(row["version"])
        previous = [entry["version"] for entry in versions
                    if current and msi_version(entry["version"]) and msi_version(entry["version"]) < current]
        if not previous:
            raise HTTPException(409, "No earlier approved MSI in this upgrade family and architecture")
        upgrade_from = max(previous, key=msi_version)
    evidence = [str(payload.package), payload.action, scope.id, str(scope.gpo), scope.group,
                unc, policy["version"], revision, [[str(target[0]), target[1]] for target in policy["targets"]]]
    fingerprint = sha256(json.dumps(evidence, ensure_ascii=False).encode()).hexdigest()
    return {"fingerprint": fingerprint, "targets": matches, "group_count": len(targets), "exact": exact,
            "gpo": str(scope.gpo), "gpo_name": policy["name"], "gpo_version": policy["version"],
            "group": scope.group, "scope": scope.id, "unc": unc, "version": row["version"],
            "revision": revision, "requires_gpmc": revision is None, "upgrade_from": upgrade_from,
            "pilot_approval": pilot}


def install_routes(app, Db, User, require, audit):
    @app.get(PREFIX + "/scopes")
    def scopes(db: Db, user: User):
        require(db, user, "deploy")
        _, items = configuration()
        return [s.model_dump() for s in items]

    @app.get(PREFIX + "/scopes/{scope_id}")
    def scope_status(scope_id: str, db: Db, user: User):
        require(db, user, "deploy")
        domain, items = configuration()
        scope = next((item for item in items if item.id == scope_id), None)
        if not scope:
            raise HTTPException(404, "Deployment scope unavailable")
        policy = live_scope(domain, scope)
        return {key: policy[key] for key in ("name", "version", "acl", "linked", "gpsi")} | {
            "computers": len(policy["targets"]),
            "members": [host for _, host in policy["targets"]],
        }

    @app.post(PREFIX + "/preview")
    def preview(payload: Selection, db: Db, user: User):
        require(db, user, "deploy")
        return selection_preview(db, payload)

    @app.post(PREFIX + "/jobs", status_code=201)
    def create_job(payload: Confirmation, db: Db, user: User):
        require(db, user, "deploy")
        return save_job(db, user, audit, payload, payload.fingerprint)

    @app.get(PREFIX + "/jobs")
    def jobs(db: Db, user: User, state: Literal["created", "assigned", "completed", "cancelled"] | None = None,
             history: bool | None = None, computer: UUID | None = None, offset: int = Query(0, ge=0)):
        require(db, user, "deploy")
        rows = db.execute(
            """SELECT j.*,p.name,k.version,k.architecture,
                      (SELECT count(*) FROM software_job_targets t WHERE t.job_id=j.id) AS targets
               FROM software_jobs j JOIN software_packages k ON k.id=j.package_id
               JOIN software_products p ON p.id=k.product_id
               WHERE (%(state)s::text IS NULL OR j.state=%(state)s)
                 AND (%(history)s::boolean IS NULL OR (j.finished_at IS NOT NULL)=%(history)s)
                 AND (%(computer)s::uuid IS NULL OR EXISTS(
                      SELECT 1 FROM software_job_targets t WHERE t.job_id=j.id AND t.ad_id=%(computer)s))
               ORDER BY j.created_at DESC,j.id LIMIT 101 OFFSET %(offset)s""",
            dict(state=state, history=history, computer=computer, offset=offset),
        ).fetchall()
        return {"rows": rows[:100], "more": len(rows) > 100}

    @app.post(PREFIX + "/inventory/{computer}/refresh", status_code=202)
    def refresh_inventory(computer: UUID, db: Db, user: User):
        require(db, user, "deploy")
        row = db.execute(
            """SELECT d.id,d.metadata->>'agent_version' AS version
               FROM ad_workstations a JOIN devices d ON a.computer_sid=d.computer_sid
                  AND lower(rtrim(a.dns_name,'.'))=lower(rtrim(d.dns_name,'.'))
               WHERE a.object_id=%s AND a.account_enabled AND d.enabled AND d.agent_hash IS NOT NULL""",
            (computer,),
        ).fetchone()
        version = row["version"] if row else None
        if not version or not re.fullmatch(r"[0-9]{1,5}(?:[.][0-9]{1,5}){2}", version) or (
            tuple(map(int, version.split("."))) < (4, 5, 1)
        ):
            raise HTTPException(409, "On-demand software inventory requires a registered agent 4.5.1 or later")
        requested = db.execute(
            """INSERT INTO software_inventory_refresh(device_id) VALUES (%s)
               ON CONFLICT(device_id) DO UPDATE SET requested_at=excluded.requested_at
               WHERE software_inventory_refresh.requested_at < clock_timestamp()-interval '1 minute'
               RETURNING requested_at""", (row["id"],),
        ).fetchone()
        if requested:
            audit(db, user["username"], "software_inventory_refresh", row["id"], "queued")
        return {"queued": True}

    @app.get(PREFIX + "/inventory")
    def inventory(db: Db, user: User,
                  q: Annotated[str, Query(max_length=160)] = "",
                  hotel: Annotated[str, Query(max_length=128)] = "",
                  ou: Annotated[str, Query(max_length=200)] = "",
                  version: Annotated[str, Query(max_length=128)] = "",
                  computer: UUID | None = None, host: Annotated[str, Query(max_length=253)] = "",
                  updates: bool = False,
                  details: bool = False, offset: int = Query(0, ge=0)):
        require(db, user, "deploy")
        rows = db.execute(INVENTORY_BASE + (INVENTORY_DETAILS if details else INVENTORY_TOTALS),
                          dict(q=q, hotel=hotel, ou=ou, version=version, computer=computer, host=host,
                               updates=updates, offset=offset)).fetchall()
        return {"rows": rows[:100], "more": len(rows) > 100}

    @app.get(PREFIX + "/jobs/{job}")
    def details(job: UUID, db: Db, user: User):
        require(db, user, "deploy")
        record = job_row(db, job)
        return {"job": record, "targets": target_status(db, record)}

    @app.post(PREFIX + "/jobs/{job}/reconcile")
    def reconcile(job: UUID, db: Db, user: User):
        require(db, user, "deploy")
        record = job_row(db, job, lock=True)
        if record["state"] not in {"created", "assigned"}:
            return {"job": record, "targets": target_status(db, record)}
        row = package(db, record["package_id"])
        policy = job_policy(db, record, row)
        revision = find_registration(policy, row["msi_product_code"], record["unc_path"], record["operation"])
        if revision is None or (record["waiting_revision"] is not None and revision <= record["waiting_revision"]):
            if record["assigned_at"]:
                raise HTTPException(409, "Previously verified GPO assignment is missing or changed")
            return {"job": record, "targets": target_status(db, record)}
        if (record["assigned_at"] is None or record["gpo_version"] != policy["version"]
                or record["revision"] != revision):
            db.execute("""UPDATE software_jobs SET state='assigned',
                          assigned_at=clock_timestamp(),gpo_version=%s,revision=%s,waiting_revision=NULL WHERE id=%s""",
                       (policy["version"], revision, job))
            db.execute("UPDATE software_job_targets SET confirmed_at=NULL WHERE job_id=%s", (job,))
            audit(db, user["username"], "software_job_gpo_verified", job,
                  f"gpo_version={policy['version']}:revision={revision}")
            record = job_row(db, job)
        targets = target_status(db, record)
        confirmed = [row["ad_id"] for row in targets if row["status"] in {"installed", "removed"}]
        if confirmed:
            db.execute("UPDATE software_job_targets SET confirmed_at=COALESCE(confirmed_at,clock_timestamp()) "
                       "WHERE job_id=%s AND ad_id=ANY(%s)", (job, confirmed))
        if len(confirmed) == len(targets) and targets:
            db.execute("UPDATE software_jobs SET state='completed',finished_at=clock_timestamp() WHERE id=%s", (job,))
            audit(db, user["username"], "software_job_complete", job, "inventory_verified")
        return {"job": job_row(db, job), "targets": targets}

    @app.post(PREFIX + "/jobs/{job}/retry")
    def retry(job: UUID, db: Db, user: User):
        require(db, user, "deploy")
        record = job_row(db, job, lock=True)
        if record["state"] != "assigned" or record["operation"] == "remove":
            raise HTTPException(409, "Redeploy requires an active verified installation assignment")
        row = package(db, record["package_id"])
        policy = job_policy(db, record, row)
        revision = find_registration(policy, row["msi_product_code"], record["unc_path"], record["operation"])
        if revision is None:
            raise HTTPException(409, "The original GPO assignment is unavailable")
        db.execute("""UPDATE software_jobs SET state='created',assigned_at=NULL,waiting_revision=%s
                      WHERE id=%s""", (revision, job))
        db.execute("UPDATE software_job_targets SET confirmed_at=NULL WHERE job_id=%s", (job,))
        audit(db, user["username"], "software_job_retry", job, f"waiting_for_gpmc_revision_after={revision}")
        return {"id": job, "state": "created"}

    @app.post(PREFIX + "/jobs/{job}/cancel")
    def cancel(job: UUID, db: Db, user: User):
        require(db, user, "deploy")
        record = job_row(db, job, lock=True)
        if record["state"] != "created":
            raise HTTPException(409, "Only pending assignments can be cancelled in YES Desk")
        row = package(db, record["package_id"])
        policy = job_policy(db, record, row)
        if find_registration(policy, row["msi_product_code"], record["unc_path"], record["operation"]) is not None:
            raise HTTPException(409, "GPO assignment exists; use GPMC")
        db.execute("UPDATE software_jobs SET state='cancelled',finished_at=clock_timestamp() WHERE id=%s", (job,))
        audit(db, user["username"], "software_job_cancel", job, "cancelled")
        return {"id": job}


def save_job(db, user, audit, payload, fingerprint):
    preview = selection_preview(db, payload, verify=True)
    if preview["fingerprint"] != fingerprint or not preview["exact"]:
        raise HTTPException(409, "Scope changed or selection differs from the full verified GPO group")
    job = uuid4()
    try:
        db.execute(
            """INSERT INTO software_jobs (id,package_id,scope_id,gpo_id,group_dn,unc_path,operation,created_by,pilot_approval)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (job, payload.package, preview["scope"], preview["gpo"], preview["group"],
             preview["unc"], payload.action, user["login"], preview["pilot_approval"]),
        )
    except UniqueViolation:
        raise HTTPException(409, "An active job exists for this GPO and package") from None
    with db.cursor() as cursor:
        cursor.executemany("INSERT INTO software_job_targets (job_id,ad_id,host,hostname,ou_path,hotel) "
                           "VALUES (%s,%s,%s,%s,%s,%s)",
                           [(job, target["ad_id"], target["host"], target["hostname"], target["ou_path"], target["hotel"])
                            for target in preview["targets"]])
    audit(db, user["username"], "software_job_create", job, f"gpo={preview['gpo']}")
    return {"id": job, "state": "created", **preview}


def job_row(db, job, lock=False):
    row = db.execute(
        """SELECT j.*,k.version,k.msi_product_code,k.msi_upgrade_code,k.msi_name,k.msi_publisher,p.name
           FROM software_jobs j JOIN software_packages k ON k.id=j.package_id
           JOIN software_products p ON p.id=k.product_id WHERE j.id=%s""" + (" FOR UPDATE OF j" if lock else ""),
        (job,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "Deployment job unavailable")
    return row


def job_policy(db, job, row):
    domain, scopes = configuration()
    scope = next((scope for scope in scopes if scope.id == job["scope_id"] and
                  scope.gpo == job["gpo_id"] and scope.group == job["group_dn"]), None)
    if not scope:
        raise HTTPException(409, "Deployment configuration changed")
    pilot = job["pilot_approval"]
    require_pilot_scope(row, scope, pilot)
    if asset(row, verify=True, pilot=pilot) != job["unc_path"]:
        raise HTTPException(409, "Deployment configuration changed")
    policy = live_scope(domain, scope)
    expected = db.execute("SELECT ad_id,host FROM software_job_targets WHERE job_id=%s ORDER BY ad_id",
                          (job["id"],)).fetchall()
    if not policy["linked"] or not policy["acl"] or [(row["ad_id"], row["host"]) for row in expected] != policy["targets"]:
        raise HTTPException(409, "GPO link or computer group drifted from the confirmed scope")
    return policy


def target_status(db, job):
    targets = db.execute(
        """SELECT t.*,d.agent_hash IS NOT NULL AS registered,d.last_heartbeat,
                  m.metrics->>'software_received_at' AS inventory_at,
                  m.metrics->>'programs_truncated' AS inventory_truncated,
                  m.metrics->>'software_identity_version' AS identity_version,
                  jsonb_typeof(m.metrics->'programs')='array' AS has_programs,
                  d.metadata->>'agent_version' AS agent_version,
                  i.version AS installed_version,attempt.observed_at AS installer_started_at,
                  outcome.result AS installer_result,outcome.observed_at AS installer_result_at
           FROM software_job_targets t LEFT JOIN ad_workstations a ON a.object_id=t.ad_id
           LEFT JOIN LATERAL (
                SELECT d.* FROM devices d WHERE d.enabled AND a.computer_sid=d.computer_sid
                  AND lower(rtrim(d.dns_name,'.'))=t.host ORDER BY d.last_heartbeat DESC NULLS LAST LIMIT 1
           ) d ON true
           LEFT JOIN windows_monitoring m ON m.device_id=d.id
           LEFT JOIN LATERAL (
                SELECT item->>'version' AS version FROM jsonb_array_elements(
                    COALESCE(NULLIF(m.metrics->'programs','null'::jsonb),'[]'::jsonb)) item
                WHERE lower(item->>'product_code')=%(product)s LIMIT 1
           ) i ON true
           LEFT JOIN LATERAL (
                SELECT e.* FROM software_installer_events e WHERE e.device_id=d.id AND e.kind='start'
                  AND e.observed_at>=%(assigned)s::timestamptz AND lower(e.package_path)=lower(%(unc)s)
                ORDER BY e.observed_at DESC,e.record_id DESC LIMIT 1
           ) attempt ON true
           LEFT JOIN LATERAL (
                SELECT e.result,e.observed_at FROM software_installer_events e
                WHERE e.device_id=d.id AND e.kind=%(event_kind)s
                  AND e.observed_at BETWEEN attempt.observed_at AND attempt.observed_at+interval '45 minutes'
                  AND (e.observed_at,e.record_id)>(attempt.observed_at,attempt.record_id)
                  AND lower(e.product_name)=lower(%(name)s) AND lower(e.publisher)=lower(%(publisher)s)
                  AND CASE WHEN e.product_version ~ '^[0-9]{1,5}([.][0-9]{1,5}){0,2}$'
                           THEN (string_to_array(e.product_version,'.')::int[] || ARRAY[0,0])[1:3]=%(version)s::int[]
                           ELSE false END
                  AND NOT EXISTS (
                      SELECT 1 FROM software_installer_events other WHERE other.device_id=d.id AND other.kind='start'
                      AND (other.observed_at,other.record_id)>(attempt.observed_at,attempt.record_id)
                      AND (other.observed_at,other.record_id)<(e.observed_at,e.record_id))
                ORDER BY e.observed_at DESC,e.record_id DESC LIMIT 1
           ) outcome ON true
           WHERE t.job_id=%(id)s ORDER BY t.hostname,t.ad_id""",
        dict(id=job["id"], assigned=job["assigned_at"], unc=job["unc_path"], name=job["msi_name"],
             publisher=job["msi_publisher"], version=list(msi_version(job["version"]) or ()),
             event_kind="remove" if job["operation"] == "remove" else "install",
             product=str(job["msi_product_code"])),
    ).fetchall()
    now = datetime.now(timezone.utc)
    target_version = msi_version(job["version"])
    for target in targets:
        target["status"] = job["state"]
        if job["state"] in {"created", "cancelled"}:
            continue
        if target["confirmed_at"]:
            target["status"] = "removed" if job["operation"] == "remove" else "installed"
            continue
        stamp = target["inventory_at"]
        after = stamp and datetime.fromisoformat(stamp) >= job["assigned_at"]
        if (after and job["operation"] != "remove"
                and target_version is not None and msi_version(target["installed_version"]) == target_version):
            target["status"] = "installed"
        elif (after and job["operation"] == "remove" and target["identity_version"] == "1"
              and target["has_programs"] and target["inventory_truncated"] == "false"
              and target["installed_version"] is None):
            target["status"] = "removed"
        elif target["installer_result"] in (1641, 3010):
            target["status"] = "restart_required"
        elif target["installer_result"] not in (0, None):
            target["status"] = "failed"
        elif (target["installer_started_at"] and target["installer_result"] is None
              and now - target["installer_started_at"] <= timedelta(minutes=45)):
            target["status"] = "installing"
        elif not target["registered"]:
            target["status"] = "unconfirmed"
        elif not target["last_heartbeat"] or now - target["last_heartbeat"] > timedelta(minutes=2):
            target["status"] = "offline"
        else:
            target["status"] = ("awaiting_inventory" if target["installer_result"] == 0
                                else "unconfirmed" if after else "awaiting_application")
    return targets


def decorate_device_programs(db, device_id, programs):
    codes = {entry.get("product_code") for entry in programs if entry.get("product_code")}
    if not codes:
        return
    records = db.execute(
        """SELECT DISTINCT ON (original.msi_product_code) original.msi_product_code::text AS code,
                  latest.version,
                  EXISTS (SELECT 1 FROM software_jobs j
                          JOIN software_job_targets t ON t.job_id=j.id
                          JOIN ad_workstations a ON a.object_id=t.ad_id
                          JOIN devices d ON d.id=%s AND d.computer_sid=a.computer_sid
                          JOIN software_packages assigned ON assigned.id=j.package_id
                          WHERE assigned.msi_product_code=original.msi_product_code
                            AND j.state IN ('assigned','completed') AND j.operation IN ('install','upgrade')) AS gpsi_history
           FROM software_packages original
           JOIN software_products p ON p.id=original.product_id AND p.archived_at IS NULL
           LEFT JOIN LATERAL (
                SELECT candidate.version,
                       (string_to_array(candidate.version,'.')::int[] || ARRAY[0,0])[1:3] AS sort_version
                FROM software_packages candidate WHERE candidate.product_id=p.id
                  AND candidate.kind='msi' AND candidate.approved_at IS NOT NULL
                  AND candidate.architecture=original.architecture
                  AND candidate.msi_upgrade_code=original.msi_upgrade_code
                ORDER BY sort_version DESC LIMIT 1
           ) latest ON true
           WHERE original.kind='msi' AND original.msi_product_code=ANY(%s::uuid[])
           ORDER BY original.msi_product_code,latest.sort_version DESC NULLS LAST""",
        (device_id, list(codes)),
    ).fetchall()
    by_code = {row["code"]: row for row in records}
    for entry in programs:
        code = entry.get("product_code")
        if code is None:
            continue
        row = by_code.get(code)
        entry["in_catalog"] = row is not None
        if row:
            entry["gpsi_history"] = row["gpsi_history"]
            installed, available = msi_version(entry.get("version")), msi_version(row["version"])
            if installed and available and installed < available:
                entry["catalog_update"] = row["version"]


INVENTORY_BASE = """
WITH installed AS (
    SELECT DISTINCT a.object_id AS ad_id,a.hostname,a.dns_name,a.hotel,a.ou_path,
        entry->>'name' AS name,COALESCE(entry->>'publisher','') AS publisher,
        entry->>'version' AS version,entry->>'product_code' AS product_code,
        m.metrics->>'software_received_at' AS inventory_at
    FROM ad_workstations a
    JOIN devices d ON a.computer_sid=d.computer_sid AND d.enabled
         AND lower(rtrim(a.dns_name,'.'))=lower(rtrim(d.dns_name,'.'))
    JOIN windows_monitoring m ON m.device_id=d.id
    CROSS JOIN LATERAL jsonb_array_elements(COALESCE(NULLIF(m.metrics->'programs','null'::jsonb),'[]')) AS entry
    WHERE (%(q)s='' OR strpos(lower(entry->>'name'),lower(%(q)s))>0)
      AND (%(hotel)s='' OR a.hotel=%(hotel)s)
      AND (%(ou)s='' OR %(ou)s=ANY(a.ou_path))
      AND (%(version)s='' OR entry->>'version'=%(version)s)
      AND (%(computer)s::uuid IS NULL OR a.object_id=%(computer)s)
      AND (%(host)s='' OR strpos(lower(concat_ws(' ',a.hostname,a.dns_name)),lower(%(host)s))>0)
), candidates AS (
    SELECT i.*,latest.available,latest.package_id,latest.product_id,
           CASE WHEN i.version ~ '^[0-9]{1,5}([.][0-9]{1,5}){0,2}$'
                THEN (string_to_array(i.version,'.')::int[] || ARRAY[0,0])[1:3] < latest.version_order
                ELSE false END AS newer
    FROM installed i
    LEFT JOIN LATERAL (
        SELECT next.id AS package_id,next.product_id,next.version AS available,
               (string_to_array(next.version,'.')::int[] || ARRAY[0,0])[1:3] AS version_order
        FROM software_packages original
        JOIN software_products p ON p.id=original.product_id AND p.archived_at IS NULL
        JOIN software_packages next ON next.product_id=original.product_id
             AND next.architecture=original.architecture AND next.msi_upgrade_code=original.msi_upgrade_code
        WHERE original.kind='msi' AND original.msi_product_code::text=i.product_code
           AND next.approved_at IS NOT NULL AND next.kind='msi'
        ORDER BY version_order DESC,next.added_at DESC LIMIT 1
    ) latest ON true
)
"""
INVENTORY_DETAILS = """
SELECT * FROM candidates WHERE (NOT %(updates)s OR newer)
ORDER BY lower(name),hostname,ad_id,version,product_code LIMIT 101 OFFSET %(offset)s
"""
INVENTORY_TOTALS = """
SELECT name,publisher,available,count(DISTINCT ad_id) AS computers,
       count(DISTINCT ad_id) FILTER (WHERE newer) AS updates
FROM candidates WHERE (NOT %(updates)s OR newer)
GROUP BY name,publisher,available
ORDER BY lower(name),publisher,available LIMIT 101 OFFSET %(offset)s
"""
