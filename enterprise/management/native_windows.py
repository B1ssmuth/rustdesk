"""One-time dispatch of typed operations to a Kerberos-enrolled workstation."""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import time
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Header, Query, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator
from starlette.concurrency import run_in_threadpool

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import agent_software
import managed_ad
import workstation_transfer

OP = Literal["process_list", "process_stop", "process_restart", "process_priority", "service_list", "service_start", "service_stop",
             "service_restart", "service_pause", "service_continue", "service_mode", "events_system", "events_application", "events_security",
             "power_restart", "power_shutdown", "diagnostics", "network_ping", "network_dns", "print_cancel",
             "session_notify", "session_disconnect", "session_logoff", "session_lock", "software_candidates", "software_remove", "software_install", "file_list", "file_change", "file_transfer"]
PREFIX = "/v2/devices/{device_id}/native-windows"
AGENT_PREFIX = "/v2/agents/{device_id}/native-windows"
MAC_PREFIX = b"YES Desk native job v1\n"
NONCE = r"^[0-9a-f]{48}$"
MUTATIONS = {"process_stop", "process_restart", "process_priority", "service_start", "service_stop", "service_restart",
             "service_pause", "service_continue", "service_mode", "power_restart", "power_shutdown",
             "print_cancel", "session_notify", "session_disconnect", "session_logoff", "session_lock", "software_remove", "software_install", "file_change"}
OPERATOR_ADMIN = {"process_list", "process_stop", "process_restart", "process_priority", "service_list", "service_start",
                  "service_stop", "service_restart", "service_pause", "service_continue", "service_mode"}
FILES = {"file_list", "file_change", "file_transfer"}
SOFTWARE = {"software_candidates", "software_remove", "software_install"}
INSTALLER = {"software_remove", "software_install"}
NETWORK = {"network_ping", "network_dns"}
SESSION = {"session_notify", "session_disconnect", "session_logoff", "session_lock"}
EXTENDED = SOFTWARE | NETWORK | SESSION | {"print_cancel"}
TARGET = r"^[0-9a-f]{64}$"
DNS = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
POWER = {"power_restart", "power_shutdown"}
MAINTENANCE = {"service_start", "service_stop", "service_restart", "service_mode"}
MAX_RESULT = 768 * 1024
FAILURES = {"file_in_use", "service_disabled", "protected", "process_changed", "not_found", "windows_permission", "timeout",
            "service_state", "service_dependents", "operation_failed", "result_too_large", "restart_unsupported", "restart_context", "restart_launch_failed", "network_scope",
            "target_changed", "result_unconfirmed", "software_policy", "installer_busy", "installer_integrity",
            "installer_download", "installer_architecture", "installer_authorization", "installer_already_current", "file_scope",
            "file_conflict", "file_not_empty", "file_unsupported", "file_transfer", "file_too_large", "file_changed",
            "file_identity", "operator_identity", "file_tree_limit", "file_integrity", "file_move_incomplete", "file_delete_incomplete",
            "maintenance_authorization", "maintenance_replay", "maintenance_unavailable", "restart_declined",
            "restart_arguments", "uninstaller_signature", "uninstaller_dependencies"}


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class PolicyScope(Payload):
    ou_path: list[Annotated[str, Field(min_length=1, max_length=256)]] | None = Field(default=None, min_length=1, max_length=32)
    device_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
    confirmed: Literal[True]

    @model_validator(mode="after")
    def check_scope(self):
        if (self.ou_path is None) == (self.device_id is None):
            raise ValueError("Select exactly one device or AD organizational unit")
        return self


class RemovalApproval(PolicyScope):
    candidate_job: str = Field(pattern=r"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
    target: str = Field(pattern=TARGET)
    verified_sha256: str | None = Field(default=None, pattern=TARGET)
    execution: Literal["standalone-s", "inno-silent", "machine-msi-cache"] | None = None
    dependency_sha256: str | None = Field(default=None, pattern=TARGET)
    sample_recipe: str | None = Field(default=None, pattern=r"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$")

    @model_validator(mode="after")
    def check_execution(self):
        if self.sample_recipe and (self.execution or self.verified_sha256 or self.dependency_sha256):
            raise ValueError("An existing sample supplies its own verification")
        if (self.dependency_sha256 is not None) != (self.execution in {"inno-silent", "machine-msi-cache"}):
            raise ValueError("The selected profile requires its own verified SHA-256")
        return self


class MaintenanceApproval(PolicyScope):
    kind: Literal["service", "restart"]
    target: str = Field(min_length=1, max_length=512)
    operations: list[str] = Field(default_factory=list, max_length=4)
    sha256: str | None = Field(default=None, pattern=TARGET)
    args_sha256: str | None = Field(default=None, pattern=TARGET)

    @model_validator(mode="after")
    def check_target(self):
        if self.kind == "service":
            ServiceTarget.model_validate({"service": self.target})
            if not self.operations or not set(self.operations) <= MAINTENANCE or self.sha256 or self.args_sha256:
                raise ValueError("Choose supported service operations")
        elif (self.operations or not self.sha256
              or not re.fullmatch(r"[a-zA-Z]:\\[^\x00-\x1f]{1,503}[.]exe", self.target, re.IGNORECASE)):
            raise ValueError("An absolute GUI executable path and SHA-256 are required")
        return self


class ProcessTarget(Payload):
    pid: int = Field(ge=5, le=2**31 - 1)
    started: str = Field(pattern=r"^[0-9]{20}$")


class ProcessMaintenanceTarget(ProcessTarget):
    session: int = Field(ge=1, le=2**31 - 1)
    image: str = Field(min_length=4, max_length=512)


class ProcessPriorityTarget(ProcessTarget):
    priority: Literal["idle", "below_normal", "normal", "above_normal", "high"]


class ServiceTarget(Payload):
    service: str = Field(pattern=r"^[^\\/\x00-\x1f\x7f-\x9f]{1,256}$")
    mode: Literal["Automatic", "DelayedAuto", "Manual", "Disabled"] | None = None


class DiagnosticTarget(Payload):
    category: Literal["hardware", "network", "disks", "updates", "printers", "sessions"]


class PowerTarget(Payload):
    seconds: int | None = Field(default=None, ge=30, le=300)


class ProbeTarget(Payload):
    target: str = Field(min_length=1, max_length=253)


class HashedTarget(Payload):
    target: str = Field(pattern=TARGET)


class SessionTarget(HashedTarget):
    session: int = Field(ge=1, le=2**31 - 1)
    message: str | None = Field(default=None, min_length=1, max_length=400, pattern=r"^[^\x00-\x1f\x7f-\x9f]+$")


class RemovalTarget(HashedTarget):
    candidate_job: str = Field(pattern=r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


class InstallTarget(Payload):
    package: str = Field(pattern=r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


_FILE_DEVICE_NAME = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])", re.ASCII | re.I)


def valid_file_component(name):
    return (0 < len(name) <= 240 and name == name.strip() and not name.endswith(".") and not name.lower().startswith(".yesdesk-")
            and not any(ord(ch) < 32 or 127 <= ord(ch) <= 159 or ch in '<>:"/\\|?*~' for ch in name)
            and not _FILE_DEVICE_NAME.fullmatch(name.split(".", 1)[0].rstrip(" ")))


class FileListTarget(Payload):
    drive: str | None = Field(default=None, pattern=r"^[A-Z]$")
    components: list[str] | None = Field(default=None, max_length=32)

    @model_validator(mode="after")
    def check_path(self):
        if (self.drive is None) != (self.components is None):
            raise ValueError("Both drive and components are required")
        if self.components is not None and (
            any(not valid_file_component(name) for name in self.components)
            or sum(len(part.encode("utf-16-le")) // 2 + 1 for part in self.components) > 4000
        ):
            raise ValueError("Invalid managed file path")
        return self


class FilePageTarget(FileListTarget):
    offset: int | None = Field(default=None, ge=0, le=9_007_199_254_740_991)

    @model_validator(mode="after")
    def check_offset(self):
        if self.offset is not None and self.drive is None:
            raise ValueError("A directory is required for paging")
        return self


class FileChangeTarget(FileListTarget):
    drive: str = Field(pattern=r"^[A-Z]$")
    components: list[str] = Field(max_length=32)
    action: Literal["mkdir", "delete", "rename", "copy", "move"]
    name: str
    destination: str | None = None
    destination_components: list[str] | None = Field(default=None, max_length=32)
    destination_drive: str | None = Field(default=None, pattern=r"^[A-Z]$")
    recursive: bool = False

    @model_validator(mode="after")
    def check_change(self):
        if self.recursive and self.action not in {"copy", "move", "delete"}:
            raise ValueError("Unexpected recursive action")
        names = [self.name, *self.components]
        if self.action in {"mkdir", "delete"}:
            if self.destination is not None:
                raise ValueError("Unexpected destination")
        elif not self.destination:
            raise ValueError("Destination name required")
        else:
            names.append(self.destination)
        if ((self.destination_components is not None) != (self.action in {"copy", "move"})
                or self.destination_drive is not None and self.destination_components is None):
            raise ValueError("Invalid destination directory")
        names.extend(self.destination_components or [])
        if (any(not valid_file_component(name) for name in names)
                or sum(len(part.encode("utf-16-le")) // 2 + 1 for part in names) > 4000):
            raise ValueError("Invalid managed file path")
        return self


class FileTransferTarget(FileListTarget):
    drive: str = Field(pattern=r"^[A-Z]$")
    components: list[str] = Field(max_length=32)
    direction: Literal["upload", "download"]
    name: str
    size: int | None = Field(default=None, ge=0, le=workstation_transfer.MAX_LIMIT)
    overwrite: bool = False
    expected_sha256: str | None = Field(default=None, pattern=TARGET)

    @model_validator(mode="after")
    def check_transfer(self):
        if (not valid_file_component(self.name) or (self.direction == "upload") != (self.size is not None)
                or self.overwrite and self.direction != "upload"
                or self.expected_sha256 is not None and not self.overwrite):
            raise ValueError("Invalid transfer")
        return self


class FileListEntry(Payload):
    name: str = Field(min_length=1, max_length=255)
    directory: bool
    size: int | None = Field(ge=0, le=2**53 - 1)
    modified: str = Field(max_length=32)
    browse: bool | None = None
    operable: bool | None = None
    readable: bool | None = None
    hidden: bool = False


class FileListResult(Payload):
    entries: list[FileListEntry] = Field(max_length=512)
    truncated: bool
    next_offset: int | None = Field(default=None, ge=1, le=9_007_199_254_740_991)
    writable_scope: bool = True


class InstallProgress(Payload):
    nonce: str = Field(pattern=NONCE)
    received: int = Field(ge=0, le=agent_software.LIMIT)


class RemovalCandidatesTarget(Payload):
    review_target: str | None = Field(default=None, pattern=TARGET)


class UninstallerReview(HashedTarget):
    dependency_sha256: str | None = Field(default=None, pattern=TARGET)
    signature_status: Literal["trusted", "not_verified", "not_applicable", "unavailable"]


class RemovalProduct(HashedTarget):
    name: str = Field(min_length=1, max_length=256)
    version: str = Field(max_length=128)
    publisher: str = Field(max_length=256)
    kind: Literal["msi", "exe", "appx"]
    profile_hint: Literal["standalone-s", "inno-silent", "machine-msi-cache"] | None = None
    personal_execution: bool | None = None
    image_sha256: str | None = Field(default=None, pattern=TARGET)
    image_path: str | None = Field(default=None, max_length=512, pattern=r"^[^\x00-\x1f]+$")
    package_name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9.\-]*_[0-9]+(?:\.[0-9]+){3}_(?:x86|x64|arm|arm64|neutral)_[A-Za-z0-9.\-]*_[a-z0-9]{13}$", max_length=256)
    product_code: str | None = Field(default=None, pattern=r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
    scope: Literal["operator"] | None = None


class RemovalBlock(Payload):
    name: str = Field(min_length=1, max_length=256)
    version: str = Field(max_length=128)
    publisher: str = Field(max_length=256)
    product_code: str | None = Field(default=None, pattern=r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
    scope: Literal["operator"] | None = None
    reason: Literal["protected", "untrusted_registration", "windows_policy", "msi_identity", "no_verified_uninstaller", "unverified_uninstaller_file", "removal_approval_required"]
    approval_target: str | None = Field(default=None, pattern=TARGET)
    profile_hint: Literal["standalone-s", "inno-silent", "machine-msi-cache"] | None = None
    personal_execution: bool | None = None
    image_sha256: str | None = Field(default=None, pattern=TARGET)
    image_path: str | None = Field(default=None, max_length=512, pattern=r"^[^\x00-\x1f]+$")


class RemovalResult(Payload):
    removed: bool
    exit_code: int | None = Field(ge=-(2**31), le=2**31 - 1)
    timed_out: bool
    reboot_required: bool

    @model_validator(mode="after")
    def check_installer_result(self):
        if self.timed_out != (self.exit_code is None) or self.removed and self.timed_out:
            raise ValueError("Invalid installer result")
        if self.reboot_required != (self.exit_code in {3010, 1641}):
            raise ValueError("Invalid installer reboot result")
        return self


class EventFilter(Payload):
    source: str = Field(default="", max_length=128)
    eventId: int | None = Field(default=None, ge=0, le=65535)
    level: int | None = Field(default=None, ge=0, le=5)
    since: str | None = Field(default=None, max_length=32)
    until: str | None = Field(default=None, max_length=32)
    before: int | None = Field(default=None, gt=0, le=2**53 - 1)
    record: int | None = Field(default=None, gt=0, le=2**53 - 1)

    @model_validator(mode="after")
    def check_range(self):
        for value in (self.since, self.until):
            if value and datetime.fromisoformat(value).utcoffset() is None:
                raise ValueError("Timezone required")
        if self.since and self.until and datetime.fromisoformat(self.since) >= datetime.fromisoformat(self.until):
            raise ValueError("Invalid period")
        if self.record is not None and (self.before or self.since or self.until or self.source or
                                        self.eventId is not None or self.level is not None):
            raise ValueError("Specify a single record")
        return self


class JobRequest(Payload):
    operation: OP
    arguments: dict = Field(default_factory=dict, max_length=8)
    confirmed: bool = False
    operator_paths: bool = False
    maintenance: bool = False

    @model_validator(mode="after")
    def check_arguments(self):
        if self.maintenance and self.operation not in MAINTENANCE | {"software_remove", "process_restart"}:
            raise ValueError("Unsupported maintenance operation")
        if self.operation in MUTATIONS and not self.confirmed:
            raise ValueError("Confirmation required")
        if self.operation in ("process_stop", "process_restart"):
            model = (ProcessMaintenanceTarget if self.maintenance else ProcessTarget).model_validate(self.arguments)
        elif self.operation == "process_priority":
            model = ProcessPriorityTarget.model_validate(self.arguments)
        elif self.operation in MUTATIONS and self.operation.startswith("service_"):
            model = ServiceTarget.model_validate(self.arguments)
            if (self.operation == "service_mode") != (model.mode is not None):
                raise ValueError("Invalid service mode")
        elif self.operation == "diagnostics":
            model = DiagnosticTarget.model_validate(self.arguments)
        elif self.operation in NETWORK:
            model = ProbeTarget.model_validate(self.arguments)
        elif self.operation == "print_cancel":
            model = HashedTarget.model_validate(self.arguments)
        elif self.operation in SESSION:
            model = SessionTarget.model_validate(self.arguments)
            if (self.operation == "session_notify" and not (model.message and model.message.strip())
                    or self.operation != "session_notify" and model.message is not None):
                raise ValueError("Invalid session message")
        elif self.operation == "software_candidates":
            model = RemovalCandidatesTarget.model_validate(self.arguments)
        elif self.operation == "software_remove":
            model = RemovalTarget.model_validate(self.arguments)
        elif self.operation == "software_install":
            model = InstallTarget.model_validate(self.arguments)
        elif self.operation == "file_list":
            model = FilePageTarget.model_validate(self.arguments)
        elif self.operation == "file_change":
            model = FileChangeTarget.model_validate(self.arguments)
        elif self.operation == "file_transfer":
            model = FileTransferTarget.model_validate(self.arguments)
            if model.direction == "upload" and not self.confirmed:
                raise ValueError("Confirmation required")
        elif self.operation in POWER:
            model = PowerTarget.model_validate(self.arguments)
        elif self.operation.startswith("events_"):
            model = EventFilter.model_validate(self.arguments)
        else:
            model = Payload.model_validate(self.arguments)
        self.arguments = model.model_dump(exclude_none=True)
        return self


class Poll(Payload):
    nonce: str = Field(pattern=NONCE)


class Result(Poll):
    windows_error: int | None = Field(default=None, strict=True, ge=1, le=2**31 - 1)
    outcome: Literal["completed", "failed"]
    code: str | None = Field(default=None, max_length=40)
    data: dict | None = None


def service_policy():
    raw = os.getenv("YESDESK_WINDOWS_SERVICE_NAMES", "").strip()
    if not raw:
        return None  # The Agent applies the workstation's protection rules.
    return {entry.strip().lower() for entry in raw.split(",") if entry.strip()}


def network_scope(operation, target):
    if operation == "network_dns":
        target = target.rstrip(".").lower()
        if not DNS.fullmatch(target):
            return None
        for scope in os.getenv("YESDESK_WINDOWS_DNS_SUFFIXES", "").split(","):
            scope = scope.strip().lower().rstrip(".")
            if DNS.fullmatch(scope) and (target == scope or target.endswith("." + scope)):
                return {"target": target, "scope": scope}
        return None
    try:
        if "%" in target:
            return None
        address = ipaddress.ip_address(target)
    except ValueError:
        return None
    if (address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local
            or getattr(address, "ipv4_mapped", None) or address.version == 4 and address.packed[0] >= 224):
        return None
    for raw in os.getenv("YESDESK_WINDOWS_PING_NETWORKS", "").split(","):
        try:
            network = ipaddress.ip_network(raw.strip())
        except ValueError:
            continue
        if network.prefixlen and address in network:
            if address.version == 4 and network.prefixlen < 31 and address in (
                    network.network_address, network.broadcast_address):
                continue
            return {"target": str(address), "scope": str(network)}
    return None


def allowed(roles, operation, arguments):
    services = service_policy()
    required = "deployment" if operation in SOFTWARE else "workstations"
    return (required in roles
            and (operation not in FILES or "windows_files" in roles)
            and (operation not in NETWORK or network_scope(operation, arguments["target"]) is not None)
            and (operation != "events_security" or "windows_security" in roles)
            and (operation not in POWER or os.getenv("YESDESK_AGENT_POWER_ENABLED") == "1")
            and ("service" not in arguments or services is None or arguments["service"].lower() in services))


def sign(token, payload):
    raw = json.dumps(payload, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()
    return {"payload": base64.b64encode(raw).decode(),
            "mac": hmac.new(token.encode("ascii"), MAC_PREFIX + raw, hashlib.sha256).hexdigest()}


def agent_at_least(version, minimum):
    parsed = re.fullmatch(r"([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})", version or "")
    return bool(parsed and tuple(map(int, parsed.groups())) >= minimum)


def summary(row):
    return {"id": row["id"], "state": row["state"], "result": row["result"]}


def known_gpsi(db, device_id, product):
    return bool(product.get("product_code") and db.execute(
        """SELECT 1 FROM software_jobs j JOIN software_packages p ON p.id=j.package_id
           JOIN software_job_targets t ON t.job_id=j.id JOIN ad_workstations a ON a.object_id=t.ad_id
           JOIN devices d ON d.id=%s AND d.computer_sid=a.computer_sid
           WHERE p.msi_product_code=%s AND j.operation IN ('install','upgrade')
             AND j.state IN ('assigned','completed')
             AND NOT EXISTS (
                 SELECT 1 FROM software_jobs removal JOIN software_job_targets rt ON rt.job_id=removal.id
                 WHERE removal.package_id=j.package_id AND removal.gpo_id=j.gpo_id AND rt.ad_id=t.ad_id
                   AND removal.operation='remove' AND removal.state='completed'
                   AND removal.finished_at>=j.assigned_at
             ) LIMIT 1""", (device_id, product["product_code"]),
    ).fetchone())


def workstation_policy_slice(variable, device_id, default):
    path = os.getenv(variable, "")
    if not path:
        return default
    try:
        with open(path, "rb") as source:
            raw = source.read(256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            return default
        return json.loads(raw).get(str(device_id), default)
    except (OSError, ValueError, AttributeError):
        return default


def removal_recipes_for_device(db, device_id, include_revoked=False):
    rows = db.execute(
        """SELECT r.id,r.fingerprint,r.kind,r.image_sha256,r.execution_profile,r.revoked_at,a.ou_path AS current_ou FROM windows_removal_recipes r
           JOIN devices d ON d.id=%s AND d.enabled AND d.windows_enrollment
           JOIN ad_workstations a ON a.account_enabled AND d.computer_sid=a.computer_sid AND d.dns_name=a.dns_name
           WHERE (r.revoked_at IS NULL OR %s) AND (r.device_id=d.id OR r.ou_path=a.ou_path)
           ORDER BY r.device_id IS NULL,r.created_at DESC,r.id""", (device_id, include_revoked),
    ).fetchall()
    return [row for row in rows if managed_ad.workstation_policy_ou(row["current_ou"])]


def policy_device(db, device_id):
    row = db.execute(
        """SELECT a.ou_path FROM devices d JOIN ad_workstations a
             ON a.account_enabled AND a.computer_sid=d.computer_sid AND a.dns_name=d.dns_name
           WHERE d.id=%s AND d.enabled AND d.windows_enrollment""", (device_id,),
    ).fetchone()
    return row is not None and managed_ad.workstation_policy_ou(row["ou_path"])


def central_maintenance(db, device_id, kind):
    records = db.execute(
        """SELECT p.id,p.target,p.rule,p.revoked_at,a.ou_path AS current_ou FROM windows_maintenance_policies p
           JOIN devices d ON d.id=%s AND d.enabled AND d.windows_enrollment
           JOIN ad_workstations a ON a.account_enabled AND d.computer_sid=a.computer_sid AND d.dns_name=a.dns_name
           WHERE p.kind=%s AND (p.device_id=d.id OR p.ou_path=a.ou_path)
           ORDER BY p.revoked_at IS NOT NULL,p.device_id IS NULL,p.created_at DESC,p.id""", (device_id, kind),
    ).fetchall()
    rules = {}
    for row in records:
        if managed_ad.workstation_policy_ou(row["current_ou"]):
            rules.setdefault(row["target"].lower(), row)
    return rules


def exe_recipe_for_device(db, device_id, fingerprint):
    return next((row["id"] for row in removal_recipes_for_device(db, device_id)
                 if row["kind"] == "exe" and row["fingerprint"] == fingerprint), None)


def approved_exe_removals(db, device_id):
    if not policy_device(db, device_id):
        return set()
    recipes = removal_recipes_for_device(db, device_id, include_revoked=True)
    central = {row["fingerprint"] for row in recipes if row["kind"] == "exe" and row["revoked_at"] is None}
    revoked = {row["fingerprint"] for row in recipes if row["kind"] == "exe" and row["revoked_at"] is not None}
    values = workstation_policy_slice("YESDESK_APPROVED_UNINSTALLERS_FILE", device_id, [])
    if not isinstance(values, list) or len(values) > 256:
        return central
    return central | {value for value in values
                      if isinstance(value, str) and re.fullmatch(TARGET, value) and value not in revoked}


def maintenance_services(db, device_id):
    if not os.getenv("YESDESK_MAINTENANCE_SIGNING_KEY_FILE") or not policy_device(db, device_id):
        return {}
    values = workstation_policy_slice("YESDESK_MAINTENANCE_POLICY_FILE", device_id, {})
    if not isinstance(values, dict) or len(values) > 128:
        values = {}
    policy = service_policy()
    services = {name.lower(): sorted(set(operations)) for name, operations in values.items()
            if isinstance(name, str) and 1 <= len(name) <= 256
            and isinstance(operations, list) and 0 < len(operations) <= len(MAINTENANCE)
            and all(isinstance(op, str) and op in MAINTENANCE for op in operations)
            and (policy is None or name.lower() in policy)}
    for name, row in central_maintenance(db, device_id, "service").items():
        if row["revoked_at"] is not None:
            services.pop(name, None)
        elif policy is None or name in policy:
            services[name] = row["rule"]["operations"]
    return services


def elevated_exe_profile(target):
    policy_file = os.getenv("YESDESK_ELEVATED_UNINSTALLER_PROFILES_FILE")
    if not policy_file:
        return None
    try:
        with open(policy_file, "rb") as source:
            raw = source.read(256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            return None
        record = json.loads(raw).get(target)
        if (isinstance(record, dict) and set(record) == {"profile", "sha256"}
                and record["profile"] == "standalone-s"
                and isinstance(record["sha256"], str) and re.fullmatch(TARGET, record["sha256"])):
            return record
    except (OSError, ValueError, AttributeError):
        return None
    return None


def maintenance_removal(db, device_id, product, protocol):
    if (protocol < 9 or not os.getenv("YESDESK_MAINTENANCE_SIGNING_KEY_FILE") or product.get("scope") is not None
            or product["kind"] not in {"exe", "msi"}):
        return None
    recipe = next((row for row in removal_recipes_for_device(db, device_id)
                   if row["kind"] == product["kind"] and row["fingerprint"] == product["target"]), None)
    if recipe is None:
        return None
    if recipe["execution_profile"]:
        profile = recipe["execution_profile"]
        if protocol < 10 and profile["profile"] != "standalone-s":
            return None
        return {"recipe": str(recipe["id"]), "kind": product["kind"], **profile}
    if product["kind"] == "exe":
        profile = elevated_exe_profile(product["target"])
        return ({"recipe": str(recipe["id"]), "kind": "exe", **profile}
                if profile and recipe["image_sha256"] == profile["sha256"] else None)
    return {"recipe": str(recipe["id"]), "kind": "msi"} if delivered_machine_msi(db, device_id, product) else None


REVIEWED_REMOVAL_PROFILES = {"machine-msi-cache", "inno-silent", "verified-standalone-s"}


def removal_review_matches(recipe, review, target):
    if recipe.get("profile") not in REVIEWED_REMOVAL_PROFILES:
        return True
    if not review or review.get("target") != target:
        return False
    if recipe["profile"] == "machine-msi-cache":
        return review.get("dependency_sha256") == recipe["sha256"]
    return (review.get("signature_status") == "trusted" and
            (recipe["profile"] != "inno-silent" or
             review.get("dependency_sha256") == recipe["dependency_sha256"]))


def delivered_machine_msi(db, device_id, product):
    # Require the immutable Agent delivery receipt for this installed version.
    version = agent_software.msi_version(product["version"])
    if version is None:
        return False
    deliveries = db.execute(
        """SELECT DISTINCT p.metadata->>'version' AS version FROM native_windows_jobs j
           JOIN agent_software_packages p ON p.sha256=j.software_product->>'sha256'
           JOIN devices d ON d.id=j.device_id AND d.agent_hash=j.agent_hash
           WHERE j.device_id=%s AND j.operation='software_install' AND j.state='completed'
             AND p.kind='msi' AND p.metadata->>'product_code'=%s""", (device_id, product["product_code"]),
    ).fetchall()
    return any(agent_software.msi_version(row["version"]) == version for row in deliveries)


def legacy_restart_images(db, device_id):
    policy_file = os.getenv("YESDESK_MANAGED_RESTART_FILE")
    if not policy_file or not os.getenv("YESDESK_MAINTENANCE_SIGNING_KEY_FILE"):
        return {}
    scope = db.execute(
        """SELECT a.ou_path FROM ad_workstations a JOIN devices d ON d.id=%s AND d.enabled
                        AND d.computer_sid=a.computer_sid AND d.dns_name=a.dns_name
           WHERE a.account_enabled AND cardinality(a.ou_path)>0""", (device_id,),
    ).fetchone()
    if not scope:
        return {}
    try:
        with open(policy_file, "rb") as source:
            raw = source.read(256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            return {}
        rules = json.loads(raw)
        if not isinstance(rules, list) or len(rules) > 1024:
            return {}
        return {image.lower(): (image, digest, None, None) for rule in rules if isinstance(rule, dict)
                and rule.get("ou_path") == scope["ou_path"]
                and isinstance(image := rule.get("image"), str)
                and re.fullmatch(r"[a-zA-Z]:\\[^\x00-\x1f]{1,503}[.]exe", image, re.IGNORECASE)
                and isinstance(digest := rule.get("sha256"), str) and re.fullmatch(TARGET, digest)}
    except (OSError, ValueError):
        return {}



def managed_restart_images(db, device_id):
    if not os.getenv("YESDESK_MAINTENANCE_SIGNING_KEY_FILE") or not policy_device(db, device_id):
        return {}
    images = legacy_restart_images(db, device_id)
    for name, row in central_maintenance(db, device_id, "restart").items():
        if row["revoked_at"] is not None:
            images.pop(name, None)
        else:
            images[name] = (row["target"], row["rule"]["sha256"], row["rule"].get("args_sha256"), str(row["id"]))
    return images


def maintenance_signature(command):
    try:
        with open(os.environ["YESDESK_MAINTENANCE_SIGNING_KEY_FILE"], "rb") as key_file:
            key = serialization.load_pem_private_key(key_file.read(8192), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("Expected P-256 key")
        raw = json.dumps(command, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()
        return {"payload": base64.b64encode(raw).decode(),
                "signature": base64.b64encode(key.sign(raw, ec.ECDSA(hashes.SHA256()))).decode()}
    except (OSError, KeyError, ValueError, TypeError):
        return None


def validate_candidates(db, device_id, data, operator_sid):
    try:
        if set(data) not in ({"rows"}, {"rows", "blocked"}, {"rows", "blocked", "review"}) or not isinstance(data["rows"], list) or len(data["rows"]) > 256:
            raise ValueError("Invalid product list")
        rows = [RemovalProduct.model_validate(item).model_dump() for item in data["rows"]]
        blocked_data = data.get("blocked", [])
        if not isinstance(blocked_data, list) or len(blocked_data) > 256:
            raise ValueError("Invalid blocked product list")
        blocked = [RemovalBlock.model_validate(item).model_dump() for item in blocked_data]
        review = UninstallerReview.model_validate(data["review"]).model_dump() if "review" in data else None
        if len({product["target"] for product in rows}) != len(rows):
            raise ValueError("Duplicate product identity")
        if any(product["scope"] == "operator" and product["kind"] not in {"msi", "appx"} for product in rows):
            raise ValueError("Invalid operator product")
        if any((product["kind"] == "appx") != bool(product["package_name"])
               or product["kind"] == "appx" and (product["scope"] != "operator" or product["product_code"])
               for product in rows):
            raise ValueError("Invalid AppX identity")
        for product in rows:
            for field in ("package_name", "image_path", "image_sha256", "profile_hint", "personal_execution"):
                if product[field] is None:
                    product.pop(field)
        if any(product["kind"] == "msi" and product["product_code"] is None for product in rows):
            raise ValueError("Missing MSI identity")
    except ValueError:
        raise HTTPException(422, "Invalid software candidates") from None
    permitted = []
    for product in rows:
        if known_gpsi(db, device_id, product):
            blocked.append({key: product[key] for key in ("name", "version", "publisher", "product_code", "scope")} | {"reason": "windows_policy"})
        else:
            permitted.append(product)
    reviewed = approved_exe_removals(db, device_id)
    # A rejected entry only becomes a candidate with a centrally approved exact fingerprint.
    for item in blocked[:]:
        fingerprint = item.get("approval_target")
        if (item["reason"] == "removal_approval_required" and fingerprint in reviewed
                and item["product_code"] is None and item["scope"] is None
                and all(candidate["target"] != fingerprint for candidate in permitted)
                and len(permitted) < 256):
            product = {key: item[key] for key in ("name", "version", "publisher", "product_code", "scope")}
            permitted.append(product | {"kind": "exe", "target": fingerprint, "approved_exe": True,
                                        "image_sha256": item["image_sha256"], "image_path": item["image_path"],
                                        "profile_hint": item["profile_hint"], "personal_execution": item["personal_execution"]})
            blocked.remove(item)
        elif fingerprint is None:
            item.pop("approval_target", None)
        for key in ("image_sha256", "image_path", "profile_hint", "personal_execution"):
            if item.get(key) is None:
                item.pop(key, None)
    for item in [*permitted, *blocked]:
        if item.get("scope") == "operator":
            item["user_sid"] = operator_sid
    return {"rows": permitted, **({"blocked": blocked} if "blocked" in data or blocked else {}),
            **({"review": review} if review else {})}


def choose_removal_product(db, device_id, agent_hash, username, session_hash, args):
    candidate = db.execute(
        """SELECT result FROM native_windows_jobs WHERE id=%s AND device_id=%s AND agent_hash=%s
           AND username=%s AND session_hash=%s AND operation='software_candidates' AND state='completed'
           AND expires_at>clock_timestamp()""", (args["candidate_job"], device_id, agent_hash, username, session_hash),
    ).fetchone()
    product = next((item for item in candidate["result"]["rows"] if item["target"] == args["target"]), None) if candidate else None
    if (product is None or known_gpsi(db, device_id, product)
            or product.get("approved_exe") and product["target"] not in approved_exe_removals(db, device_id)):
        raise HTTPException(409, "Software removal policy or inventory changed")
    return product | {"review": candidate["result"].get("review")}


def install_routes(app, Db, Cred, windows_agent_device):
    # Import here so the account and API modules can both register routes.
    from local_auth import current_local, local_session_hash, write_audit

    def audit(db, row, state, result=None):
        operation = row["operation"]
        if operation == "file_change":
            operation += "_" + row["arguments"]["action"]
        if operation == "file_transfer":
            operation += "_" + row["arguments"]["direction"]
        if row["arguments"].get("maintenance") is True:
            operation += "_maintenance"
        arguments = row["arguments"]
        fields = [state, f"job={row['id']}"]
        if row["operation"] in SESSION:
            fields.append(f"session={arguments['session']}")
        elif "pid" in arguments:
            fields.append(f"pid={arguments['pid']}")
        elif "service" in arguments:
            fields.append(f"service={arguments['service']}")
        if result and result.get("code") in FAILURES:
            fields.append(f"code={result['code']}")
        if result and type(result.get("windows_error")) is int:
            fields.append(f"win32={result['windows_error']}")
        if result and type(result.get("exit_code")) is int:
            fields.append(f"exit={result['exit_code']}")
        write_audit(db, row["username"], f"windows_{operation}", row["device_id"], ":".join(fields))

    def transition(db, row, state, result=None):
        db.execute("UPDATE native_windows_jobs SET state=%s,result=%s WHERE id=%s",
                   (state, Jsonb(result) if result is not None else None, row["id"]))
        audit(db, row, state, result)
        return summary({**row, "state": state, "result": result})

    def expire(db, device_id):
        rows = db.execute(
            """UPDATE native_windows_jobs
               SET state=CASE WHEN state='queued' THEN 'expired' ELSE 'unconfirmed' END
               WHERE device_id=%s AND state IN ('queued','running','scheduled') AND expires_at<=clock_timestamp()
               RETURNING id,username,device_id,operation,arguments,state""", (device_id,),
        ).fetchall()
        for row in rows:
            audit(db, row, row["state"])

    def authorize(db, cred):
        user = current_local(db, cred.credentials)
        roles = user.get("permissions", ()) if user.get("managed_ad") and user.get("ad_mfa") else ()
        if "workstations" not in roles and "deployment" not in roles:
            raise HTTPException(403, "Native Windows permission denied")
        return user, roles

    def recipe_operator(db, cred):
        user, roles = authorize(db, cred)
        if "deployment" not in roles:
            raise HTTPException(403, "Software removal approval denied")
        return user

    def validate_policy_scope(db, payload):
        if payload.device_id:
            found = db.execute(
                """SELECT d.agent_hash,a.ou_path FROM devices d JOIN ad_workstations a
                     ON a.account_enabled AND a.computer_sid=d.computer_sid AND a.dns_name=d.dns_name
                   WHERE d.id=%s AND d.enabled AND d.windows_enrollment""", (payload.device_id,),
            ).fetchone()
            if (found and managed_ad.workstation_policy_ou(found["ou_path"])
                    and managed_ad.device_lease(db, payload.device_id, found["agent_hash"])):
                return
        elif managed_ad.workstation_policy_ou(payload.ou_path):
            found = db.execute(
                """SELECT 1 FROM ad_workstations a JOIN managed_device_leases m ON m.ad_id=a.object_id
                   JOIN devices d ON d.id=m.device_id AND d.enabled AND d.windows_enrollment
                     AND d.agent_hash=m.agent_hash AND d.computer_sid=a.computer_sid AND d.dns_name=a.dns_name
                   WHERE a.account_enabled AND a.ou_path=%s::text[]
                     AND m.valid_until>clock_timestamp() LIMIT 1""", (payload.ou_path,),
            ).fetchone()
            if found:
                return
        raise HTTPException(409, "Device or AD organizational unit unavailable")

    def maintenance_operator(db, cred):
        user, roles = authorize(db, cred)
        if "workstations" not in roles or "deployment" not in roles:
            raise HTTPException(403, "Workstation maintenance permission required")
        return user

    @app.get("/v2/windows-maintenance-policies")
    def list_maintenance_policies(db: Db, cred: Cred, offset: Annotated[int, Query(ge=0)] = 0):
        maintenance_operator(db, cred)
        rows = db.execute(
            """SELECT * FROM windows_maintenance_policies
               ORDER BY created_at DESC,id LIMIT 101 OFFSET %s""", (offset,),
        ).fetchall()
        return {"rows": rows[:100], "has_next": len(rows) > 100}

    @app.post("/v2/windows-maintenance-policies", status_code=201)
    def create_maintenance_policy(payload: MaintenanceApproval, db: Db, cred: Cred):
        user = maintenance_operator(db, cred)
        validate_policy_scope(db, payload)
        rule = ({"operations": sorted(set(payload.operations))} if payload.kind == "service"
                else {"sha256": payload.sha256, "args_sha256": payload.args_sha256})
        row = db.execute(
            """INSERT INTO windows_maintenance_policies(id,device_id,ou_path,kind,target,rule,approved_by)
               VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id""",
            (uuid4(), payload.device_id, payload.ou_path, payload.kind, payload.target, Jsonb(rule), user["username"]),
        ).fetchone()
        if not row:
            raise HTTPException(409, "Maintenance policy already approved")
        write_audit(db, user["username"], "windows_maintenance_policy", row["id"], f"approved:{payload.kind}")
        return row

    @app.delete("/v2/windows-maintenance-policies/{policy_id}")
    def revoke_maintenance_policy(policy_id: UUID, db: Db, cred: Cred):
        user = maintenance_operator(db, cred)
        row = db.execute(
            """UPDATE windows_maintenance_policies SET revoked_at=clock_timestamp(),revoked_by=%s
               WHERE id=%s AND revoked_at IS NULL RETURNING kind""", (user["username"], policy_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Maintenance policy unavailable")
        write_audit(db, user["username"], "windows_maintenance_policy", policy_id, f"revoked:{row['kind']}")
        return {"id": policy_id}

    @app.get("/v2/windows-removal-recipes")
    def list_removal_recipes(db: Db, cred: Cred, offset: Annotated[int, Query(ge=0)] = 0,
                             fingerprint: Annotated[str | None, Query(pattern=TARGET)] = None):
        recipe_operator(db, cred)
        scopes = db.execute(
            """SELECT a.ou_path, count(*) AS device_count
               FROM ad_workstations a JOIN managed_device_leases m ON m.ad_id=a.object_id
               JOIN devices d ON d.id=m.device_id AND d.enabled AND d.windows_enrollment
                 AND d.agent_hash=m.agent_hash AND d.computer_sid=a.computer_sid AND d.dns_name=a.dns_name
               WHERE a.account_enabled AND cardinality(a.ou_path)>0 AND m.valid_until>clock_timestamp()
               GROUP BY a.ou_path ORDER BY a.ou_path""",
        ).fetchall()
        rows = db.execute(
            """SELECT id,device_id,ou_path,fingerprint,image_sha256,name,version,publisher,kind,approved_by,created_at,
                      revoked_at,revoked_by,execution_profile
               FROM windows_removal_recipes
               WHERE (%s::text IS NULL OR fingerprint=%s)
               ORDER BY created_at DESC,id LIMIT 101 OFFSET %s""", (fingerprint, fingerprint, offset),
        ).fetchall()
        return {"scopes": [scope for scope in scopes if managed_ad.workstation_policy_ou(scope["ou_path"])],
                "rows": rows[:100], "has_next": len(rows) > 100}

    @app.post(PREFIX + "/removal-recipes", status_code=201)
    def approve_removal_recipe(device_id: UUID, payload: RemovalApproval, db: Db, cred: Cred):
        user = recipe_operator(db, cred)
        candidate = db.execute(
            """SELECT j.result,j.agent_hash FROM native_windows_jobs j JOIN devices d ON d.id=j.device_id
               WHERE j.id=%s AND d.id=%s AND d.enabled AND d.agent_hash=j.agent_hash
                 AND j.username=%s AND j.session_hash=%s AND j.operation='software_candidates'
                 AND j.state='completed' AND j.expires_at>clock_timestamp()""",
            (payload.candidate_job, device_id, user["username"], local_session_hash(cred.credentials)),
        ).fetchone()
        if not candidate or not managed_ad.device_lease(db, device_id, candidate["agent_hash"]):
            raise HTTPException(409, "Software removal policy or inventory changed")
        match = next((item for item in candidate["result"].get("blocked", ())
                      if item.get("approval_target") == payload.target
                      and item["reason"] == "removal_approval_required"), None)
        kind = "exe"
        if match is None:
            match = next((item for item in candidate["result"]["rows"]
                          if item["target"] == payload.target and item.get("scope") is None
                          and item["kind"] in {"msi", "exe"}), None)
            if not match or known_gpsi(db, device_id, match):
                raise HTTPException(409, "Software removal policy or inventory changed")
            kind = match["kind"]
        validate_policy_scope(db, payload)
        profile = None
        image_digest = payload.verified_sha256
        if payload.sample_recipe:
            sample = db.execute(
                """SELECT image_sha256,execution_profile FROM windows_removal_recipes
                   WHERE id=%s AND fingerprint=%s AND kind=%s AND revoked_at IS NULL
                     AND execution_profile IS NOT NULL FOR SHARE""",
                (payload.sample_recipe, payload.target, kind),
            ).fetchone()
            if sample is None:
                raise HTTPException(409, "Verified sample unavailable")
            image_digest = sample["image_sha256"]
            profile = sample["execution_profile"]
        if (kind == "exe" and (image_digest is None or image_digest != match.get("image_sha256"))):
            raise HTTPException(422, "Uninstaller digest verification required")
        if kind == "msi" and image_digest is not None:
            raise HTTPException(422, "Invalid MSI recipe")
        if payload.execution and match.get("profile_hint") not in (None, payload.execution):
            raise HTTPException(422, "Uninstaller profile does not match registered command")
        if payload.execution == "machine-msi-cache":
            if kind != "msi":
                raise HTTPException(422, "A machine MSI registration is required")
            profile = {"profile": payload.execution, "sha256": payload.dependency_sha256}
        elif payload.execution:
            if kind != "exe":
                raise HTTPException(422, "A verified EXE registration is required")
            profile = {"profile": "verified-standalone-s" if payload.execution == "standalone-s" else payload.execution,
                       "sha256": payload.verified_sha256}
            if payload.dependency_sha256:
                profile["dependency_sha256"] = payload.dependency_sha256
        row = db.execute(
            """INSERT INTO windows_removal_recipes(id,device_id,ou_path,fingerprint,kind,name,version,publisher,
                                                 approved_by,image_sha256,execution_profile)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id""",
            (uuid4(), payload.device_id, payload.ou_path, payload.target, kind, match["name"], match["version"],
             match["publisher"], user["username"], image_digest, Jsonb(profile) if profile else None),
        ).fetchone()
        if not row:
            raise HTTPException(409, "Removal recipe already approved")
        write_audit(db, user["username"], "windows_removal_recipe", device_id,
                    f"approved:recipe={row['id']}:target={payload.target}")
        return row

    @app.delete("/v2/windows-removal-recipes/{recipe_id}")
    def revoke_removal_recipe(recipe_id: UUID, db: Db, cred: Cred):
        user = recipe_operator(db, cred)
        row = db.execute(
            """UPDATE windows_removal_recipes SET revoked_at=clock_timestamp(),revoked_by=%s
               WHERE id=%s AND revoked_at IS NULL RETURNING id""", (user["username"], recipe_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Removal recipe unavailable")
        write_audit(db, user["username"], "windows_removal_recipe", recipe_id, f"revoked:recipe={recipe_id}")
        return {"id": recipe_id}

    @app.get(PREFIX)
    def capability(device_id: UUID, db: Db, cred: Cred):
        _, roles = authorize(db, cred)
        row = db.execute(
            """SELECT d.agent_hash, d.metadata->>'agent_version' AS agent_version, n.seen_at, n.protocol, n.session_lock,
                      COALESCE(n.seen_at > clock_timestamp()-interval '25 seconds',false) AS ready
               FROM devices d LEFT JOIN native_windows_agents n
                 ON n.device_id=d.id AND n.agent_hash=d.agent_hash
               WHERE d.id=%s AND d.enabled""", (device_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Device unavailable")
        if row["ready"] and managed_ad.device_lease(db, device_id, row["agent_hash"]):
            if "workstations" not in roles:
                return {"status": "ready", "software_install": row["protocol"] >= 3,
                        "software_removal": row["protocol"] >= 2}
            return {"status": "ready", "session_lock": row["session_lock"], "power": os.getenv("YESDESK_AGENT_POWER_ENABLED") == "1",
                    **({"power_delay": True} if agent_at_least(row["agent_version"], (4, 5, 7)) else {}),
                    **({"file_operator_browser": True, "file_transfer_limit": workstation_transfer.limit()}
                       if row["protocol"] >= 6 and "windows_files" in roles else {}),
                    **({"software_install": "deployment" in roles} if row["protocol"] >= 3 else {}),
                    **({"extended": True, "software_removal": "deployment" in roles,
                        "ping": bool(os.getenv("YESDESK_WINDOWS_PING_NETWORKS", "").strip()),
                        "dns": bool(os.getenv("YESDESK_WINDOWS_DNS_SUFFIXES", "").strip())}
                       if row["protocol"] >= 2 else {})}
        supports_native = agent_at_least(row["agent_version"], (4, 5, 4))
        status = ("uninstalled" if row["agent_hash"] is None else
                  "offline" if row["seen_at"] or supports_native else
                  "unsupported")
        return {"status": status, "power": False}

    @app.post(PREFIX + "/jobs", status_code=201)
    def queue(device_id: UUID, payload: JobRequest, db: Db, cred: Cred):
        user, roles = authorize(db, cred)
        if not allowed(roles, payload.operation, payload.arguments):
            write_audit(db, user["username"], f"windows_{payload.operation}", device_id, "denied")
            db.commit()
            raise HTTPException(403, "Native Windows permission denied")
        device = db.execute(
            """SELECT d.agent_hash, d.metadata->>'agent_version' AS version, n.protocol, n.session_lock FROM devices d JOIN native_windows_agents n
                 ON n.device_id=d.id AND n.agent_hash=d.agent_hash
               WHERE d.id=%s AND d.enabled AND d.windows_enrollment
                 AND n.seen_at > clock_timestamp()-interval '25 seconds' FOR UPDATE OF d""",
            (device_id,),
        ).fetchone()
        if not device or not managed_ad.device_lease(db, device_id, device["agent_hash"]):
            raise HTTPException(409, "Native agent unavailable")
        if payload.operation in {"diagnostics", "service_pause", "service_continue"} or (
                payload.operation in POWER and payload.arguments):
            if not agent_at_least(device["version"], (4, 5, 7)):
                raise HTTPException(409, "Agent update required")
        if payload.operation == "session_lock" and not device["session_lock"]:
            raise HTTPException(409, "Agent update required for session lock")
        if payload.operation in EXTENDED and device["protocol"] < 2:
            raise HTTPException(409, "Agent update required")
        if payload.operation in OPERATOR_ADMIN:
            if device["protocol"] < 7 and payload.operation in MUTATIONS:
                raise HTTPException(409, "Agent update required for personal Windows authorization")
            if device["protocol"] >= 7:
                payload.arguments["operator_context"] = True
        if payload.maintenance and payload.operation in MAINTENANCE:
            service = payload.arguments["service"].lower()
            if (device["protocol"] < 8 or
                    payload.operation not in maintenance_services(db, device_id).get(service, [])):
                write_audit(db, user["username"], f"windows_{payload.operation}_maintenance", device_id, "denied")
                db.commit()
                raise HTTPException(403, "Maintenance authorization denied")
            payload.arguments["maintenance"] = True
            policy = central_maintenance(db, device_id, "service").get(service)
            if policy:
                payload.arguments["service_policy"] = str(policy["id"])
        if payload.maintenance and payload.operation == "process_restart":
            image = managed_restart_images(db, device_id).get(payload.arguments["image"].lower())
            if device["protocol"] < 9 or image is None or image[2] is not None and device["protocol"] < 10:
                write_audit(db, user["username"], "windows_process_restart_maintenance", device_id, "denied")
                db.commit()
                raise HTTPException(403, "Maintenance authorization denied")
            payload.arguments.update(image=image[0], sha256=image[1], maintenance=True)
            if image[2]:
                payload.arguments["args_sha256"] = image[2]
            if image[3]:
                payload.arguments["restart_policy"] = image[3]
        if payload.operation in FILES:
            if device["protocol"] < 6 or not payload.operator_paths:
                raise HTTPException(409, "Client and Agent must support operator drive paths")
            if "offset" in payload.arguments and device["protocol"] < 7:
                raise HTTPException(409, "Agent update required for directory pagination")
            payload.arguments["operator_context"] = True
            if payload.operation in {"file_transfer", "file_change"}:
                maximum = workstation_transfer.limit()
                if payload.arguments.get("size", 0) > maximum:
                    raise HTTPException(413, "file_too_large")
                payload.arguments["limit"] = maximum
        if payload.operation == "software_install" and device["protocol"] < 3:
            raise HTTPException(409, "Agent update required")
        expire(db, device_id)
        session_hash = local_session_hash(cred.credentials)
        product = None
        if payload.operation in NETWORK:
            payload.arguments = network_scope(payload.operation, payload.arguments["target"])
            if payload.arguments is None:
                raise HTTPException(403, "Network target is outside policy")
        if payload.operation == "software_remove":
            product = choose_removal_product(db, device_id, device["agent_hash"], user["username"],
                                             session_hash, payload.arguments)
            if device["protocol"] < 7:
                raise HTTPException(409, "Agent update required for personal software removal")
            payload.arguments = {"target": product["target"], "operator_context": True}
            if not payload.maintenance and product.get("personal_execution") is False:
                write_audit(db, user["username"], "windows_software_remove", device_id, "denied:windows_permission")
                db.commit()
                raise HTTPException(403, "Windows operator lacks machine uninstall rights")
            if payload.maintenance:
                recipe = maintenance_removal(db, device_id, product, device["protocol"])
                review = product.pop("review", None)
                if (recipe is None or device["session_lock"] and
                        not removal_review_matches(recipe, review, product["target"])):
                    write_audit(db, user["username"], "windows_software_remove_maintenance", device_id, "denied")
                    db.commit()
                    raise HTTPException(403, "Maintenance authorization denied")
                payload.arguments.update(maintenance=True, **recipe)
            product.pop("review", None)
            if product.get("approved_exe"):
                payload.arguments["approved_exe"] = True
                central = exe_recipe_for_device(db, device_id, product["target"])
                if central is not None:
                    payload.arguments["central_recipe"] = str(central)
            if product.get("scope") == "operator":
                payload.arguments["operator_product"] = True
                if product["kind"] == "appx":
                    payload.arguments["appx_product"] = True
        if payload.operation == "software_install":
            product = agent_software.ticket(agent_software.lookup(db, UUID(payload.arguments["package"])))
            if known_gpsi(db, device_id, product):
                raise HTTPException(409, "software_managed_by_policy")
        if payload.operation in INSTALLER:
            if db.execute(
                """SELECT 1 FROM native_windows_jobs WHERE device_id=%s AND operation IN ('software_remove','software_install')
                   AND (state IN ('queued','running','scheduled') OR
                        (state='unconfirmed' AND (result IS NULL OR result->>'timed_out'='true')
                         AND created_at>clock_timestamp()-interval '10 minutes'))
                   LIMIT 1""", (device_id,),
            ).fetchone():
                raise HTTPException(409, "Software operation already pending")
        if payload.operation not in MUTATIONS and payload.operation != "file_transfer":
            existing = db.execute(
                """SELECT id,state,result FROM native_windows_jobs
                   WHERE device_id=%s AND agent_hash=%s AND session_hash=%s AND username=%s
                     AND operation=%s AND arguments=%s AND state IN ('queued','running')
                   ORDER BY expires_at LIMIT 1""",
                (device_id, device["agent_hash"], session_hash, user["username"],
                 payload.operation, Jsonb(payload.arguments)),
            ).fetchone()
            if existing:
                return summary(existing)
        if payload.operation in POWER and db.execute(
            """SELECT 1 FROM native_windows_jobs WHERE device_id=%s
               AND operation IN ('power_restart','power_shutdown')
               AND state IN ('queued','running','scheduled') LIMIT 1""", (device_id,),
        ).fetchone():
            raise HTTPException(409, "Power operation already pending")
        if db.execute(
            """SELECT count(*) AS pending FROM native_windows_jobs
               WHERE device_id=%s AND state IN ('queued','running','scheduled')""", (device_id,),
        ).fetchone()["pending"] >= 8:
            raise HTTPException(429, "Device has too many jobs")
        sid = db.execute("SELECT sid FROM local_ad_identities WHERE username=%s",
                         (user["username"],)).fetchone()["sid"]
        row = db.execute(
            """INSERT INTO native_windows_jobs
               (id,device_id,agent_hash,username,operator_sid,session_hash,operation,arguments,software_product,state,expires_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,'queued',clock_timestamp()+%s*interval '1 second')
               RETURNING *""",
            (uuid4(), device_id, device["agent_hash"], user["username"], sid, session_hash,
             payload.operation, Jsonb(payload.arguments), Jsonb(product) if product is not None else None,
             120 if payload.operation == "file_transfer" else 30),
        ).fetchone()
        if payload.operation in MUTATIONS:
            audit(db, row, "requested")
            audit(db, row, "authorized")
        audit(db, row, "queued")
        return summary(row)

    def owned_job(device_id, job_id, db, cred):
        user, roles = authorize(db, cred)
        expire(db, device_id)
        row = db.execute(
            """SELECT * FROM native_windows_jobs WHERE device_id=%s AND id=%s AND username=%s
               AND session_hash=%s FOR UPDATE""",
            (device_id, job_id, user["username"], local_session_hash(cred.credentials)),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Job unavailable")
        if row["operation"] in FILES and (
                row["arguments"].get("operator_context") is not True
                or not allowed(roles, row["operation"], row["arguments"])
                or not active_operator(db, row)
                or not db.execute("SELECT 1 FROM devices WHERE id=%s AND enabled AND agent_hash=%s",
                                  (device_id, row["agent_hash"])).fetchone()
                or not managed_ad.device_lease(db, device_id, row["agent_hash"])):
            raise HTTPException(403, "Managed file browsing denied")
        if not allowed(roles, row["operation"], row["arguments"]):
            raise HTTPException(403, "Native Windows permission denied")
        return row

    @app.get(PREFIX + "/jobs/{job_id}")
    def status(device_id: UUID, job_id: UUID, db: Db, cred: Cred):
        row = owned_job(device_id, job_id, db, cred)
        if row["operation"] == "software_candidates" and row["state"] == "completed":
            row["result"]["candidate_job"] = str(row["id"])
            capability = db.execute(
                "SELECT protocol,session_lock FROM native_windows_agents WHERE device_id=%s AND agent_hash=%s",
                (device_id, row["agent_hash"]),
            ).fetchone()
            for item in row["result"]["rows"]:
                recipe = maintenance_removal(db, device_id, item, capability["protocol"]) if capability else None
                needs_review = bool(recipe and capability["session_lock"] and
                                    recipe.get("profile") in REVIEWED_REMOVAL_PROFILES)
                reviewed = row["arguments"].get("review_target") == item["target"]
                item["maintenance"] = bool(recipe and (not needs_review or not reviewed or
                    removal_review_matches(recipe, row["result"].get("review"), item["target"])))
                if needs_review:
                    item["maintenance_review_required"] = not reviewed
                    if reviewed and not item["maintenance"]:
                        item["maintenance_review_failed"] = True
        if row["operation"] == "process_list" and row["state"] == "completed":
            capability = db.execute(
                "SELECT protocol FROM native_windows_agents WHERE device_id=%s AND agent_hash=%s",
                (device_id, row["agent_hash"]),
            ).fetchone()
            protocol = capability["protocol"] if capability else 0
            images = managed_restart_images(db, device_id) if protocol >= 9 else {}
            for item in row["result"].get("rows", ()):
                if not isinstance(item, dict) or item.get("restartable") is True:
                    continue
                path = item.get("path")
                if item.get("restart_reason") == "protected":
                    reason = "protected"
                elif type(item.get("session")) is not int or item["session"] < 1:
                    reason = "restart_session_missing"
                elif not isinstance(item.get("started_at"), str) or not isinstance(path, str):
                    reason = "process_changed"
                elif protocol < 9:
                    reason = "maintenance_unavailable"
                elif path.lower() not in images:
                    reason = "restart_not_approved"
                elif images[path.lower()][2] and protocol < 10:
                    reason = "maintenance_unavailable"
                else:
                    item["maintenance_restart"] = True
                    continue
                item["maintenance_restart_reason"] = reason
        if row["operation"] == "service_list" and row["state"] == "completed":
            policy = service_policy()
            if policy is None:
                rows = row["result"].get("rows")
                policy = {
                    item["name"].lower() for item in rows if isinstance(item, dict)
                    and item.get("manageable") is True and isinstance(item.get("name"), str)
                } if isinstance(rows, list) else set()
            row["result"]["allowed"] = sorted(policy)
            capability = db.execute(
                "SELECT protocol FROM native_windows_agents WHERE device_id=%s AND agent_hash=%s",
                (device_id, row["agent_hash"]),
            ).fetchone()
            if capability and capability["protocol"] >= 8:
                row["result"]["maintenance"] = maintenance_services(db, device_id)
        if row["operation"] == "software_install":
            return summary(row) | {"received": row["installer_progress"], "size": row["software_product"]["size_bytes"],
                                   "installer_started": row["installer_started_at"] is not None}
        return summary(row)

    @app.get(PREFIX + "/software-history")
    def software_history(device_id: UUID, db: Db, cred: Cred, offset: int = 0):
        _, roles = authorize(db, cred)
        if "deployment" not in roles and "audit" not in roles:
            raise HTTPException(403, "Software history denied")
        if not 0 <= offset <= 10000:
            raise HTTPException(422, "Invalid offset")
        expire(db, device_id)
        rows = db.execute(
            """SELECT id, device_id, username, created_at, state, software_product AS product, result, operation
               FROM native_windows_jobs WHERE device_id=%s AND operation IN ('software_remove','software_install')
               ORDER BY created_at DESC,id LIMIT 51 OFFSET %s""", (device_id, offset),
        ).fetchall()
        return {"rows": rows[:50], "more": len(rows) > 50}

    @app.delete(PREFIX + "/jobs/{job_id}")
    def cancel(device_id: UUID, job_id: UUID, db: Db, cred: Cred):
        row = owned_job(device_id, job_id, db, cred)
        cancellable_transfer = (row["operation"] in {"file_change", "file_transfer"} and row["state"] == "running"
                                and row["installer_started_at"] is None)
        if row["state"] != "queued" and not cancellable_transfer:
            raise HTTPException(409, "Job can no longer be cancelled")
        return transition(db, row, "cancelled")

    def active_operator(db, row):
        return db.execute(
            """SELECT 1 FROM local_sessions s JOIN local_accounts a USING(username)
               JOIN managed_ad_accounts m USING(username) JOIN local_ad_identities i USING(username)
               JOIN local_ad_mfa_sessions f ON f.token_hash=s.token_hash AND f.sid=i.sid
               WHERE s.token_hash=%s AND a.enabled AND a.username=%s
                 AND i.sid=%s AND s.expires_at>clock_timestamp()""",
            (row["session_hash"], row["username"], row["operator_sid"]),
        ).fetchone()

    @app.post(AGENT_PREFIX + "/poll")
    def poll(device_id: UUID, payload: Poll, db: Db, cred: Cred, request: Request):
        windows_agent_device(device_id, db, cred)
        token = cred.credentials
        agent_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        if not managed_ad.device_lease(db, device_id, agent_hash):
            raise HTTPException(403, "Managed device lease required")
        protocol = 2 if request.headers.get("X-Yesdesk-Native-Protocol") == "2" else 1
        if protocol == 2 and request.headers.get("X-Yesdesk-Agent-Software") == "1":
            protocol = {"1": 4, "2": 5, "3": 6, "4": 7}.get(request.headers.get("X-Yesdesk-Agent-Files"), 3)
        if protocol == 7 and request.headers.get("X-Yesdesk-Operator-Admin") != "1":
            protocol = 6
        if protocol == 7:
            protocol = {"1": 8, "2": 9, "3": 10}.get(request.headers.get("X-Yesdesk-Maintenance"), 7)
        if protocol >= 4:
            workstation_transfer.cleanup(db)
        session_lock = protocol >= 7 and request.headers.get("X-Yesdesk-Session-Lock") == "1"
        db.execute(
            """INSERT INTO native_windows_agents (device_id,agent_hash,seen_at,protocol,session_lock)
               VALUES (%s,%s,clock_timestamp(),%s,%s)
               ON CONFLICT(device_id) DO UPDATE SET agent_hash=excluded.agent_hash,
                   seen_at=excluded.seen_at,protocol=excluded.protocol,session_lock=excluded.session_lock""",
            (device_id, agent_hash, protocol, session_lock),
        )
        expire(db, device_id)
        db.execute("""DELETE FROM native_windows_jobs WHERE id IN (
                          SELECT id FROM native_windows_jobs
                          WHERE device_id=%s AND operation NOT IN ('software_remove','software_install') AND expires_at<clock_timestamp()-interval '1 day'
                          ORDER BY expires_at LIMIT 64
                      )""", (device_id,))
        row = db.execute(
            """SELECT * FROM native_windows_jobs WHERE device_id=%s AND state='queued'
                 AND (operation<>'file_transfer' OR arguments->>'direction'='download' OR arguments ? 'sha256')
               ORDER BY expires_at LIMIT 1 FOR UPDATE""", (device_id,),
        ).fetchone()
        if not row:
            return {"job": None}
        anchor = active_operator(db, row)
        if anchor and row["agent_hash"] == agent_hash:
            try:
                roles = managed_ad.operator_roles(row["operator_sid"])
            except managed_ad.DirectoryUnavailable:
                return {"job": None}
            operation, arguments = row["operation"], row["arguments"]
            permit = (operation not in EXTENDED or protocol >= 2) and allowed(roles, operation, arguments)
            if operation in OPERATOR_ADMIN and (operation in MUTATIONS or protocol >= 7):
                permit = permit and protocol >= 7 and arguments.get("operator_context") is True
            if operation == "session_lock":
                permit = permit and session_lock
            maintenance = arguments.get("maintenance") is True
            if maintenance and operation in MAINTENANCE:
                service = arguments["service"].lower()
                policy = central_maintenance(db, device_id, "service").get(service)
                permit = (permit and protocol >= 8 and
                          (str(policy["id"]) if policy else None) == arguments.get("service_policy") and
                          operation in maintenance_services(db, device_id).get(service, ()))
            if maintenance and operation == "process_restart":
                permit = (permit and protocol >= 9 and managed_restart_images(db, device_id)
                          .get(arguments["image"].lower()) ==
                          (arguments["image"], arguments["sha256"], arguments.get("args_sha256"), arguments.get("restart_policy"))
                          and (not arguments.get("args_sha256") or protocol >= 10))
            if operation in FILES:
                permit = permit and protocol >= 6 and arguments.get("operator_context") is True
            if permit and operation in NETWORK:
                permit = arguments == network_scope(operation, arguments["target"])
            if permit and operation == "software_remove":
                if arguments.get("operator_context") is not True or protocol < 7:
                    permit = False
                if arguments.get("approved_exe"):
                    permit = (permit and request.headers.get("X-Yesdesk-Approved-Removal") == "1"
                              and arguments["target"] in approved_exe_removals(db, device_id))
                    if permit and arguments.get("central_recipe"):
                        permit = str(exe_recipe_for_device(db, device_id, arguments["target"])) == arguments["central_recipe"]
                if maintenance:
                    recipe = maintenance_removal(db, device_id, row["software_product"], protocol)
                    permit = permit and recipe is not None and all(arguments.get(key) == value
                                                               for key, value in recipe.items())
                try:
                    permit = permit and not known_gpsi(db, device_id, row["software_product"])
                except HTTPException:
                    permit = False
            if operation == "software_install":
                permit = permit and protocol >= 3 and not known_gpsi(db, device_id, row["software_product"])
            if permit:
                # Commit the one-time authorization before exposing the operation to the agent.
                issued = db.execute(
                    """UPDATE native_windows_jobs SET state='running',claim_nonce=%s,
                           expires_at=clock_timestamp()+%s*interval '1 second'
                       WHERE id=%s AND expires_at>clock_timestamp()
                         AND EXISTS (SELECT 1 FROM local_sessions s
                                     WHERE s.token_hash=native_windows_jobs.session_hash
                                       AND s.expires_at>clock_timestamp())
                       RETURNING floor(extract(epoch FROM clock_timestamp()))::bigint AS issued_at""",
                    (payload.nonce, 660 if operation == "software_install" else
                     165 if operation == "software_remove" else 120 if operation == "file_transfer" else 60, row["id"]),
                ).fetchone()
                if issued:
                    outbound = {key: value for key, value in arguments.items() if key != "central_recipe"}
                    if maintenance:
                        keys = {
                            "software_remove": ("target", "kind", "profile", "sha256", "dependency_sha256"),
                            "process_restart": ("pid", "started", "session", "image", "sha256", "args_sha256"),
                        }.get(operation, ("service", "mode"))
                        scoped = {key: arguments[key] for key in keys if key in arguments}
                        ticket = maintenance_signature({
                            "id": str(row["id"]), "device_id": str(device_id),
                            "operator_sid": row["operator_sid"], "operation": operation,
                            "arguments": scoped,
                            "expires": issued["issued_at"] + 8,
                        })
                        if ticket is None:
                            transition(db, row, "failed", {"code": "maintenance_authorization"})
                            return {"job": None}
                        outbound = dict(scoped)
                        outbound["maintenance_ticket"] = ticket
                    if row["operation"] in MUTATIONS:
                        audit(db, row, "issued")
                    audit(db, row, "running")
                    db.commit()
                    return {"job": sign(token, {
                        "id": str(row["id"]), "device_id": str(device_id), "nonce": payload.nonce,
                        "operator_sid": row["operator_sid"], "operation": row["operation"],
                        "arguments": (row["software_product"] if operation == "software_install" else
                                      ({"explain": True, **({"file_reasons": True} if protocol >= 4 else {}),
                                        **({"operator_inventory": True, "operator_context": True} if protocol >= 7 else {}),
                                        **({"approval_details": True} if request.headers.get("X-Yesdesk-Removal-Recipes") == "1" else {}),
                                        **({"operator_removal_rights": True} if session_lock and protocol >= 7 else {}),
                                        **({"review_target": arguments["review_target"]} if session_lock and "review_target" in arguments else {}),
                                        **({"explain_approval": True} if protocol >= 7 and request.headers.get("X-Yesdesk-Approved-Removal") == "1" else {})})
                                      if operation == "software_candidates" and protocol >= 3 else
                                      outbound),
                        "expires": issued["issued_at"] + 8,
                    })}
                expire(db, device_id)
                return {"job": None}
        transition(db, row, "cancelled")
        return {"job": None}

    def active_transfer(db, row):
        try:
            valid = active_operator(db, row) and allowed(
                managed_ad.operator_roles(row["operator_sid"]), row["operation"], row["arguments"])
        except managed_ad.DirectoryUnavailable:
            raise HTTPException(503, "Directory unavailable") from None
        if row["arguments"].get("operator_context") is not True or not valid or row["expires_at"].timestamp() <= time.time() or not managed_ad.device_lease(db, row["device_id"], row["agent_hash"]):
            raise HTTPException(403, "Managed file transfer denied")

    def agent_transfer(device_id, job_id, nonce, db, cred, direction=None):
        operation = "file_change" if direction is None else "file_transfer"
        windows_agent_device(device_id, db, cred)
        agent_hash = hashlib.sha256(cred.credentials.encode("ascii")).hexdigest()
        row = db.execute(
            """SELECT * FROM native_windows_jobs
               WHERE id=%s AND device_id=%s AND agent_hash=%s AND claim_nonce=%s
                 AND state='running' AND operation=%s AND (%s::text IS NULL OR arguments->>'direction'=%s)
                 AND expires_at>clock_timestamp() FOR UPDATE""",
            (job_id, device_id, agent_hash, nonce, operation, direction, direction),
        ).fetchone()
        if not row:
            raise HTTPException(403, "File transfer claim unavailable")
        active_transfer(db, row)
        return row

    @app.post(PREFIX + "/jobs/{job_id}/upload", status_code=201)
    async def upload_workstation_file(device_id: UUID, job_id: UUID, request: Request, db: Db, cred: Cred):
        row = await run_in_threadpool(owned_job, device_id, job_id, db, cred)
        args = row["arguments"]
        maximum = min(row["arguments"].get("limit", workstation_transfer.LIMIT), workstation_transfer.limit())
        size = workstation_transfer.size_header(request, maximum)
        if (row["operation"] != "file_transfer" or row["state"] != "queued"
                or args["direction"] != "upload" or "sha256" in args or args["size"] != size):
            raise HTTPException(409, "File transfer is unavailable")
        digest = await workstation_transfer.stage(request, job_id, size, db, lambda: active_transfer(db, row))
        db.execute("UPDATE native_windows_jobs SET arguments=arguments || %s WHERE id=%s",
                   (Jsonb({"sha256": digest}), job_id))
        audit(db, row, "staged")
        return {"staged": True}

    @app.get(AGENT_PREFIX + "/jobs/{job_id}/upload")
    def uploaded_workstation_file(device_id: UUID, job_id: UUID, db: Db, cred: Cred,
                                  nonce: Annotated[str, Header(alias="X-Yesdesk-Job-Nonce", pattern=NONCE)]):
        row = agent_transfer(device_id, job_id, nonce, db, cred, "upload")
        audit(db, row, "delivered")
        return workstation_transfer.stream(job_id, row["arguments"]["size"], row["arguments"]["sha256"])

    @app.post(AGENT_PREFIX + "/jobs/{job_id}/upload-commit")
    def authorize_workstation_write(device_id: UUID, job_id: UUID, db: Db, cred: Cred,
                                   nonce: Annotated[str, Header(alias="X-Yesdesk-Job-Nonce", pattern=NONCE)]):
        row = agent_transfer(device_id, job_id, nonce, db, cred, "upload")
        if row["installer_started_at"] is not None:
            raise HTTPException(409, "File write already authorized")
        db.execute("UPDATE native_windows_jobs SET installer_started_at=clock_timestamp() WHERE id=%s", (job_id,))
        audit(db, row, "write_authorized")
        return {"authorized": True}

    @app.post(AGENT_PREFIX + "/jobs/{job_id}/change-commit")
    def authorize_workstation_change(device_id: UUID, job_id: UUID, db: Db, cred: Cred,
                                     nonce: Annotated[str, Header(alias="X-Yesdesk-Job-Nonce", pattern=NONCE)]):
        row = agent_transfer(device_id, job_id, nonce, db, cred)
        if row["installer_started_at"] is not None:
            raise HTTPException(409, "File change already authorized")
        db.execute("UPDATE native_windows_jobs SET installer_started_at=clock_timestamp() WHERE id=%s", (job_id,))
        audit(db, row, "write_authorized")
        return {"authorized": True}

    @app.post(AGENT_PREFIX + "/jobs/{job_id}/move-delete")
    def authorize_workstation_move_delete(device_id: UUID, job_id: UUID, db: Db, cred: Cred,
                                          nonce: Annotated[str, Header(alias="X-Yesdesk-Job-Nonce", pattern=NONCE)]):
        row = agent_transfer(device_id, job_id, nonce, db, cred)
        if (row["arguments"]["action"] != "move" or row["installer_started_at"] is None
                or row["scheduled_at"] is not None):
            raise HTTPException(409, "Source deletion is unavailable")
        db.execute("UPDATE native_windows_jobs SET scheduled_at=clock_timestamp() WHERE id=%s", (job_id,))
        audit(db, row, "source_delete_authorized")
        return {"authorized": True}

    @app.post(AGENT_PREFIX + "/jobs/{job_id}/download", status_code=201)
    async def send_workstation_file(device_id: UUID, job_id: UUID, request: Request, db: Db, cred: Cred,
                                    nonce: Annotated[str, Header(alias="X-Yesdesk-Job-Nonce", pattern=NONCE)]):
        row = await run_in_threadpool(agent_transfer, device_id, job_id, nonce, db, cred, "download")
        maximum = min(row["arguments"].get("limit", workstation_transfer.LIMIT), workstation_transfer.limit())
        size = workstation_transfer.size_header(request, maximum)
        digest = await workstation_transfer.stage(request, job_id, size, db, lambda: active_transfer(db, row))
        db.execute("UPDATE native_windows_jobs SET arguments=arguments || %s WHERE id=%s",
                   (Jsonb({"size": size, "sha256": digest}), job_id))
        audit(db, row, "staged")
        return {"staged": True}

    @app.get(PREFIX + "/jobs/{job_id}/download")
    def downloaded_workstation_file(device_id: UUID, job_id: UUID, db: Db, cred: Cred):
        row = owned_job(device_id, job_id, db, cred)
        args = row["arguments"]
        if (row["operation"] != "file_transfer" or row["state"] != "completed"
                or args["direction"] != "download" or row["expires_at"].timestamp() <= time.time()):
            raise HTTPException(409, "File transfer is unavailable")
        audit(db, row, "delivered")
        return workstation_transfer.stream(job_id, args["size"], args["sha256"])

    def installer_claim(db, cred, device_id, job_id, nonce):
        windows_agent_device(device_id, db, cred)
        agent_hash = hashlib.sha256(cred.credentials.encode("ascii")).hexdigest()
        row = db.execute(
            """SELECT * FROM native_windows_jobs WHERE device_id=%s AND id=%s AND agent_hash=%s
               AND claim_nonce=%s AND operation='software_install' AND state='running'
               AND expires_at>clock_timestamp() AND installer_started_at IS NULL FOR UPDATE""",
            (device_id, job_id, agent_hash, nonce),
        ).fetchone()
        if not row or not managed_ad.device_lease(db, device_id, agent_hash):
            raise HTTPException(403, "Installer claim unavailable")
        return row

    @app.get(AGENT_PREFIX + "/jobs/{job_id}/installer")
    def installer_download(device_id: UUID, job_id: UUID, db: Db, cred: Cred,
                           nonce: Annotated[str, Header(alias="X-Yesdesk-Job-Nonce", pattern=NONCE)]):
        row = installer_claim(db, cred, device_id, job_id, nonce)
        if not active_operator(db, row):
            raise HTTPException(403, "Installer claim unavailable")
        response = agent_software.download(row["software_product"])
        audit(db, row, "download")
        db.commit()
        return response

    @app.post(AGENT_PREFIX + "/jobs/{job_id}/installer-progress")
    def installer_progress(device_id: UUID, job_id: UUID, payload: InstallProgress, db: Db, cred: Cred):
        row = installer_claim(db, cred, device_id, job_id, payload.nonce)
        if payload.received > row["software_product"]["size_bytes"]:
            raise HTTPException(422, "Invalid installer byte count")
        db.execute("""UPDATE native_windows_jobs SET installer_progress=greatest(installer_progress,%s)
                      WHERE id=%s""", (payload.received, job_id))
        return {"status": "ok"}

    @app.post(AGENT_PREFIX + "/jobs/{job_id}/installer-start")
    def installer_start(device_id: UUID, job_id: UUID, payload: Poll, db: Db, cred: Cred):
        row = installer_claim(db, cred, device_id, job_id, payload.nonce)
        try:
            permitted = (active_operator(db, row) and allowed(
                managed_ad.operator_roles(row["operator_sid"]), "software_install", row["arguments"]))
        except managed_ad.DirectoryUnavailable:
            raise HTTPException(503, "Directory unavailable") from None
        if not permitted or known_gpsi(db, device_id, row["software_product"]):
            audit(db, row, "denied")
            db.commit()
            raise HTTPException(403, "Installer authorization denied")
        issued = db.execute(
            """UPDATE native_windows_jobs SET installer_started_at=clock_timestamp(),
                   installer_progress=(software_product->>'size_bytes')::bigint,
                   expires_at=clock_timestamp()+interval '320 seconds'
               WHERE id=%s AND expires_at>clock_timestamp()
                 AND EXISTS (SELECT 1 FROM local_sessions s
                             WHERE s.token_hash=native_windows_jobs.session_hash
                               AND s.expires_at>clock_timestamp())
               RETURNING floor(extract(epoch FROM installer_started_at))::bigint AS issued_at""", (job_id,),
        ).fetchone()
        if not issued:
            raise HTTPException(403, "Installer authorization expired")
        audit(db, row, "installer_start_authorized")
        db.commit()
        return {"job": sign(cred.credentials, {
            "id": str(job_id), "device_id": str(device_id), "nonce": payload.nonce,
            "operator_sid": row["operator_sid"], "operation": "software_install",
            "arguments": row["software_product"], "expires": issued["issued_at"] + 8,
        })}

    def accept_result(device_id, job_id, result, db, cred):
        windows_agent_device(device_id, db, cred)
        agent_hash = hashlib.sha256(cred.credentials.encode("ascii")).hexdigest()
        expire(db, device_id)
        row = db.execute(
            "SELECT * FROM native_windows_jobs WHERE device_id=%s AND id=%s FOR UPDATE", (device_id, job_id),
        ).fetchone()
        if not row or row["agent_hash"] != agent_hash or row["claim_nonce"] != result.nonce:
            raise HTTPException(403, "Job identity mismatch")
        if row["state"] in ("completed", "failed", "scheduled") or (
                row["state"] == "unconfirmed" and row["result"] is not None):
            return {"status": "ok"}
        if row["state"] != "running":
            raise HTTPException(409, "Job no longer accepts results")
        if result.outcome == "failed":
            if result.code not in FAILURES or result.data is not None:
                raise HTTPException(422, "Invalid job result")
            transition(db, row, "unconfirmed" if result.code == "result_unconfirmed" else "failed",
                       {"code": result.code, **({"windows_error": result.windows_error} if result.windows_error else {})})
        else:
            if result.code is not None or result.data is None or result.windows_error is not None:
                raise HTTPException(422, "Invalid job result")
            if row["operation"] == "session_lock" and result.data != {"changed": True}:
                raise HTTPException(422, "Invalid session lock result")
            if row["operation"] == "file_transfer" and (
                    result.data.keys() != {"transferred"} or result.data["transferred"] is not True
                    or "sha256" not in row["arguments"]
                    or row["arguments"]["direction"] == "upload" and row["installer_started_at"] is None):
                raise HTTPException(422, "Invalid file transfer result")
            if row["operation"] == "file_change":
                args = row["arguments"]
                cross_move = args["action"] == "move" and args.get("destination_drive", args["drive"]) != args["drive"]
                if (result.data.keys() != {"changed"} or result.data["changed"] is not True
                        or row["installer_started_at"] is None or cross_move and row["scheduled_at"] is None):
                    raise HTTPException(422, "Invalid file operation result")
            if row["operation"] == "file_list":
                try:
                    if "drive" in row["arguments"]:
                        listing = FileListResult.model_validate(result.data)
                        if any((entry.name in {".", ".."} or any(ch in entry.name for ch in "\\/:\0")
                                or not valid_file_component(entry.name) and (entry.browse is not False or entry.operable is not False or entry.readable is True)
                                or (entry.size is None) != entry.directory) for entry in listing.entries):
                            raise ValueError("Invalid file entry")
                    else:
                        drives = result.data.get("drives")
                        if (result.data.keys() != {"drives"} or not isinstance(drives, list) or len(drives) > 26
                                or any(not isinstance(drive, str) or not re.fullmatch(r"[A-Z]", drive) for drive in drives)
                                or len(drives) != len(set(drives))):
                            raise ValueError("Invalid drive list")
                except ValueError:
                    raise HTTPException(422, "Invalid file listing") from None
            if row["arguments"].get("maintenance") is True:
                if (result.data.get("executor_sid") != "S-1-5-18" or
                        result.data.get("executor_context") != "maintenance"):
                    raise HTTPException(422, "Invalid maintenance executor")
                details = ""
                if row["operation"] == "process_restart":
                    run_as = result.data.pop("run_as_sid", None)
                    if not isinstance(run_as, str) or not re.fullmatch(r"S-1-5-21(?:-[0-9]{1,10}){4}", run_as):
                        raise HTTPException(422, "Invalid process execution identity")
                    details = f":run_as={run_as}:session={row['arguments']['session']}"
                if row["operation"] in {"software_remove", "process_restart"}:
                    result.data = {key: value for key, value in result.data.items()
                                   if key not in {"executor_sid", "executor_context"}}
                elif (set(result.data) != {"changed", "service_result", "executor_sid", "executor_context"}
                      or result.data["changed"] is not True):
                    raise HTTPException(422, "Invalid maintenance result")
                write_audit(db, row["username"], f"windows_{row['operation']}_maintenance",
                            device_id, f"executed:job={row['id']}:executor=S-1-5-18{details}")
            if row["operation"] == "process_restart" and (
                result.data.keys() != {"restarted", "pid"} or result.data["restarted"] is not True
                or type(result.data["pid"]) is not int or not 5 <= result.data["pid"] <= 2**31 - 1
            ):
                raise HTTPException(422, "Invalid process restart result")
            if row["operation"] == "software_candidates":
                try:
                    result.data = validate_candidates(db, device_id, result.data, row["operator_sid"])
                    if result.data.get("review") and result.data["review"]["target"] != row["arguments"].get("review_target"):
                        raise HTTPException(422, "Unexpected uninstaller review")
                except HTTPException as error:
                    if error.status_code != 503:
                        raise
                    transition(db, row, "failed", {"code": "software_policy"})
                    return {"status": "ok"}
                db.execute("UPDATE native_windows_jobs SET expires_at=clock_timestamp()+interval '10 minutes' WHERE id=%s",
                           (row["id"],))
            if row["operation"] in INSTALLER:
                try:
                    checked = dict(result.data)
                    if row["operation"] == "software_install":
                        if row["installer_started_at"] is None:
                            raise ValueError("Installer did not start")
                        checked["removed"] = checked.pop("installed")
                    removal = RemovalResult.model_validate(checked)
                except (ValueError, KeyError):
                    raise HTTPException(422, "Invalid software installer result") from None
                db.execute(
                    """INSERT INTO software_inventory_refresh(device_id) VALUES (%s)
                       ON CONFLICT(device_id) DO UPDATE SET requested_at=excluded.requested_at""", (device_id,),
                )
                state = ("scheduled" if (removal.removed or row["operation"] == "software_install")
                         and removal.exit_code in {0, 3010, 1641}
                         else "unconfirmed" if removal.timed_out or removal.exit_code in {0, 3010, 1641}
                         else "failed")
                output = result.data
                if (state == "scheduled" and row["operation"] == "software_remove"
                        and row["software_product"].get("scope") == "operator"):
                    state = "completed"  # Agent checked the exact user's Windows Installer registration.
                    output = {**output, "inventory_confirmed": True}
                if state == "scheduled":
                    db.execute(
                        """UPDATE native_windows_jobs SET scheduled_at=clock_timestamp(),
                           expires_at=clock_timestamp()+interval '5 minutes' WHERE id=%s""", (row["id"],),
                    )
                transition(db, row, state, output)
                return {"status": "ok"}
            if row["operation"] in POWER:
                if (set(result.data) != {"scheduled", "seconds", "restart"}
                        or result.data["scheduled"] is not True
                        or type(result.data["seconds"]) is not int
                        or result.data["seconds"] != row["arguments"].get("seconds", 45)
                        or result.data["restart"] is not (row["operation"] == "power_restart")):
                    raise HTTPException(422, "Invalid power result")
                state = "scheduled"
                db.execute(
                    "UPDATE native_windows_jobs SET scheduled_at=clock_timestamp(),"
                    "expires_at=clock_timestamp()+(%s+135)*interval '1 second' WHERE id=%s",
                    (result.data["seconds"], row["id"]),
                )
            else:
                state = "completed"
            transition(db, row, state, result.data)
        return {"status": "ok"}

    @app.post(AGENT_PREFIX + "/jobs/{job_id}/result")
    async def report(device_id: UUID, job_id: UUID, request: Request, db: Db, cred: Cred):
        def list_result_authorized():
            windows_agent_device(device_id, db, cred)
            agent_hash = hashlib.sha256(cred.credentials.encode("ascii")).hexdigest()
            return db.execute(
                """SELECT 1 FROM native_windows_jobs WHERE id=%s AND device_id=%s AND agent_hash=%s
                   AND operation IN ('process_list','service_list') AND state='running'
                   AND expires_at>clock_timestamp()""", (job_id, device_id, agent_hash),
            ).fetchone() is not None

        data = bytearray()
        limit = MAX_RESULT
        async for chunk in request.stream():
            if len(data) + len(chunk) > limit:
                if limit != MAX_RESULT or len(data) + len(chunk) > 4 * 1024 * 1024:
                    raise HTTPException(413, "Job result too large")
                if not await run_in_threadpool(list_result_authorized):
                    raise HTTPException(413, "Job result too large")
                limit = 4 * 1024 * 1024
            data.extend(chunk)
        try:
            result = Result.model_validate_json(data)
            # Reject non-finite numbers before PostgreSQL sees them.
            json.dumps(result.data, allow_nan=False)
        except (ValueError, RecursionError):
            raise HTTPException(422, "Invalid job result") from None
        return await run_in_threadpool(accept_result, device_id, job_id, result, db, cred)


def observe_power(db, device_id, booted_at):
    # A new boot is evidence of a restart. Silence cannot prove a shutdown.
    if booted_at is None:
        return
    from local_auth import write_audit

    rows = db.execute(
        """UPDATE native_windows_jobs
           SET state='completed',result=result || '{"restart_observed":true}'::jsonb
           WHERE device_id=%s AND operation='power_restart' AND scheduled_at IS NOT NULL
             AND state IN ('scheduled','unconfirmed') AND %s > scheduled_at
             AND %s <= LEAST(expires_at,clock_timestamp()+interval '5 seconds')
             AND EXISTS (SELECT 1 FROM devices d
                         WHERE d.id=native_windows_jobs.device_id AND d.agent_hash=native_windows_jobs.agent_hash)
           RETURNING id,username""", (device_id, booted_at, booted_at),
    ).fetchall()
    for row in rows:
        write_audit(db, row["username"], "windows_power_restart", device_id,
                    f"completed:job={row['id']}")

def observe_software_removal(db, device_id, programs):
    """Confirm a workstation's locally verified removal against fresh full inventory."""
    from local_auth import write_audit

    rows = db.execute(
        """SELECT j.id,j.username,j.operation,j.software_product,j.result FROM native_windows_jobs j
           JOIN devices d ON d.id=j.device_id AND d.agent_hash=j.agent_hash
           WHERE j.device_id=%s AND j.operation IN ('software_remove','software_install') AND j.state='scheduled'
             AND j.scheduled_at IS NOT NULL AND j.expires_at>clock_timestamp() FOR UPDATE OF j""",
        (device_id,),
    ).fetchall()
    for row in rows:
        product = row["software_product"]
        code = product.get("product_code")
        still_present = any(
            (str(item.product_code) == code if code and item.product_code else
             item.name.casefold() == product["name"].casefold()
             and (item.publisher or "").casefold() == product["publisher"].casefold()
             and (code is None or item.version == product["version"]))
            for item in programs
        )
        observed = (agent_software.observed_install(product, programs)
                    if row["operation"] == "software_install" else not still_present)
        if observed:
            result = row["result"] | {"inventory_confirmed": True}
            db.execute("UPDATE native_windows_jobs SET state='completed',result=%s WHERE id=%s",
                       (Jsonb(result), row["id"]))
            write_audit(db, row["username"], f"windows_{row['operation']}", device_id,
                        f"completed:job={row['id']}")
