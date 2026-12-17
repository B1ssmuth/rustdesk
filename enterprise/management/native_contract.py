"""Wire contract and strict validation for workstation jobs and results."""
import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

import agent_software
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
