"""One-time dispatch of typed operations to a Kerberos-enrolled workstation."""
import base64
import hashlib
import hmac
import json
import os
import re
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator
from starlette.concurrency import run_in_threadpool

import managed_ad

OP = Literal["process_list", "process_stop", "process_restart", "service_list", "service_start", "service_stop",
             "service_restart", "service_pause", "service_continue", "service_mode", "events_system", "events_application", "events_security",
             "power_restart", "power_shutdown", "diagnostics"]
PREFIX = "/v2/devices/{device_id}/native-windows"
AGENT_PREFIX = "/v2/agents/{device_id}/native-windows"
MAC_PREFIX = b"YES Desk native job v1\n"
NONCE = r"^[0-9a-f]{48}$"
MUTATIONS = {"process_stop", "process_restart", "service_start", "service_stop", "service_restart",
             "service_pause", "service_continue", "service_mode", "power_restart", "power_shutdown"}
POWER = {"power_restart", "power_shutdown"}
MAX_RESULT = 768 * 1024
FAILURES = {"protected", "process_changed", "not_found", "windows_permission", "timeout",
            "service_state", "service_dependents", "operation_failed", "result_too_large", "restart_unsupported", "restart_context", "restart_launch_failed"}


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ProcessTarget(Payload):
    pid: int = Field(ge=5, le=2**31 - 1)
    started: str = Field(pattern=r"^[0-9]{20}$")


class ServiceTarget(Payload):
    service: str = Field(pattern=r"^[a-zA-Z0-9_.\- ]{1,128}$")
    mode: Literal["Automatic", "DelayedAuto", "Manual", "Disabled"] | None = None


class DiagnosticTarget(Payload):
    category: Literal["hardware", "network", "disks", "updates", "printers", "sessions"]


class PowerTarget(Payload):
    seconds: int | None = Field(default=None, ge=30, le=300)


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
    arguments: dict = Field(default_factory=dict, max_length=7)
    confirmed: bool = False

    @model_validator(mode="after")
    def check_arguments(self):
        if self.operation in MUTATIONS and not self.confirmed:
            raise ValueError("Confirmation required")
        if self.operation in ("process_stop", "process_restart"):
            model = ProcessTarget.model_validate(self.arguments)
        elif self.operation in MUTATIONS and self.operation.startswith("service_"):
            model = ServiceTarget.model_validate(self.arguments)
            if (self.operation == "service_mode") != (model.mode is not None):
                raise ValueError("Invalid service mode")
        elif self.operation == "diagnostics":
            model = DiagnosticTarget.model_validate(self.arguments)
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
    outcome: Literal["completed", "failed"]
    code: str | None = Field(default=None, max_length=40)
    data: dict | None = None


def service_policy():
    raw = os.getenv("YESDESK_WINDOWS_SERVICE_NAMES", "").strip()
    if not raw:
        return None  # The Agent applies the workstation's protection rules.
    return {entry.strip().lower() for entry in raw.split(",") if entry.strip()}


def allowed(roles, operation, arguments):
    services = service_policy()
    return ("workstations" in roles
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


def install_routes(app, Db, Cred, windows_agent_device):
    # Import here so the account and API modules can both register routes.
    from local_auth import current_local, local_session_hash, write_audit

    def audit(db, row, state):
        write_audit(db, row["username"], f"windows_{row['operation']}", row["device_id"],
                    f"{state}:job={row['id']}")

    def transition(db, row, state, result=None):
        db.execute("UPDATE native_windows_jobs SET state=%s,result=%s WHERE id=%s",
                   (state, Jsonb(result) if result is not None else None, row["id"]))
        audit(db, row, state)
        return summary({**row, "state": state, "result": result})

    def expire(db, device_id):
        rows = db.execute(
            """UPDATE native_windows_jobs
               SET state=CASE WHEN state='queued' THEN 'expired' ELSE 'unconfirmed' END
               WHERE device_id=%s AND state IN ('queued','running','scheduled') AND expires_at<=clock_timestamp()
               RETURNING id,username,device_id,operation,state""", (device_id,),
        ).fetchall()
        for row in rows:
            audit(db, row, row["state"])

    def authorize(db, cred):
        user = current_local(db, cred.credentials)
        roles = user.get("permissions", ()) if user.get("managed_ad") and user.get("ad_mfa") else ()
        if "workstations" not in roles:
            raise HTTPException(403, "Native Windows permission denied")
        return user, roles

    @app.get(PREFIX)
    def capability(device_id: UUID, db: Db, cred: Cred):
        authorize(db, cred)
        row = db.execute(
            """SELECT d.agent_hash, d.metadata->>'agent_version' AS agent_version, n.seen_at,
                      COALESCE(n.seen_at > clock_timestamp()-interval '25 seconds',false) AS ready
               FROM devices d LEFT JOIN native_windows_agents n
                 ON n.device_id=d.id AND n.agent_hash=d.agent_hash
               WHERE d.id=%s AND d.enabled""", (device_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Device unavailable")
        if row["ready"] and managed_ad.device_lease(db, device_id, row["agent_hash"]):
            return {"status": "ready", "power": os.getenv("YESDESK_AGENT_POWER_ENABLED") == "1",
                    **({"power_delay": True} if agent_at_least(row["agent_version"], (4, 5, 7)) else {})}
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
            """SELECT d.agent_hash, d.metadata->>'agent_version' AS version FROM devices d JOIN native_windows_agents n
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
        expire(db, device_id)
        session_hash = local_session_hash(cred.credentials)
        if payload.operation not in MUTATIONS:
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
               (id,device_id,agent_hash,username,operator_sid,session_hash,operation,arguments,state,expires_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'queued',clock_timestamp()+interval '30 seconds')
               RETURNING *""",
            (uuid4(), device_id, device["agent_hash"], user["username"], sid, session_hash,
             payload.operation, Jsonb(payload.arguments)),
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
        if not allowed(roles, row["operation"], row["arguments"]):
            raise HTTPException(403, "Native Windows permission denied")
        return row

    @app.get(PREFIX + "/jobs/{job_id}")
    def status(device_id: UUID, job_id: UUID, db: Db, cred: Cred):
        row = owned_job(device_id, job_id, db, cred)
        if row["operation"] == "service_list" and row["state"] == "completed":
            policy = service_policy()
            if policy is None:
                rows = row["result"].get("rows")
                policy = {
                    item["name"].lower() for item in rows if isinstance(item, dict)
                    and item.get("manageable") is True and isinstance(item.get("name"), str)
                } if isinstance(rows, list) else set()
            row["result"]["allowed"] = sorted(policy)
        return summary(row)

    @app.delete(PREFIX + "/jobs/{job_id}")
    def cancel(device_id: UUID, job_id: UUID, db: Db, cred: Cred):
        row = owned_job(device_id, job_id, db, cred)
        if row["state"] != "queued":
            raise HTTPException(409, "Job can no longer be cancelled")
        return transition(db, row, "cancelled")

    @app.post(AGENT_PREFIX + "/poll")
    def poll(device_id: UUID, payload: Poll, db: Db, cred: Cred):
        windows_agent_device(device_id, db, cred)
        token = cred.credentials
        agent_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        if not managed_ad.device_lease(db, device_id, agent_hash):
            raise HTTPException(403, "Managed device lease required")
        db.execute(
            """INSERT INTO native_windows_agents VALUES (%s,%s,clock_timestamp())
               ON CONFLICT(device_id) DO UPDATE SET agent_hash=excluded.agent_hash,seen_at=excluded.seen_at""",
            (device_id, agent_hash),
        )
        expire(db, device_id)
        db.execute("""DELETE FROM native_windows_jobs WHERE id IN (
                          SELECT id FROM native_windows_jobs
                          WHERE device_id=%s AND expires_at<clock_timestamp()-interval '1 day'
                          ORDER BY expires_at LIMIT 64
                      )""", (device_id,))
        row = db.execute(
            """SELECT * FROM native_windows_jobs WHERE device_id=%s AND state='queued'
               ORDER BY expires_at LIMIT 1 FOR UPDATE""", (device_id,),
        ).fetchone()
        if not row:
            return {"job": None}
        anchor = db.execute(
            """SELECT 1 FROM local_sessions s JOIN local_accounts a USING(username)
               JOIN managed_ad_accounts m USING(username) JOIN local_ad_identities i USING(username)
               JOIN local_ad_mfa_sessions f ON f.token_hash=s.token_hash AND f.sid=i.sid
               WHERE s.token_hash=%s AND a.enabled AND a.username=%s
                 AND i.sid=%s AND s.expires_at>clock_timestamp()""",
            (row["session_hash"], row["username"], row["operator_sid"]),
        ).fetchone()
        if anchor and row["agent_hash"] == agent_hash:
            try:
                roles = managed_ad.operator_roles(row["operator_sid"])
            except managed_ad.DirectoryUnavailable:
                return {"job": None}
            if allowed(roles, row["operation"], row["arguments"]):
                # Commit the one-time authorization before exposing the operation to the agent.
                issued = db.execute(
                    """UPDATE native_windows_jobs SET state='running',claim_nonce=%s,
                           expires_at=clock_timestamp()+interval '60 seconds'
                       WHERE id=%s AND expires_at>clock_timestamp()
                         AND EXISTS (SELECT 1 FROM local_sessions s
                                     WHERE s.token_hash=native_windows_jobs.session_hash
                                       AND s.expires_at>clock_timestamp())
                       RETURNING floor(extract(epoch FROM clock_timestamp()))::bigint AS issued_at""",
                    (payload.nonce, row["id"]),
                ).fetchone()
                if issued:
                    if row["operation"] in MUTATIONS:
                        audit(db, row, "issued")
                    audit(db, row, "running")
                    db.commit()
                    return {"job": sign(token, {
                        "id": str(row["id"]), "device_id": str(device_id), "nonce": payload.nonce,
                        "operator_sid": row["operator_sid"], "operation": row["operation"],
                        "arguments": row["arguments"], "expires": issued["issued_at"] + 8,
                    })}
                expire(db, device_id)
                return {"job": None}
        transition(db, row, "cancelled")
        return {"job": None}

    def accept_result(device_id, job_id, result, db, cred):
        windows_agent_device(device_id, db, cred)
        agent_hash = hashlib.sha256(cred.credentials.encode("ascii")).hexdigest()
        expire(db, device_id)
        row = db.execute(
            "SELECT * FROM native_windows_jobs WHERE device_id=%s AND id=%s FOR UPDATE", (device_id, job_id),
        ).fetchone()
        if not row or row["agent_hash"] != agent_hash or row["claim_nonce"] != result.nonce:
            raise HTTPException(403, "Job identity mismatch")
        if row["state"] in ("completed", "failed", "scheduled"):
            return {"status": "ok"}
        if row["state"] != "running":
            raise HTTPException(409, "Job no longer accepts results")
        if result.outcome == "failed":
            if result.code not in FAILURES or result.data is not None:
                raise HTTPException(422, "Invalid job result")
            transition(db, row, "failed", {"code": result.code})
        else:
            if result.code is not None or result.data is None:
                raise HTTPException(422, "Invalid job result")
            if row["operation"] == "process_restart" and (
                result.data.keys() != {"restarted", "pid"} or result.data["restarted"] is not True
                or type(result.data["pid"]) is not int or not 5 <= result.data["pid"] <= 2**31 - 1
            ):
                raise HTTPException(422, "Invalid process restart result")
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
        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > MAX_RESULT:
                raise HTTPException(413, "Job result too large")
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
