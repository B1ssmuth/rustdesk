"""Network-scoped Windows inventory enrollment for the internal AD pilot."""
from contextlib import contextmanager
from ipaddress import ip_address, ip_network
import logging
import os
from typing import Literal
from uuid import UUID

from fastapi import HTTPException, Request
import psycopg
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect


PATH = "/v2/agents/auto-enroll"
SOURCE_HEADER = "x-yesdesk-client-ip"
MAX_BODY_BYTES = 2048
log = logging.getLogger("uvicorn.error")


class AutoEnrollment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    machine_guid: UUID
    hostname: str = Field(pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
    fqdn: str = Field(max_length=253, pattern=r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.mcm\.ru$")
    computer_sid: str = Field(pattern=r"^S-1-5-21(?:-[0-9]{1,10}){4}$")
    yesdesk_id: str = Field(pattern=r"^[A-Za-z0-9_-]{4,32}$")
    token_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class AutoEnrollmentResult(BaseModel):
    registered: Literal[True] = True


def configured_networks():
    networks = os.environ.get("YESDESK_AUTO_ENROLL_NETWORKS", "").split()
    proxies = os.environ.get("YESDESK_AUTO_ENROLL_PROXIES", "").split()
    if not networks and not proxies:
        return None
    if not networks or not proxies:
        raise ValueError("Configure both corporate enrollment networks and trusted proxy addresses")
    clients = tuple(ip_network(value) for value in networks)
    if any(network.prefixlen == 0 for network in clients):
        raise ValueError("Enrollment requires scoped corporate networks")
    return clients, frozenset(ip_address(value) for value in proxies)


def source_address(request, proxies):
    if request.client is None:
        return None
    header = request.headers.getlist(SOURCE_HEADER)
    if len(header) != 1 or len(header[0]) > 45 or "%" in header[0]:
        return None
    try:
        if ip_address(request.client.host) not in proxies:
            return None
        return ip_address(header[0])
    except ValueError:
        return None


def take_attempt(db, source):
    def increment(key, limit):
        row = db.execute(
            """INSERT INTO auto_enrollment_limits (source,minute,attempts)
               VALUES (%s,date_trunc('minute',now()),1)
               ON CONFLICT (source) DO UPDATE SET minute=excluded.minute,
                   attempts=CASE WHEN auto_enrollment_limits.minute=excluded.minute
                                 THEN auto_enrollment_limits.attempts+1 ELSE 1 END
               WHERE auto_enrollment_limits.minute<excluded.minute
                  OR (auto_enrollment_limits.minute=excluded.minute AND auto_enrollment_limits.attempts<%s)
               RETURNING attempts""", (key, limit),
        ).fetchone()
        return row["attempts"] if row else 0

    total = increment("global", 1200)
    if total == 1:
        db.execute("DELETE FROM auto_enrollment_limits WHERE minute<date_trunc('minute',now())")
    return bool(total and increment(source, 60))


def register(db, payload, source, max_age):
    if payload.machine_guid.int == 0:
        raise HTTPException(422, "invalid_identity")

    candidates = db.execute(
        """SELECT a.object_id,a.hostname,a.dns_name,a.computer_sid,a.account_enabled
           FROM ad_sync_status s LEFT JOIN ad_workstations a
           ON lower(a.dns_name)=%s OR a.computer_sid=%s
           WHERE s.result='ok' AND s.successful_at > now()-make_interval(secs=>%s)
           LIMIT 2""", (payload.fqdn, payload.computer_sid, max_age),
    ).fetchall()
    if not candidates:
        raise HTTPException(503, "directory_snapshot_unavailable")
    directory = candidates[0]
    if (len(candidates) != 1 or directory["object_id"] is None or not directory["account_enabled"]
            or directory["computer_sid"] != payload.computer_sid or directory["dns_name"] != payload.fqdn):
        raise HTTPException(403, "directory_identity_mismatch")

    # Serialize the name check with all device writers, including legacy provisioning.
    db.execute("SET LOCAL lock_timeout='3s'")
    db.execute("LOCK TABLE devices IN SHARE ROW EXCLUSIVE MODE")
    existing = db.execute(
        """SELECT id,computer_sid,dns_name,yesdesk_id,agent_hash,enabled,windows_enrollment,auto_enrollment_ad_id
           FROM devices WHERE id=%s OR lower(rtrim(dns_name,'.'))=%s OR computer_sid=%s
                           OR yesdesk_id=%s OR agent_hash=%s OR auto_enrollment_ad_id=%s LIMIT 2""",
        (payload.machine_guid, payload.fqdn, payload.computer_sid, payload.yesdesk_id,
         payload.token_hash, directory["object_id"]),
    ).fetchall()
    outcome = "registered"
    if existing:
        if existing != [dict(id=payload.machine_guid, computer_sid=payload.computer_sid, dns_name=payload.fqdn,
                             yesdesk_id=payload.yesdesk_id, agent_hash=payload.token_hash, enabled=True,
                             windows_enrollment=True, auto_enrollment_ad_id=directory["object_id"])]:
            raise HTTPException(409, "device_identity_conflict")
        outcome = "retry_confirmed"
    else:
        db.execute(
            """INSERT INTO devices (id,computer_sid,hostname,dns_name,yesdesk_id,agent_hash,
                                    windows_enrollment,auto_enrollment_ad_id)
               VALUES (%s,%s,%s,%s,%s,%s,true,%s)""",
            (payload.machine_guid, payload.computer_sid, directory["hostname"], payload.fqdn,
             payload.yesdesk_id, payload.token_hash, directory["object_id"]),
        )
    db.execute("INSERT INTO audit (actor,action,target,outcome) VALUES (%s,'auto_enroll_windows',%s,%s)",
               (source, str(payload.machine_guid), outcome))
    return outcome


def install_route(app, get_db, network_config, max_age):
    db_connection = contextmanager(get_db)

    def limit(source):
        with db_connection() as db:
            return take_attempt(db, source)

    def enroll(payload, source):
        with db_connection() as db:
            return register(db, payload, source, max_age)

    @app.post(PATH, response_model=AutoEnrollmentResult, openapi_extra={
        "requestBody": {"required": True, "content": {"application/json": {
            "schema": AutoEnrollment.model_json_schema(),
        }}},
    })
    async def auto_enroll(request: Request):
        source = None
        target = "-"
        try:
            if network_config is None:
                raise HTTPException(403, "enrollment_disabled")
            networks, proxies = network_config
            source = source_address(request, proxies)
            if source is None or not any(source in network for network in networks):
                raise HTTPException(403, "source_not_allowed")
            if not await run_in_threadpool(limit, str(source)):
                raise HTTPException(429, "enrollment_rate_limited", headers={"Retry-After": "60"})
            if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
                raise HTTPException(415, "expected_json")
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY_BYTES:
                    raise HTTPException(413, "enrollment_body_too_large")
                body.extend(chunk)
            payload = AutoEnrollment.model_validate_json(body)
            target = str(payload.machine_guid)
            outcome = await run_in_threadpool(enroll, payload, str(source))
        except ValidationError:
            log.info("auto_enroll_windows source=%s target=%s outcome=invalid_request", source, target)
            raise HTTPException(422, "invalid_request") from None
        except ClientDisconnect:
            log.info("auto_enroll_windows source=%s target=%s outcome=client_disconnected", source, target)
            raise HTTPException(400, "client_disconnected") from None
        except psycopg.Error:
            log.warning("auto_enroll_windows source=%s target=%s outcome=database_unavailable", source, target)
            raise HTTPException(503, "database_unavailable") from None
        except HTTPException as error:
            log.info("auto_enroll_windows source=%s target=%s outcome=%s", source or "-", target, error.detail)
            raise
        log.info("auto_enroll_windows source=%s target=%s outcome=%s", source, target, outcome)
        return AutoEnrollmentResult()
