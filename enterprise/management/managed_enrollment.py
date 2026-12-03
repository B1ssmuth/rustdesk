"""Kerberos machine enrollment on the existing Management API."""
from base64 import b64decode
from contextlib import contextmanager
import logging
import os
import re
import time
from uuid import UUID

from fastapi import HTTPException, Request
import gssapi
import psycopg
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from auto_enrollment import AutoEnrollment, register as register_auto
import managed_ad


PATH = "/v2/agents/managed-enroll"
MAX_BODY_BYTES = 96 * 1024
REALM = "MCM.RU"
MACHINE_PRINCIPAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}\$@" + re.escape(REALM))
log = logging.getLogger("uvicorn.error")


class KerberosEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket: str = Field(max_length=90 * 1024)
    sealed: str = Field(max_length=4096)


class ManagedEnrollment(AutoEnrollment):
    endpoint_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    request_id: UUID
    sent_at: int = Field(strict=True)


def configured_acceptor():
    principal = os.environ["YESDESK_MACHINE_PRINCIPAL"]
    if not re.fullmatch(r"YESDesk/[a-z0-9.-]+@" + re.escape(REALM), principal):
        raise ValueError("Expected the dedicated YESDesk/<Management FQDN>@MCM.RU principal")
    return gssapi.Credentials(
        name=gssapi.Name(principal, name_type=gssapi.NameType.kerberos_principal),
        mechs=[gssapi.MechType.kerberos], usage="accept",
        store={"keytab": os.environ["YESDESK_MACHINE_KEYTAB"]},
    )


def authenticate(acceptor, envelope):
    context = gssapi.SecurityContext(creds=acceptor, usage="accept")
    # SSPI uses the Kerberos package directly. TLS authenticates the server and
    # the Kerberos session key binds the whole enrollment request to the ticket.
    response = context.step(b64decode(envelope.ticket, validate=True))
    if response or not context.complete or context.mech != gssapi.MechType.kerberos:
        raise ValueError("Invalid Kerberos context")
    initiator = str(context.initiator_name)
    if not MACHINE_PRINCIPAL.fullmatch(initiator):
        raise ValueError("Invalid machine principal")
    message = context.unwrap(b64decode(envelope.sealed, validate=True))
    if not message.encrypted or message.qop != 0:
        raise ValueError("Enrollment requires Kerberos privacy")
    payload = ManagedEnrollment.model_validate_json(message.message)
    if abs(int(time.time()) - payload.sent_at) > 60:
        raise ValueError("Stale machine request")
    account = initiator.split("@", 1)[0]
    if account.casefold() != (payload.hostname + "$").casefold():
        raise ValueError("Machine principal mismatch")
    return account, payload


def register_managed(db, payload, ad_id, in_scope, max_age):
    db.execute("SET LOCAL lock_timeout='3s'")
    db.execute("LOCK TABLE devices IN SHARE ROW EXCLUSIVE MODE")
    device = db.execute(
        """SELECT id,computer_sid,dns_name,yesdesk_id,agent_hash,enabled,windows_enrollment,
                  auto_enrollment_ad_id FROM devices WHERE id=%s""", (payload.machine_guid,),
    ).fetchone()
    directory = db.execute(
        """SELECT 1 FROM ad_workstations a,ad_sync_status s
           WHERE a.object_id=%s AND a.computer_sid=%s AND a.dns_name=%s AND a.account_enabled
             AND s.result='ok' AND s.successful_at>now()-make_interval(secs=>%s)""",
        (ad_id, payload.computer_sid, payload.fqdn, max_age),
    ).fetchone()
    if not directory or payload.machine_guid.int == 0:
        return False

    if device:
        if (not device["enabled"] or not device["windows_enrollment"]
                or device["computer_sid"] != payload.computer_sid
                or device["dns_name"] != payload.fqdn or device["yesdesk_id"] != payload.yesdesk_id
                or device["agent_hash"] != payload.token_hash
                or device["auto_enrollment_ad_id"] not in (None, ad_id)):
            return False
    else:
        register_auto(db, payload, "machine-kerberos", max_age)

    if not in_scope:
        db.execute("DELETE FROM managed_device_leases WHERE device_id=%s", (payload.machine_guid,))
        return True

    key = bytes.fromhex(payload.endpoint_key)
    conflicts = db.execute(
        """SELECT 1 FROM corporate_transport_keys WHERE
           (device_id=%s AND public_key<>%s) OR (device_id<>%s AND public_key=%s)
           UNION ALL
           SELECT 1 FROM managed_device_leases WHERE device_id<>%s AND (public_key=%s OR ad_id=%s)""",
        (payload.machine_guid, key, payload.machine_guid, key, payload.machine_guid, key, ad_id),
    ).fetchone()
    if conflicts:
        return False
    new = db.execute("SELECT 1 FROM managed_device_leases WHERE device_id=%s",
                     (payload.machine_guid,)).fetchone() is None
    row = db.execute(
        """INSERT INTO managed_device_leases (device_id,ad_id,agent_hash,public_key,valid_until)
           VALUES (%s,%s,%s,%s,clock_timestamp()+interval '2 minutes')
           ON CONFLICT (device_id) DO UPDATE SET valid_until=excluded.valid_until,agent_hash=excluded.agent_hash
           WHERE managed_device_leases.ad_id=excluded.ad_id AND managed_device_leases.public_key=excluded.public_key
           RETURNING device_id""",
        (payload.machine_guid, ad_id, payload.token_hash, key),
    ).fetchone()
    if row and new:
        db.execute(
            "INSERT INTO audit(actor,action,target,outcome) VALUES (%s,'managed_device_verified',%s,'allowed')",
            (payload.fqdn, str(payload.machine_guid)),
        )
    return bool(row)


def install_route(app, get_db, acceptor, max_age):
    db_connection = contextmanager(get_db)

    def enroll(body):
        account, payload = authenticate(acceptor, KerberosEnvelope.model_validate_json(body))
        match = managed_ad.computer_scope(account, payload.fqdn, payload.computer_sid)
        if match is None:
            raise HTTPException(403, "directory_machine_identity_mismatch")
        ad_id, in_scope = match
        with db_connection() as db:
            db.execute("DELETE FROM managed_enrollment_requests WHERE expires_at<clock_timestamp()")
            nonce = db.execute(
                """INSERT INTO managed_enrollment_requests(request_id) VALUES (%s)
                   ON CONFLICT DO NOTHING RETURNING request_id""",
                (payload.request_id,),
            ).fetchone()
            if not nonce:
                raise HTTPException(403, "machine_request_replayed")
            if not register_managed(db, payload, ad_id, in_scope, max_age):
                raise HTTPException(403, "device_identity_conflict")
        return {"registered": True, "managed_access": in_scope}

    @app.post(PATH)
    async def managed_enroll(request: Request):
        if acceptor is None:
            raise HTTPException(403, "managed_enrollment_disabled")
        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY_BYTES:
                    raise HTTPException(413, "enrollment_body_too_large")
                body.extend(chunk)
            return await run_in_threadpool(enroll, body)
        except ClientDisconnect:
            raise HTTPException(400, "client_disconnected") from None
        except (ValueError, ValidationError, gssapi.exceptions.GSSError):
            log.info("managed_enroll outcome=kerberos_denied")
            raise HTTPException(403, "machine_authentication_failed") from None
        except psycopg.Error:
            log.warning("managed_enroll outcome=database_unavailable")
            raise HTTPException(503, "database_unavailable") from None
        except HTTPException as error:
            log.info("managed_enroll outcome=%s", error.detail)
            raise
