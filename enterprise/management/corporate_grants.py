"""Production grant issuer and redeemer for a pinned RustDesk endpoint identity."""
import hmac
import logging
import os
import re
from pathlib import Path
import time
from typing import Annotated, Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from fastapi import Depends, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from pydantic import BaseModel, ConfigDict, Field
import psycopg

import managed_ad

from local_auth import (
    SESSION_LOCK, USERNAME, current_local, has_ad_permission, local_session_hash, revoke_managed_sessions, token_hash, write_audit,
)


ISSUER = "yesdesk-management"
AUDIENCE = "yesdesk-corporate-endpoint"
TOKEN_TYPE = "yesdesk-session-grant+jwt"
GRANT_LIFETIME = 30
PROOF_LIFETIME = 30
# Match the Rust endpoint clock tolerance only for future proof timestamps.
MAX_CLOCK_SKEW = 5
HEX_32 = r"^[0-9a-f]{64}$"
Mode = Literal["consent", "unattended"]
logger = logging.getLogger("uvicorn.error")


class EndpointProof(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operator: str = Field(pattern=USERNAME)
    mode: Mode
    connection_id: UUID
    handshake: str = Field(pattern=HEX_32)
    timestamp: int = Field(strict=True, ge=0, le=253402300799)
    signature: str = Field(pattern=r"^[0-9a-f]{128}$")
    windows_session: str | None = Field(
        default=None, pattern=r"^[1-9][0-9]{0,9}:[0-9]{1,19}:[01]$",
    )


class Redemption(EndpointProof):
    grant: str = Field(max_length=2048, pattern=r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def configured_signer():
    path = os.environ.get("YESDESK_CORPORATE_SIGNING_KEY_FILE")
    if not path:
        return None
    key = load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Corporate grant signing requires an Ed25519 private key")
    return key


def claims_context(device_id, proof):
    return {
        "sub": proof.operator,
        "device": str(device_id),
        "mode": proof.mode,
        "connection": str(proof.connection_id),
        "handshake": proof.handshake,
        **({"windows_session": proof.windows_session} if proof.windows_session else {}),
    }


def proof_bytes(purpose, device_id, proof, grant_hash=""):
    ctx = claims_context(device_id, proof)
    parts = (
        "YES Desk endpoint proof v1", purpose, ctx["device"], ctx["sub"], ctx["mode"],
        ctx["connection"], ctx["handshake"], str(proof.timestamp), grant_hash,
    )
    if proof.windows_session is not None:
        parts += (proof.windows_session,)
    return "\n".join(parts).encode("ascii")


def endpoint_key(db, device_id, *, lock=True):
    query = """SELECT public_key,agent_hash FROM corporate_transport_keys
               WHERE device_id=%s AND valid_until>clock_timestamp()"""
    return db.execute(query + (" FOR SHARE" if lock else ""), (device_id,)).fetchone()


def endpoint_proof_error(key, purpose, device_id, proof, grant_hash="", claims=None, *, now=None):
    if not key:
        return "endpoint_key_unavailable"
    if now is None:
        now = int(time.time())
    if proof.timestamp > now + MAX_CLOCK_SKEW:
        return "proof_timestamp_in_future"
    if proof.timestamp <= now - PROOF_LIFETIME:
        return "proof_timestamp_expired"
    if proof.connection_id != UUID(hex=proof.handshake[:32]):
        return "proof_connection_mismatch"
    public_key = bytes(key["public_key"])
    if claims is not None and (not hmac.compare_digest(public_key.hex(), claims["endpoint_key"]) or
                               claims["endpoint"] != token_hash(claims["endpoint_key"])):
        return "grant_endpoint_mismatch"
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(proof.signature), proof_bytes(purpose, device_id, proof, grant_hash),
        )
    except InvalidSignature:
        return "proof_signature_invalid"
    return None


def session_entitlement(db, username, device_id, session_hash, agent_hash, mode, *, verified_ad=False, public_key=None):
    import rds
    if rds.restricted(db,device_id):
        return None
    if mode == "unattended" and managed_ad.rollout() != "off":
        if not verified_ad or not managed_ad.device_lease(db, device_id, agent_hash, public_key):
            return None
        return db.execute(
            """SELECT floor(extract(epoch FROM s.expires_at))::bigint AS session_end,
                      NULL AS policy_end,d.yesdesk_id
               FROM local_accounts a JOIN local_sessions s USING(username)
               JOIN managed_ad_accounts ma USING(username)
               JOIN local_ad_identities i USING(username)
               JOIN local_ad_mfa_sessions m ON m.token_hash=s.token_hash AND m.sid=i.sid
               JOIN devices d ON d.id=%(device)s
               WHERE a.username=%(username)s AND s.token_hash=%(session)s
                 AND a.enabled AND s.expires_at>clock_timestamp()
                 AND d.enabled AND d.windows_enrollment AND d.agent_hash=%(agent)s
                 AND d.last_heartbeat>clock_timestamp()-interval '2 minutes'
               FOR SHARE OF a,s,d""",
            dict(username=username, device=device_id, session=session_hash, agent=agent_hash),
        ).fetchone()
    # Recheck the account, session, device grant, enrollment and server policy.
    return db.execute(
        """SELECT floor(extract(epoch FROM s.expires_at))::bigint AS session_end,
                  floor(extract(epoch FROM p.unattended_until))::bigint AS policy_end,
                  d.yesdesk_id
           FROM local_accounts a JOIN local_sessions s USING(username)
           JOIN local_device_grants g USING(username) JOIN devices d ON d.id=g.device_id
           LEFT JOIN corporate_access_policy p ON p.device_id=d.id
           WHERE a.username=%(username)s AND d.id=%(device)s AND s.token_hash=%(session)s
             AND a.enabled AND s.expires_at>clock_timestamp()
             AND d.enabled AND d.windows_enrollment AND d.agent_hash=%(agent)s
             AND d.last_heartbeat>clock_timestamp()-interval '2 minutes'
             AND CASE WHEN %(mode)s='consent' THEN COALESCE(p.attended,true) AND
                     CASE WHEN EXISTS (SELECT 1 FROM managed_ad_accounts ma WHERE ma.username=a.username)
                          THEN %(verified_ad)s AND EXISTS (
                              SELECT 1 FROM local_ad_identities i JOIN local_ad_mfa_sessions m ON m.sid=i.sid
                              WHERE i.username=a.username AND m.token_hash=s.token_hash AND i.login IS NOT NULL
                          ) ELSE NOT %(ad_only)s AND a.role IN ('admin','support') END
                 ELSE a.role='admin' AND p.unattended_until>clock_timestamp() AND EXISTS (
                   SELECT 1 FROM local_ad_mfa_sessions m JOIN local_ad_identities i ON i.sid=m.sid
                   WHERE m.token_hash=s.token_hash AND i.username=a.username
                 ) END
           FOR SHARE OF a,s,g,d""",
        dict(username=username, device=device_id, session=session_hash, agent=agent_hash, mode=mode,
             ad_only=managed_ad.ad_only(), verified_ad=verified_ad),
    ).fetchone()


def install_grant_routes(app, get_db, signer, pilot_device=None, unattended=False):
    Db = Annotated[psycopg.Connection, Depends(get_db)]
    Cred = Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))]
    verifier = signer.public_key()
    beta_enabled = os.environ.get("YESDESK_CORPORATE_TERMINAL_BETA_ENABLED") == "1"

    def deny(db, operator, action, target, reason, status=403):
        outcome = f"denied:{reason}" if action.startswith("session_grant_terminal-beta-") else reason
        write_audit(db, operator, action, target, outcome)
        db.commit()
        raise HTTPException(status, "Corporate session denied")

    def deny_endpoint_proof(db, operator, action, target, detail, skew):
        suffix = f" skew_seconds={skew:+d}" if detail in (
            "proof_timestamp_in_future", "proof_timestamp_expired",
        ) else ""
        logger.warning("%s target=%s outcome=endpoint_proof_denied reason=%s%s", action, target, detail, suffix)
        deny(db, operator, action, target, "endpoint_proof_denied")

    @app.post("/v2/devices/{device_id}/session-grants", status_code=201)
    def issue(device_id: UUID, proof: EndpointProof, db: Db, cred: Cred):
        action = "session_grant_issue"
        try:
            if cred is None:
                raise HTTPException(401, "Invalid session")
            user = current_local(db, cred.credentials)
        except HTTPException as error:
            reason = "directory_unavailable" if error.status_code == 503 else "operator_session_denied"
            deny(db, "unverified", action, device_id, reason, error.status_code)
        db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
        operator = user["username"]
        if proof.mode == "unattended" and not unattended:
            deny(db, operator, action, device_id, "unattended_disabled")
        if proof.windows_session is not None and proof.mode != "unattended":
            deny(db, operator, action, device_id, "windows_session_requires_unattended")
        if operator != proof.operator:
            deny(db, operator, action, device_id, "operator_mismatch")
        if pilot_device is not None and device_id != pilot_device:
            deny(db, operator, action, device_id, "outside_pilot")
        enrolled = endpoint_key(db, device_id)
        checked_at = int(time.time())
        error = endpoint_proof_error(enrolled, "issue", device_id, proof, now=checked_at)
        if error:
            deny_endpoint_proof(db, operator, action, device_id, error, proof.timestamp - checked_at)
        session_hash = local_session_hash(cred.credentials)
        rights = session_entitlement(db, operator, device_id, session_hash, enrolled["agent_hash"], proof.mode,
                                     verified_ad=has_ad_permission(user, "workstations"),
                                     public_key=bytes(enrolled["public_key"]))
        if not rights:
            deny(db, operator, action, device_id, "entitlement_denied")
        now = int(time.time())
        expiry = min(now + GRANT_LIFETIME, proof.timestamp + PROOF_LIFETIME,
                     rights["session_end"], user["expires_at"])
        if proof.mode == "unattended" and rights["policy_end"] is not None:
            expiry = min(expiry, rights["policy_end"])
        if expiry <= now:
            deny(db, operator, action, device_id, "expired_context")
        grant_id = uuid4()
        endpoint = bytes(enrolled["public_key"]).hex()
        fingerprint = token_hash(endpoint)
        claims = {
            **claims_context(device_id, proof), "endpoint": fingerprint,
            "endpoint_key": endpoint,
            "iss": ISSUER, "aud": AUDIENCE, "jti": str(grant_id), "iat": now, "exp": expiry,
        }
        if proof.mode == "unattended":
            claims["yesdesk_id"] = rights["yesdesk_id"]
            if managed_ad.rollout() != "off":
                claims["managed"] = True
        grant = jwt.encode(claims, signer, algorithm="EdDSA", headers={"typ": TOKEN_TYPE})
        row = db.execute(
            """INSERT INTO corporate_session_grants
                 (id,username,device_id,session_hash,connection_id,handshake,token_hash,expires_at,mode)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id""",
            (grant_id, operator, device_id, session_hash, proof.connection_id,
             proof.handshake, token_hash(grant), expiry, proof.mode),
        ).fetchone()
        if not row:
            deny(db, operator, action, device_id, "connection_already_issued", 409)
        outcome = "issued" if proof.windows_session is None else f"issued: windows_session={proof.windows_session}"
        write_audit(db, operator, action, grant_id, outcome)
        db.commit()
        return {"grant": grant}

    def validate(device_id, proof, db, purpose):
        action = f"session_grant_{purpose}"
        # JWT exp is the redemption deadline. Status requires a consumed grant,
        # a fresh endpoint proof, and a still-authorized session below.
        beta = purpose in ("terminal-beta-open", "terminal-beta-status", "terminal-beta-started",
                           "terminal-beta-closed", "terminal-beta-failed")
        terminal = purpose in ("terminal-open", "terminal-status", "terminal-started", "terminal-closed")
        file_event = purpose.startswith("file-")
        connection_event = purpose in ("connection-started", "connection-closed")
        closing = purpose in ("connection-closed", "terminal-beta-closed", "terminal-beta-failed")
        active = purpose == "status" or terminal or beta or file_event or connection_event
        if proof.mode == "unattended" and not unattended:
            deny(db, "unverified", action, device_id, "unattended_disabled")
        context = claims_context(device_id, proof)
        try:
            decoded = jwt.decode_complete(
                proof.grant, verifier, algorithms=["EdDSA"], issuer=ISSUER, audience=AUDIENCE,
                options={"require": [*context, "endpoint", "endpoint_key", "iss", "aud", "jti", "iat", "exp"],
                         "verify_exp": not active},
            )
            claims = decoded["payload"]
            grant_id = UUID(claims["jti"])
            if decoded["header"] != {"alg": "EdDSA", "typ": TOKEN_TYPE}:
                raise ValueError("Unexpected header")
        except jwt.ExpiredSignatureError:
            deny(db, "unverified", action, device_id, "expired")
        except (jwt.InvalidTokenError, ValueError, TypeError):
            deny(db, "unverified", action, device_id, "invalid_signature_or_format")
        if (claims.get("windows_session") != proof.windows_session or
                any(claims[field] != expected for field, expected in context.items())):
            deny(db, claims["sub"], action, grant_id, "context_mismatch")
        if (terminal or file_event) and (proof.mode != "unattended" or claims.get("managed") is not True):
            deny(db, claims["sub"], action, grant_id, "mode_denied")
        if beta and not closing and (not beta_enabled or (proof.mode == "unattended" and claims.get("managed") is not True)):
            deny(db, claims["sub"], action, grant_id, "terminal_beta_disabled_or_mode_denied")
        if pilot_device is not None and device_id != pilot_device:
            deny(db, claims["sub"], action, grant_id, "outside_pilot")
        # Verify the bound endpoint before triggering a directory lookup.
        digest = token_hash(proof.grant)
        verified_ad = False
        permissions = ()
        if (terminal or (beta and not closing) or file_event) and managed_ad.rollout() == "off":
            deny(db, claims["sub"], action, grant_id, "managed_grant_required")
        managed_unattended = proof.mode == "unattended" and managed_ad.rollout() != "off"
        anchor = db.execute(
            """SELECT i.sid FROM corporate_session_grants g
               JOIN managed_ad_accounts a USING(username)
               JOIN local_ad_identities i USING(username)
               JOIN local_ad_mfa_sessions m ON m.token_hash=g.session_hash AND m.sid=i.sid
               WHERE g.id=%s AND g.token_hash=%s AND g.revoked_at IS NULL AND i.login IS NOT NULL""", (grant_id, digest),
        ).fetchone()
        if not closing and (beta or anchor or managed_ad.ad_only() or managed_unattended):
            if managed_unattended and claims.get("managed") is not True:
                deny(db, claims["sub"], action, grant_id, "managed_grant_required")
            enrolled = endpoint_key(db, device_id, lock=False)
            checked_at = int(time.time())
            error = endpoint_proof_error(enrolled, purpose, device_id, proof, digest, claims, now=checked_at)
            if error:
                deny_endpoint_proof(db, claims["sub"], action, grant_id, error, proof.timestamp - checked_at)
            if not anchor:
                deny(db, claims["sub"], action, grant_id, "entitlement_revoked")
            try:
                permissions = managed_ad.operator_roles(anchor["sid"])
            except managed_ad.DirectoryUnavailable as error:
                logger.warning("%s target=%s outcome=directory_unavailable reason=%s",
                               action, grant_id, error)
                deny(db, claims["sub"], action, grant_id, "directory_unavailable", 503)
            if not permissions:
                revoke_managed_sessions(db, claims["sub"])
            verified_ad = "workstations" in permissions
            if not verified_ad:
                deny(db, claims["sub"], action, grant_id, "entitlement_revoked")
            if (terminal or beta) and "windows_terminal" not in permissions:
                deny(db, claims["sub"], action, grant_id, "terminal_entitlement_revoked")
            if file_event and "windows_files" not in permissions:
                deny(db, claims["sub"], "session_grant_file-denied", grant_id, "denied:file_entitlement_revoked")
        db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
        row = db.execute("SELECT * FROM corporate_session_grants WHERE id=%s FOR UPDATE", (grant_id,)).fetchone()
        if (not row or row["certificate_fingerprint"] is not None or (row["revoked_at"] and not closing) or
                bool(row["consumed_at"]) != active or row["mode"] != proof.mode or
                not hmac.compare_digest(row["token_hash"], digest)):
            deny(db, claims["sub"], action, grant_id, "grant_unavailable")
        enrolled = endpoint_key(db, device_id)
        checked_at = int(time.time())
        error = endpoint_proof_error(enrolled, purpose, device_id, proof, digest, claims, now=checked_at)
        if error:
            deny_endpoint_proof(db, claims["sub"], action, grant_id, error, proof.timestamp - checked_at)
        if closing:
            # A consumed, endpoint-authenticated connection can report its end
            # after operator access is revoked. This endpoint grants no access.
            return claims, grant_id, permissions
        rights = session_entitlement(db, row["username"], device_id, row["session_hash"],
                                     enrolled["agent_hash"], proof.mode, verified_ad=verified_ad,
                                     public_key=bytes(enrolled["public_key"]))
        if not rights or (proof.mode == "unattended" and claims.get("yesdesk_id") != rights["yesdesk_id"]):
            deny(db, claims["sub"], action, grant_id, "entitlement_revoked")
        return claims, grant_id, permissions

    @app.post("/v2/devices/{device_id}/session-grants/identity")
    def identity(device_id: UUID, proof: Redemption, db: Db):
        claims, _, permissions = validate(device_id, proof, db, "identity")
        identity = db.execute(
            """SELECT COALESCE(i.login,a.username) AS login,a.display_name
               FROM local_accounts a LEFT JOIN local_ad_identities i USING(username)
               WHERE a.username=%s""", (claims["sub"],),
        ).fetchone()

        if identity and claims.get("managed") is True and "windows_terminal" in permissions:
            identity["windows_terminal"] = True
        if identity and beta_enabled and managed_ad.rollout() != "off" and "windows_terminal" in permissions:
            identity["windows_terminal_beta"] = True
        return identity

    @app.post("/v2/devices/{device_id}/session-grants/redeem", status_code=204, response_class=Response)
    def redeem(device_id: UUID, proof: Redemption, db: Db):
        claims, grant_id, _ = validate(device_id, proof, db, "redeem")
        action = "session_grant_redeem"
        consumed = db.execute(
            """UPDATE corporate_session_grants SET consumed_at=clock_timestamp()
               WHERE id=%s AND consumed_at IS NULL AND revoked_at IS NULL
                 AND expires_at>extract(epoch FROM clock_timestamp())
               RETURNING id""", (grant_id,),
        ).fetchone()
        if not consumed:
            deny(db, claims["sub"], action, grant_id, "expired_or_unavailable")
        outcome = "consumed" if proof.windows_session is None else f"consumed: windows_session={proof.windows_session}"
        write_audit(db, claims["sub"], action, grant_id, outcome)
        db.commit()
        return Response(status_code=204)

    @app.post("/v2/devices/{device_id}/session-grants/status", status_code=204, response_class=Response)
    def status(device_id: UUID, proof: Redemption, db: Db):
        if proof.mode != "unattended":
            deny(db, "unverified", "session_grant_status", device_id, "mode_denied")
        claims, _, permissions = validate(device_id, proof, db, "status")
        files = claims.get("managed") is True and "windows_files" in permissions
        return Response(status_code=204, headers={"X-Yesdesk-Session-Files": "1" if files else "0"})

    def authorize_terminal(device_id, proof, db, purpose):
        claims, grant_id, _ = validate(device_id, proof, db, purpose)
        operator = db.execute(
            "SELECT sid,login FROM local_ad_identities WHERE username=%s", (claims["sub"],)
        ).fetchone()
        if not operator or not operator["login"]:
            deny(db, claims["sub"], f"session_grant_{purpose}", grant_id, "entitlement_revoked")
        write_audit(db, claims["sub"], f"session_grant_{purpose}", grant_id, "authorized")
        db.commit()
        return {"sid": operator["sid"], "login": f"{operator['login']}@{managed_ad.DOMAIN}"}

    @app.post("/v2/devices/{device_id}/session-grants/terminal-open")
    def terminal_open(device_id: UUID, proof: Redemption, db: Db):
        return authorize_terminal(device_id, proof, db, "terminal-open")

    @app.post("/v2/devices/{device_id}/session-grants/terminal-beta-open")
    def terminal_beta_open(device_id: UUID, proof: Redemption, db: Db):
        return authorize_terminal(device_id, proof, db, "terminal-beta-open")

    @app.post("/v2/devices/{device_id}/session-grants/terminal-beta-{stage}", status_code=204, response_class=Response)
    def terminal_beta_event(device_id: UUID, stage: Literal["status", "started", "closed", "failed"],
                            proof: Redemption, db: Db):
        purpose = f"terminal-beta-{stage}"
        claims, grant_id, _ = validate(device_id, proof, db, purpose)
        if stage != "status":
            write_audit(db, claims["sub"], f"session_grant_{purpose}", grant_id, stage)
            db.commit()
        return Response(status_code=204)

    @app.post("/v2/devices/{device_id}/session-grants/terminal-status", status_code=204, response_class=Response)
    def terminal_status(device_id: UUID, proof: Redemption, db: Db):
        validate(device_id, proof, db, "terminal-status")
        return Response(status_code=204)

    @app.post("/v2/devices/{device_id}/session-grants/terminal-started", status_code=204, response_class=Response)
    def terminal_started(device_id: UUID, proof: Redemption, db: Db):
        claims, grant_id, _ = validate(device_id, proof, db, "terminal-started")
        write_audit(db, claims["sub"], "session_grant_terminal-started", grant_id, "started")
        db.commit()
        return Response(status_code=204)

    @app.post("/v2/devices/{device_id}/session-grants/terminal-closed", status_code=204, response_class=Response)
    def terminal_closed(device_id: UUID, proof: Redemption, db: Db):
        claims, grant_id, _ = validate(device_id, proof, db, "terminal-closed")
        write_audit(db, claims["sub"], "session_grant_terminal-closed", grant_id, "closed")
        db.commit()
        return Response(status_code=204)

    @app.post("/v2/devices/{device_id}/session-grants/{event}", status_code=204, response_class=Response)
    def desktop_operation(device_id: UUID, event: str, proof: Redemption, db: Db):
        file_event = re.fullmatch(r"file-(upload|download|create|delete|rename)-(started|completed|failed|cancelled|unconfirmed)-([0-9]{1,10})", event)
        if file_event:
            operation, state, job = file_event.groups()
            action, outcome = f"session_grant_file-{operation}", f"{state}:job={job}"
        elif event in ("connection-started", "connection-closed"):
            action, outcome = f"session_grant_{event}", event.removeprefix("connection-")
        else:
            raise HTTPException(404, "Unknown desktop audit event")
        claims, grant_id, _ = validate(device_id, proof, db, event)
        repeated = file_event is None and db.execute(
            "SELECT 1 FROM audit WHERE target=%s AND action=%s LIMIT 1", (str(grant_id), action),
        ).fetchone()
        if not repeated:
            write_audit(db, claims["sub"], action, grant_id, outcome)
        db.commit()
        return Response(status_code=204)

    @app.delete("/v2/session-grants/{grant_id}", status_code=204, response_class=Response)
    def revoke(grant_id: UUID, db: Db, cred: Cred):
        db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
        try:
            if cred is None:
                raise HTTPException(401, "Invalid session")
            user = current_local(db, cred.credentials)
        except HTTPException as error:
            deny(db, "unverified", "session_grant_revoke", grant_id, "operator_session_denied", error.status_code)
        operator = user["username"]
        emergency_admin = (user["role"] == "admin" and user.get("ad_mfa", False) and
                           (managed_ad.rollout() == "off" or user.get("managed_ad", False)))
        row = db.execute(
            """UPDATE corporate_session_grants SET revoked_at=clock_timestamp()
               WHERE id=%s AND revoked_at IS NULL
                 AND (username=%s OR (%s AND mode='unattended'))
                 AND (consumed_at IS NULL OR mode='unattended') RETURNING id""",
            (grant_id, operator, emergency_admin),
        ).fetchone()
        if not row:
            deny(db, operator, "session_grant_revoke", grant_id, "grant_unavailable", 404)
        write_audit(db, operator, "session_grant_revoke", grant_id, "revoked")
        db.commit()
        return Response(status_code=204)
