import base64
from getpass import getpass
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
import os
import re
from pathlib import Path
import secrets
import sys
import threading
import time
from typing import Annotated, Literal
from uuid import UUID

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr
import psycopg
from psycopg.rows import dict_row

from ad_login import verify_ad
import managed_ad
import agent_software
from settings import database_url


PASSWORDS = PasswordHasher()
DUMMY_HASH = PASSWORDS.hash(secrets.token_urlsafe(32))
HASH_SLOTS = threading.BoundedSemaphore(4)
USERNAME = r"^[a-z0-9._-]{3,64}$"
REFRESH_TOKEN = re.compile(r"lr_[A-Za-z0-9_-]{43}")
ACCESS_TOKEN = re.compile(r"la_([0-9a-f]{64})\.[A-Za-z0-9_-]{43}")
ACCESS_WINDOW = 15 * 60
SESSION_LOCK = 8143025


class WindowsDeploymentSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    computers: list[UUID] = Field(min_length=1, max_length=100)


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=USERNAME)
    password: SecretStr = Field(min_length=1, max_length=256)
    code: SecretStr | None = Field(default=None, min_length=6, max_length=6)


class AdLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=r"^[a-z0-9._-]{3,64}(?:@mcm\.ru)?$")
    password: SecretStr = Field(min_length=1, max_length=256)
    code: SecretStr | None = Field(default=None, min_length=6, max_length=6)
    setup: SecretStr | None = Field(default=None, max_length=512)


class Account(Login):
    display_name: str = Field(min_length=1, max_length=128)
    role: Literal["admin", "support", "user"]


class AccountState(BaseModel):
    enabled: bool


class AccountEdit(BaseModel):
    display_name: str = Field(min_length=1, max_length=128)
    role: Literal["admin", "support", "user"]


class AdminProof(BaseModel):
    password: SecretStr = Field(min_length=1, max_length=256)
    code: SecretStr = Field(min_length=6, max_length=6)


MIN_PASSWORD_LENGTH = 10


class PasswordChange(BaseModel):
    current: SecretStr = Field(min_length=1, max_length=256)
    replacement: SecretStr = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


class Preference(BaseModel):
    favorite: bool
    group_name: str = Field(max_length=80)


class CorporatePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    attended: bool
    unattended_until: datetime | None = None


class HotelAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    hotel: str | None = Field(min_length=1, max_length=128)


def key():
    return Fernet(Path(os.environ["YESDESK_MFA_KEY_FILE"]).read_bytes().strip())


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def hash_password(password):
    if not MIN_PASSWORD_LENGTH <= len(password) <= 256:
        raise ValueError(f"Password must contain {MIN_PASSWORD_LENGTH} to 256 characters")
    with HASH_SLOTS:
        return PASSWORDS.hash(password)


def check_password(encoded, password):
    if not HASH_SLOTS.acquire(blocking=False):
        raise HTTPException(429, "Please retry later")
    try:
        return PASSWORDS.verify(encoded, password)
    except VerificationError:
        return False
    finally:
        HASH_SLOTS.release()


def totp_code(secret, step):
    digest = hmac.digest(secret, step.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff
    return f"{value % 1_000_000:06}"


def consume_totp(db, user, code):
    if not user["totp_secret"] or not code or not code.isascii() or not code.isdigit():
        return False
    now = int(time.time()) // 30
    secret = key().decrypt(bytes(user["totp_secret"]))
    for step in (now-1, now, now+1):
        if step > user["totp_step"] and hmac.compare_digest(totp_code(secret, step), code):
            db.execute("UPDATE local_accounts SET totp_step=%s WHERE username=%s",
                       (step, user["username"]))
            return True
    return False


def write_audit(db, username, action, target, outcome, *, receipt=False):
    cursor = db.execute(
        """INSERT INTO audit(actor,action,target,outcome,actor_display_name,actor_sid)
           SELECT CASE WHEN i.login IS NULL THEN 'local:' || input.username ELSE 'ad:' || i.login END,
                  %s,%s,%s,CASE WHEN i.login IS NOT NULL THEN a.display_name END,
                  CASE WHEN i.login IS NOT NULL THEN i.sid END
           FROM (VALUES (%s::text)) input(username)
           LEFT JOIN local_accounts a USING(username)
           LEFT JOIN local_ad_identities i USING(username)""" + (" RETURNING id" if receipt else ""),
        (action, str(target), outcome, username),
    )
    if receipt:
        return cursor.fetchone()["id"]


def ad_permissions(sid):
    try:
        return managed_ad.operator_roles(sid)
    except managed_ad.DirectoryUnavailable as error:
        raise HTTPException(503, "Directory authorization unavailable") from error


def has_ad_permission(user, permission):
    return permission in managed_ad.session_permissions(user)


def current_local(db, token):
    access = ACCESS_TOKEN.fullmatch(token)
    legacy = token.startswith("ls_") and len(token) == 46
    if not access and not legacy:
        raise HTTPException(401, "Invalid session")
    digest = token_hash(token)
    user = db.execute(
        """SELECT a.username,a.display_name,a.role,
                  i.sid AS directory_sid,i.login,
                  EXISTS(SELECT 1 FROM managed_ad_accounts ma WHERE ma.username=a.username) AS managed,
                  floor(extract(epoch FROM t.expires_at))::bigint AS expires_at,
                  floor(extract(epoch FROM s.expires_at))::bigint AS session_expires_at,
                  EXISTS(SELECT 1 FROM local_ad_mfa_sessions m JOIN local_ad_identities i ON i.sid=m.sid
                         WHERE m.token_hash=s.token_hash AND i.username=a.username) AS ad_mfa
           FROM local_accounts a JOIN local_sessions s USING(username)
           JOIN local_sessions t USING(username)
           LEFT JOIN local_ad_identities i USING(username)
           WHERE s.token_hash=%s AND t.token_hash=%s AND a.enabled
             AND LEAST(s.expires_at,t.expires_at) > clock_timestamp()""",
        (access[1] if access else digest, digest),
    ).fetchone()
    if user is None:
        raise HTTPException(401, "Invalid session")
    directory_sid = user.pop("directory_sid")
    managed = user.pop("managed")
    if managed_ad.ad_only() and not (managed and directory_sid and user["login"]):
        raise HTTPException(401, "Active Directory sign-in required")
    if managed:
        if not user["ad_mfa"]:
            raise HTTPException(401, "Invalid session")
        permissions = ad_permissions(directory_sid)
        if not permissions:
            revoke_managed_sessions(db, user["username"])
            raise HTTPException(401, "Invalid session")
        user["managed_ad"] = True
        user["permissions"] = sorted(permissions)
        user["role"] = "admin" if "workstations" in permissions else "user"
    if legacy:
        del user["session_expires_at"]
    if not user["ad_mfa"]:
        del user["ad_mfa"]
    user["login"] = user["login"] or user["username"]
    return {**user, "organization": "YES Desk"}


def local_session_hash(access_token):
    access = ACCESS_TOKEN.fullmatch(access_token)
    return access[1] if access else token_hash(access_token)


def revoke_managed_sessions(db, username):
    deleted = db.execute("DELETE FROM local_sessions WHERE username=%s", (username,)).rowcount
    if deleted:
        write_audit(db, username, "ad_session_revoked", username, "directory_entitlement_revoked")
    db.commit()


def issue_access(db, username, refresh_token):
    session_hash = token_hash(refresh_token)
    anchor = db.execute(
        """SELECT expires_at, floor(extract(epoch FROM clock_timestamp()))::bigint AS now
           FROM local_sessions
           WHERE token_hash=%s AND username=%s AND expires_at > clock_timestamp()
           FOR SHARE""", (session_hash, username),
    ).fetchone()
    if anchor is None:
        raise HTTPException(401, "Invalid session")

    # Refresh retries and concurrent clients in the same interval reuse one
    # short-lived access token. Previous intervals retain their original TTL.
    window = anchor["now"] // ACCESS_WINDOW
    proof = hmac.digest(refresh_token.encode(), f"yesdesk-access-v1:{window}".encode(), "sha256")
    secret = base64.urlsafe_b64encode(proof).decode().rstrip("=")
    access_token = f"la_{session_hash}.{secret}"
    expires = datetime.fromtimestamp((window + 2) * ACCESS_WINDOW, timezone.utc)
    db.execute(
        """INSERT INTO local_sessions (token_hash,username,expires_at) VALUES (%s,%s,%s)
           ON CONFLICT (token_hash) DO NOTHING""",
        (token_hash(access_token), username, min(expires, anchor["expires_at"])),
    )
    return {"token": access_token, "profile": current_local(db, access_token)}


def start_local_session(db, username, renewable, ad_sid=None):
    """Issue a session after the login provider has verified identity and MFA policy.

    The provider must hold and validate the enabled local account row in this
    transaction. A future Kerberos provider can use the same session issuer
    after verified principal mapping and the applicable step-up check.
    """
    db.execute("DELETE FROM local_sessions WHERE expires_at <= now()")
    token = ("lr_" if renewable else "ls_") + secrets.token_urlsafe(32)
    lifetime = timedelta(hours=12) if renewable else timedelta(minutes=30)
    db.execute(
        "INSERT INTO local_sessions VALUES (%s,%s,clock_timestamp()+%s)",
        (token_hash(token), username, lifetime),
    )
    if ad_sid:
        db.execute("INSERT INTO local_ad_mfa_sessions VALUES (%s,%s)", (token_hash(token), ad_sid))
    write_audit(db, username, "login", username, "ad_mfa" if ad_sid else "allowed")
    if renewable:
        return {**issue_access(db, username, token), "refresh_token": token}
    return {"token": token, "profile": current_local(db, token)}


def limit_attempt(db, username):
    window = int(time.time()) // 300
    db.execute("DELETE FROM local_login_limits WHERE window_start < %s", (window-1,))
    for bucket, maximum in (("global", 100), ("account:" + username, 8)):
        row = db.execute(
            """INSERT INTO local_login_limits VALUES (%s,%s,1)
               ON CONFLICT (bucket,window_start) DO UPDATE
               SET attempts=local_login_limits.attempts+1
               WHERE local_login_limits.attempts < %s RETURNING attempts""",
            (bucket, window, maximum),
        ).fetchone()
        if not row:
            db.commit()
            raise HTTPException(429, "Please retry later", headers={"Retry-After": "300"})
    # Release the shared limiter row before performing the expensive hash.
    db.commit()


def install_routes(app, get_db, bearer, launch_identity, unattended=False):
    Db = Annotated[psycopg.Connection, Depends(get_db)]
    Cred = Annotated[HTTPAuthorizationCredentials, Depends(bearer)]

    def account(db: Db, cred: Cred):
        return current_local(db, cred.credentials)

    import rds
    rds.install(app, Db, Cred, account, write_audit)

    def scoped_user(device_id: UUID, db: Db, user: Annotated[dict, Depends(account)]):
        if rds.restricted(db,device_id):
            if rds.scope(db,device_id) and has_ad_permission(user,"servers"):
                return user
            raise HTTPException(403,"Server administrator required")
        return admin(user)

    def scoped_auditor(device_id: UUID, db: Db, user: Annotated[dict, Depends(account)]):
        if rds.restricted(db,device_id):
            return scoped_user(device_id,db,user)
        return auditor(user)

    agent_software.install_routes(app, Db, Cred, account, write_audit)

    def auditor(user: Annotated[dict, Depends(account)]):
        if not has_ad_permission(user, "audit") and (user.get("managed_ad") or user["role"] != "admin"):
            raise HTTPException(403, "Audit permission required")
        return user

    def admin(user: Annotated[dict, Depends(account)]):
        if user["role"] != "admin":
            raise HTTPException(403, "Administrator required")
        return user

    def mutation_admin(db: Db, cred: Cred):
        # Serialize mutations and revalidate the session after acquiring the lock.
        db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
        return admin(current_local(db, cred.credentials))

    def legacy_auth():
        if managed_ad.ad_only():
            raise HTTPException(410, "Active Directory sign-in required")

    def target_account(db, username):
        row = db.execute(
            "SELECT * FROM local_accounts WHERE username=%s FOR UPDATE", (username,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Account unavailable")
        return row

    def require_other_admin(db, actor, row, action):
        if row["role"] != "admin" or not row["enabled"]:
            return
        if not db.execute(
            "SELECT 1 FROM local_accounts WHERE username<>%s AND enabled AND role='admin' "
            "AND totp_secret IS NOT NULL LIMIT 1", (row["username"],),
        ).fetchone():
            write_audit(db, actor, action, row["username"], "last_admin_denied")
            db.commit()
            raise HTTPException(409, "At least one enabled administrator with MFA is required")

    def password_login(payload, db, renewable):
        limit_attempt(db, payload.username)
        user = db.execute("""SELECT * FROM local_accounts a WHERE username=%s
                             AND NOT EXISTS (SELECT 1 FROM managed_ad_accounts m WHERE m.username=a.username)
                             FOR UPDATE""", (payload.username,)).fetchone()
        valid = check_password(user["password_hash"] if user else DUMMY_HASH,
                               payload.password.get_secret_value())
        if valid and user and user["enabled"]:
            if user["role"] in ("admin", "support"):
                valid = consume_totp(db, user, payload.code.get_secret_value() if payload.code else None)
            if valid:
                return start_local_session(db, payload.username, renewable)
        write_audit(db, payload.username, "login", payload.username, "denied")
        db.commit()
        raise HTTPException(401, "Invalid credentials")

    def managed_ad_session(payload, identity, db):
        sid, display_name, login = identity
        db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
        user = db.execute(
            """SELECT a.* FROM local_accounts a JOIN local_ad_identities i USING(username)
               WHERE i.sid=%s FOR UPDATE OF a""", (sid,),
        ).fetchone()
        if not user or not user["totp_secret"]:
            if not payload.code and not payload.setup:
                secret = secrets.token_bytes(20)
                setup = key().encrypt(sid.encode("ascii") + b"\0" + secret).decode("ascii")
                write_audit(db, payload.username, "ad_totp_setup", sid, "started")
                return {"totp_setup": setup, "totp_secret": base64.b32encode(secret).decode("ascii")}
            if not payload.setup or not payload.code:
                return None
            try:
                material = key().decrypt(payload.setup.get_secret_value().encode(), ttl=300)
            except InvalidToken:
                return None
            expected_sid, _, secret = material.partition(b"\0")
            if expected_sid != sid.encode("ascii") or len(secret) != 20:
                return None
            code = payload.code.get_secret_value()
            if not code.isascii() or not code.isdigit():
                return None
            now = int(time.time()) // 30
            step = next((step for step in (now-1, now, now+1)
                         if hmac.compare_digest(totp_code(secret, step), code)), None)
            if step is None:
                return None
            if user:
                username = user["username"]
                db.execute(
                    """UPDATE local_accounts SET totp_secret=%s,totp_step=%s,mfa_reset_requested_at=NULL
                       WHERE username=%s""", (key().encrypt(secret), step, username),
                )
            else:
                username = "ad-" + token_hash(sid)[:48]
                row = db.execute(
                    """INSERT INTO local_accounts(username,display_name,role,password_hash,totp_secret,totp_step)
                       VALUES (%s,%s,'user',%s,%s,%s) ON CONFLICT DO NOTHING RETURNING username""",
                    (username, display_name, DUMMY_HASH, key().encrypt(secret), step),
                ).fetchone()
                if not row:
                    return None
                db.execute("INSERT INTO local_ad_identities (username,sid) VALUES (%s,%s)", (username, sid))
            confirmed = True
        else:
            if payload.setup or not consume_totp(
                db, user, payload.code.get_secret_value() if payload.code else None,
            ):
                return None
            username = user["username"]
            confirmed = False
        db.execute("UPDATE local_ad_identities SET login=%s WHERE username=%s", (login, username))
        db.execute(
            "UPDATE local_accounts SET display_name=%s,role='user',enabled=true WHERE username=%s",
            (display_name, username),
        )
        if confirmed:
            write_audit(db, username, "ad_totp_setup", sid, "confirmed")
        managed = db.execute(
            """INSERT INTO managed_ad_accounts VALUES (%s) ON CONFLICT DO NOTHING RETURNING username""",
            (username,),
        ).fetchone()
        if managed:
            db.execute("DELETE FROM local_sessions WHERE username=%s", (username,))
        return start_local_session(db, username, renewable=True, ad_sid=sid)

    @app.post("/v2/auth/ad/session")
    def ad_session(payload: AdLogin, db: Db):
        limit_attempt(db, payload.username.removesuffix("@mcm.ru"))
        password = payload.password.get_secret_value()
        if managed_ad.rollout() != "off":
            identity = managed_ad.authenticate_operator(payload.username, password)
            result = managed_ad_session(payload, identity, db) if identity else None
            if result:
                return result
        elif not managed_ad.ad_only() and not payload.setup:
            user = db.execute(
                """SELECT a.*,m.sid FROM local_accounts a JOIN local_ad_identities m USING(username)
                   WHERE a.username=%s AND a.enabled AND a.role='admin'
                     AND NOT EXISTS (SELECT 1 FROM managed_ad_accounts ma WHERE ma.username=a.username)
                   FOR UPDATE OF a,m""", (payload.username,),
            ).fetchone()
            code = payload.code.get_secret_value() if payload.code else None
            if user and consume_totp(db, user, code) and verify_ad(user["sid"], password):
                return start_local_session(db, payload.username, renewable=True, ad_sid=user["sid"])
        db.rollback()
        write_audit(db, payload.username, "ad_login", payload.username, "denied")
        db.commit()
        raise HTTPException(401, "Invalid credentials")

    @app.post("/v2/auth/login", dependencies=[Depends(legacy_auth)])
    def login(payload: Login, db: Db):
        return password_login(payload, db, renewable=False)

    @app.post("/v2/auth/session", dependencies=[Depends(legacy_auth)])
    def login_session(payload: Login, db: Db):
        return password_login(payload, db, renewable=True)

    @app.post("/v2/auth/refresh")
    def refresh(db: Db, cred: Cred):
        token = cred.credentials
        if not REFRESH_TOKEN.fullmatch(token):
            raise HTTPException(401, "Invalid session")
        # Lock the account before touching the session, as password and MFA
        # changes do. issue_access then rechecks the anchor in this transaction.
        account = db.execute(
            """SELECT a.username FROM local_accounts a
               WHERE a.enabled AND a.username=(
                   SELECT username FROM local_sessions
                   WHERE token_hash=%s AND expires_at > clock_timestamp()
               ) FOR UPDATE""", (token_hash(token),),
        ).fetchone()
        if not account:
            raise HTTPException(401, "Invalid session")
        return issue_access(db, account["username"], token)

    @app.get("/v2/auth/me")
    def me(user: Annotated[dict, Depends(account)]):
        return user

    @app.post("/v2/servers/authorize/{protocol}")
    def server_access(protocol: Literal["ssh", "sftp", "rdp"], db: Db,
                      user: Annotated[dict, Depends(account)]):
        permitted = has_ad_permission(user, "servers")
        write_audit(db, user["username"], "server_launch_permission", protocol,
                    "allowed" if permitted else "denied")
        if not permitted:
            db.commit()
            raise HTTPException(403, "Server permission required")
        return {"authorized": True}

    @app.post("/v2/auth/logout")
    def logout(db: Db, cred: Cred):
        db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
        token = cred.credentials
        digest = token_hash(token)
        access = ACCESS_TOKEN.fullmatch(token)
        if access:
            # An anchor ID is public in an access token. Prove possession of
            # its access secret before deleting that anchor.
            row = db.execute(
                """DELETE FROM local_sessions s USING local_sessions t
                   WHERE s.token_hash=%s AND t.token_hash=%s AND s.username=t.username
                   RETURNING s.username""", (access[1], digest),
            ).fetchone()
        else:
            row = db.execute("DELETE FROM local_sessions WHERE token_hash=%s RETURNING username",
                             (digest,)).fetchone()
        if row:
            write_audit(db, row["username"], "logout", row["username"], "allowed")
        return {"status": "ok"}

    @app.put("/v2/auth/password", dependencies=[Depends(legacy_auth)])
    def change_password(payload: PasswordChange, db: Db, cred: Cred,
                        user: Annotated[dict, Depends(account)]):
        if user.get("managed_ad"):
            raise HTTPException(403, "Password is managed by Active Directory")
        limit_attempt(db, user["username"])
        row = db.execute("SELECT password_hash FROM local_accounts WHERE username=%s AND enabled FOR UPDATE",
                         (user["username"],)).fetchone()
        current_local(db, cred.credentials)
        if not row or not check_password(row["password_hash"], payload.current.get_secret_value()):
            raise HTTPException(401, "Invalid credentials")
        db.execute("UPDATE local_accounts SET password_hash=%s WHERE username=%s",
                   (hash_password(payload.replacement.get_secret_value()), user["username"]))
        db.execute("DELETE FROM local_sessions WHERE username=%s", (user["username"],))
        write_audit(db, user["username"], "change_password", user["username"], "allowed")
        return {"status": "ok"}

    @app.post("/v2/accounts", status_code=201, dependencies=[Depends(legacy_auth)])
    def create(payload: Account, db: Db, user: Annotated[dict, Depends(mutation_admin)]):
        try:
            encoded = hash_password(payload.password.get_secret_value())
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        row = db.execute(
            "INSERT INTO local_accounts(username,display_name,role,password_hash) VALUES (%s,%s,%s,%s) "
            "ON CONFLICT DO NOTHING RETURNING username",
            (payload.username, payload.display_name, payload.role, encoded),
        ).fetchone()
        if not row:
            raise HTTPException(409, "Account already exists")
        write_audit(db, user["username"], "create_account", payload.username, "allowed")
        return row

    @app.put("/v2/accounts/{username}", dependencies=[Depends(legacy_auth)])
    def set_enabled(username: str, payload: AccountState, db: Db,
                    user: Annotated[dict, Depends(mutation_admin)]):
        target = target_account(db, username)
        if not payload.enabled:
            require_other_admin(db, user["username"], target, "set_account_enabled")
        db.execute("UPDATE local_accounts SET enabled=%s WHERE username=%s", (payload.enabled, username))
        db.execute("DELETE FROM local_sessions WHERE username=%s", (username,))
        write_audit(db, user["username"], "set_account_enabled", username, str(payload.enabled))
        return {"username": username}

    @app.get("/v2/accounts", dependencies=[Depends(legacy_auth)])
    def accounts(db: Db, user: Annotated[dict, Depends(admin)],
                 q: Annotated[str, Query(max_length=100)] = "",
                 offset: Annotated[int, Query(ge=0)] = 0):
        return db.execute(
            """SELECT username,display_name,role,enabled,
                      CASE WHEN mfa_reset_requested_at IS NOT NULL THEN 'reset_pending'
                           WHEN totp_secret IS NOT NULL THEN 'configured'
                           WHEN role IN ('admin','support') THEN 'setup_required'
                           ELSE 'not_required' END AS mfa_state
               FROM local_accounts WHERE %s='' OR strpos(username,lower(%s))>0
                 OR strpos(lower(display_name),lower(%s))>0
               ORDER BY username LIMIT 100 OFFSET %s""", (q, q, q, offset),
        ).fetchall()

    @app.patch("/v2/accounts/{username}", dependencies=[Depends(legacy_auth)])
    def edit(username: str, payload: AccountEdit, db: Db,
             user: Annotated[dict, Depends(mutation_admin)]):
        row = target_account(db, username)
        if row["role"] != payload.role:
            require_other_admin(db, user["username"], row, "change_role")
            db.execute("DELETE FROM local_sessions WHERE username=%s", (username,))
        db.execute("UPDATE local_accounts SET display_name=%s,role=%s WHERE username=%s",
                   (payload.display_name, payload.role, username))
        write_audit(db, user["username"], "edit_account", username, f"role:{payload.role}")
        return {"username": username}

    @app.post("/v2/accounts/{username}/revoke-sessions", dependencies=[Depends(legacy_auth)])
    def revoke_sessions(username: str, db: Db, user: Annotated[dict, Depends(mutation_admin)]):
        target_account(db, username)
        db.execute("DELETE FROM local_sessions WHERE username=%s", (username,))
        write_audit(db, user["username"], "revoke_sessions", username, "allowed")
        return {"username": username}

    @app.post("/v2/accounts/{username}/request-mfa-reset", dependencies=[Depends(legacy_auth)])
    def request_mfa_reset(username: str, payload: AdminProof, db: Db, cred: Cred,
                          user: Annotated[dict, Depends(admin)]):
        limit_attempt(db, user["username"])
        user = mutation_admin(db, cred)
        actor = target_account(db, user["username"])
        if (not check_password(actor["password_hash"], payload.password.get_secret_value()) or
                not consume_totp(db, actor, payload.code.get_secret_value())):
            write_audit(db, user["username"], "request_mfa_reset", username, "proof_denied")
            db.commit()
            raise HTTPException(401, "Administrator verification failed")
        target = target_account(db, username)
        if target["role"] not in ("admin", "support"):
            raise HTTPException(409, "Privileged account required")
        require_other_admin(db, user["username"], target, "request_mfa_reset")
        db.execute("UPDATE local_accounts SET totp_secret=NULL,totp_step=-1,"
                   "mfa_reset_requested_at=clock_timestamp() WHERE username=%s", (username,))
        db.execute("DELETE FROM local_sessions WHERE username=%s", (username,))
        write_audit(db, user["username"], "request_mfa_reset", username, "pending_operator")
        return {"mfa_state": "reset_pending"}

    @app.post("/v2/devices/{device_id}/revoke-agent")
    def revoke_agent(device_id: UUID, db: Db, user: Annotated[dict, Depends(mutation_admin)]):
        db.execute("UPDATE device_enrollment_certificates SET enabled=false WHERE device_id=%s", (device_id,))
        db.execute("DELETE FROM corporate_transport_keys WHERE device_id=%s", (device_id,))
        row = db.execute(
            "UPDATE devices SET agent_hash=NULL,enrollment_hash=NULL,enrollment_until=NULL,last_heartbeat=NULL "
            "WHERE id=%s RETURNING id", (device_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Device unavailable")
        db.execute("DELETE FROM corporate_access_policy WHERE device_id=%s", (device_id,))
        write_audit(db, user["username"], "revoke_agent", device_id, "allowed")
        return {"id": device_id}

    @app.get("/v2/audit")
    def audit_history(db: Db, user: Annotated[dict, Depends(auditor)],
                      offset: Annotated[int, Query(ge=0)] = 0):
        return db.execute(
            """SELECT actor,actor_display_name,action,target,outcome,recorded_at
               FROM audit ORDER BY recorded_at DESC,id DESC LIMIT 100 OFFSET %s""", (offset,),
        ).fetchall()

    @app.get("/v2/devices")
    def devices(db: Db, user: Annotated[dict, Depends(admin)], q: str = "",
                offset: Annotated[int, Query(ge=0)] = 0):
        if len(q) > 100:
            raise HTTPException(422, "Search term too long")
        return db.execute(
            """SELECT d.id,d.hostname,d.dns_name,d.yesdesk_id,d.metadata,d.last_heartbeat,
                      d.agent_hash IS NOT NULL AS agent_registered,
                      (SELECT w.username FROM windows_sessions w WHERE w.device_id=d.id
                         AND w.current AND w.state='active' AND d.windows_inventory_known IS DISTINCT FROM false
                         AND d.agent_hash IS NOT NULL
                         AND d.last_heartbeat > now()-interval '2 minutes'
                       ORDER BY w.logon_at DESC,w.session_id LIMIT 1) AS windows_user,
                      d.agent_hash IS NOT NULL AND
                        COALESCE(d.last_heartbeat > now()-interval '2 minutes',false) AS online,
                      COALESCE(p.favorite,false) AS favorite, COALESCE(p.group_name,'') AS group_name,
                      g.device_id IS NOT NULL AS can_request_consent
               FROM devices d LEFT JOIN local_device_preferences p
                 ON p.device_id=d.id AND p.username=%(username)s
               LEFT JOIN local_device_grants g ON g.device_id=d.id AND g.username=%(username)s
               WHERE d.enabled AND NOT EXISTS (SELECT FROM ad_workstations x
                  WHERE x.dns_name=d.dns_name AND x.device_class<>'workstation') AND
                 (%(q)s='' OR strpos(lower(d.hostname), lower(%(q)s))>0
                   OR strpos(lower(d.yesdesk_id), lower(%(q)s))>0
                   OR EXISTS (SELECT 1 FROM windows_sessions w
                     WHERE w.device_id=d.id AND strpos(lower(w.username),lower(%(q)s))>0)
                   OR EXISTS (SELECT 1 FROM session_events s JOIN employees e ON e.sid=s.employee_sid
                     WHERE s.device_id=d.id AND strpos(lower(e.username), lower(%(q)s))>0))
               ORDER BY favorite DESC,d.hostname,d.id LIMIT 100 OFFSET %(offset)s""",
            {"username": user["username"], "q": q, "offset": offset},
        ).fetchall()

    @app.get("/v2/workspace")
    def workspace(db: Db, user: Annotated[dict, Depends(account)], rds_only: bool = False,
                  q: Annotated[str, Query(max_length=100)] = "",
                  ou: Annotated[str, Query(max_length=4096)] = "[]",
                  favorites: bool = False,
                  hotel: Annotated[str | None, Query(max_length=128)] = None,
                  status: Literal["all", "online", "offline", "no_agent"] = "all",
                  sort: Literal["hostname", "heartbeat"] = "hostname",
                  offset: Annotated[int, Query(ge=0)] = 0):
        try:
            full = user["role"] == "admin" and not rds_only
            if not full and not (rds_only and has_ad_permission(user,"servers")):
                raise HTTPException(403,"Directory permission required")
            units = json.loads(ou)
            if not isinstance(units, list) or not all(isinstance(unit, str) for unit in units):
                raise ValueError()
        except ValueError:
            raise HTTPException(422, "Invalid OU path") from None
        q = " ".join(q.split())
        rows = db.execute(
            """WITH search AS (SELECT string_to_array(lower(%(q)s),' ') AS terms),
               a AS (SELECT *,count(*) OVER (PARTITION BY lower(rtrim(dns_name,'.'))) AS candidates
                          FROM ad_workstations),
               d AS (SELECT *,count(*) OVER (PARTITION BY lower(rtrim(dns_name,'.'))) AS candidates
                     FROM devices WHERE enabled),
               projected AS (
                  SELECT a.object_id AS ad_id,d.id AS device_id,
                     COALESCE(NULLIF(r.display_name,''),d.hostname,a.hostname) AS hostname,
                     CASE WHEN r.ad_id IS NOT NULL THEN 'rds' ELSE 'workstation' END device_class,
                     person.active_users,person.disconnected_count,person.locked_count,person.matching_sessions,
                     d.session_snapshot,lr.device_id IS NOT NULL rds_verified,
                     COALESCE(d.dns_name,a.dns_name) AS dns_name,
                     CASE WHEN r.ad_id IS NULL THEN COALESCE(a.ou_path,'{}') ELSE '{}' END AS ou_path,d.yesdesk_id,d.last_heartbeat,
                     m.metrics->>'client_version' AS client_version,
                     m.metrics->>'agent_build' AS agent_build,
                     COALESCE(d.windows_enrollment AND EXISTS (
                         SELECT 1 FROM managed_device_leases lease
                         JOIN ad_workstations station ON station.object_id=lease.ad_id
                         WHERE lease.device_id=d.id AND lease.agent_hash=d.agent_hash
                           AND lease.valid_until>clock_timestamp() AND station.account_enabled
                           AND station.computer_sid=d.computer_sid AND station.dns_name=d.dns_name
                     ), false) AS workstation_policy_eligible,
                     COALESCE(r.hotel,a.hotel,'') AS hotel,
                     d.agent_hash IS NOT NULL AS agent_registered,COALESCE(d.metadata,'{}') AS metadata,
                     d.agent_hash IS NOT NULL AND
                         COALESCE(d.last_heartbeat > now()-interval '2 minutes', false) AS online,
                     COALESCE(p.favorite,false) AS favorite, COALESCE(p.group_name,'') AS group_name,
                     CASE WHEN r.ad_id IS NULL THEN COALESCE(person.names[1],last_person.name) END AS windows_user,
                     CASE WHEN r.ad_id IS NOT NULL THEN '{}' ELSE
                     COALESCE(person.names,'{}') END AS windows_users,
                     CASE WHEN d.windows_inventory_known AND d.agent_hash IS NOT NULL AND
                               d.last_heartbeat > now()-interval '2 minutes'
                          THEN COALESCE(person.active_count,0) END AS active_session_count,
                     COALESCE(person.matches,false) AS active_user_match,
                     CASE
                       WHEN d.agent_hash IS NOT NULL AND COALESCE(d.last_heartbeat > now()-interval '2 minutes',false)
                         THEN CASE WHEN d.windows_inventory_known IS DISTINCT FROM true THEN 'unknown'
                                   WHEN person.states[1] IS NOT NULL THEN person.states[1]
                                   WHEN last_person.name IS NOT NULL THEN 'last' ELSE 'unknown' END
                       WHEN d.agent_hash IS NOT NULL THEN 'offline'
                       ELSE 'unknown'
                     END AS windows_user_state,
                     COALESCE(person.active_rdp,false) AS active_rdp,
                     m.received_at AS inventory_received_at,
                     CASE WHEN m.received_at IS NULL THEN 'missing'
                          WHEN m.received_at > clock_timestamp()-interval '2 minutes' THEN 'fresh'
                          ELSE 'stale' END AS inventory_status,
                     CASE WHEN t.device_id IS NULL THEN 'unavailable'
                          WHEN t.valid_until <= clock_timestamp() THEN 'expired'
                          WHEN %(managed_rollout)s AND
                               (l.device_id IS NULL OR l.valid_until <= clock_timestamp() OR
                                scope.account_enabled IS DISTINCT FROM true OR
                                scope.computer_sid IS DISTINCT FROM d.computer_sid OR
                                scope.dns_name IS DISTINCT FROM d.dns_name OR
                                d.dns_name NOT LIKE '%%.mcm.ru')
                               THEN 'awaiting_kerberos'
                          ELSE 'station_ready' END AS corporate_status
                  FROM a FULL OUTER JOIN d
                    ON (CASE WHEN a.candidates=1 THEN lower(NULLIF(rtrim(a.dns_name,'.'),'')) END)
                       = (CASE WHEN d.candidates=1 THEN lower(NULLIF(rtrim(d.dns_name,'.'),'')) END)
                  LEFT JOIN eligible_rds r ON r.ad_id=a.object_id AND r.device_id=d.id AND r.agent_hash=d.agent_hash
                       AND d.computer_sid=r.computer_sid AND d.dns_name=r.fqdn
                  LEFT JOIN live_rds lr ON lr.device_id=r.device_id
                  LEFT JOIN windows_monitoring m ON m.device_id=d.id
                  LEFT JOIN corporate_transport_keys t ON t.device_id=d.id AND t.agent_hash=d.agent_hash
                  LEFT JOIN managed_device_leases l ON l.device_id=d.id AND l.agent_hash=d.agent_hash
                        AND l.public_key=t.public_key
                  LEFT JOIN ad_workstations scope ON scope.object_id=l.ad_id
                  CROSS JOIN search
                  LEFT JOIN local_device_preferences p ON p.device_id=d.id AND p.username=%(username)s
                  LEFT JOIN LATERAL (
                     SELECT array_agg(name ORDER BY priority,logon_at DESC,session_id,user_sid)
                              FILTER (WHERE priority<3) AS names,
                            count(DISTINCT user_sid) FILTER (WHERE priority<2) active_users,
                            count(*) FILTER (WHERE priority=2) locked_count,
                            count(*) FILTER (WHERE priority=3) disconnected_count,
                            jsonb_agg(jsonb_build_object('id',session_id,'state',label,'name',name))
                              FILTER (WHERE matches) matching_sessions,
                            array_agg(label ORDER BY priority,logon_at DESC,session_id,user_sid) FILTER (WHERE priority<3) AS states,
                            bool_or(matches) AS matches,bool_or(label='rdp') AS active_rdp,
                            count(*) FILTER (WHERE priority < 2) AS active_count
                     FROM (
                       SELECT COALESCE(u.display_name,w.username) AS name,
                              w.logon_at,w.session_id,w.user_sid,
                              CASE WHEN w.state='disconnected' THEN 'disconnected' WHEN w.state='locked' THEN 'locked'
                                   WHEN w.transport='rdp' THEN 'rdp'
                                   WHEN w.transport='console' THEN 'active' ELSE 'unknown' END AS label,
                              CASE WHEN w.state='active' AND w.transport='rdp' THEN 0
                                   WHEN w.state='active' THEN 1 WHEN w.state='locked' THEN 2 ELSE 3 END AS priority,
                              %(q)s<>'' AND NOT EXISTS (
                                SELECT 1 FROM unnest(search.terms) AS term
                                WHERE strpos(lower(concat_ws(' ',u.display_name,w.username)),term)=0
                              ) AS matches
                       FROM windows_sessions w LEFT JOIN ad_catalog_users u ON u.sid=w.user_sid
                       WHERE w.device_id=d.id AND w.current AND w.ended_at IS NULL AND (w.state IN ('active','locked') OR
                           (w.state='disconnected' AND w.transport='rdp'))
                         AND (d.session_snapshot IS NULL OR w.last_seen=d.last_heartbeat)
                         AND d.windows_inventory_known IS DISTINCT FROM false
                         AND d.agent_hash IS NOT NULL AND d.last_heartbeat > now()-interval '2 minutes'
                     ) active
                  ) person ON true
                  LEFT JOIN LATERAL (
                     SELECT COALESCE(u.display_name,w.username) AS name
                     FROM windows_sessions w LEFT JOIN ad_catalog_users u ON u.sid=w.user_sid
                     WHERE w.device_id=d.id
                     ORDER BY w.last_active_at DESC NULLS LAST,w.last_seen DESC,
                              w.logon_at DESC,w.session_id,w.user_sid
                     LIMIT 1
                  ) last_person ON true
                  WHERE (r.ad_id IS NOT NULL AND %(support)s) OR (%(full)s AND (
                      (a.device_class='workstation' AND NOT EXISTS (SELECT FROM managed_rds_hosts h
                       WHERE h.ad_id=a.object_id OR h.device_id=d.id)) OR NOT EXISTS
                       (SELECT FROM ad_workstations WHERE device_class IS NOT NULL)))
               )
               SELECT * FROM projected
               WHERE (NOT %(favorites)s OR favorite)
                 AND (%(depth)s=0 OR ou_path[1:%(depth)s]=%(units)s::text[])
                 AND (%(hotel)s::text IS NULL OR hotel=%(hotel)s)
                 AND CASE %(status)s WHEN 'online' THEN online
                       WHEN 'offline' THEN agent_registered AND NOT online
                       WHEN 'no_agent' THEN NOT agent_registered ELSE true END
                 AND (%(q)s='' OR active_user_match OR strpos(lower(concat_ws(' ',hostname,dns_name,hotel,
                      windows_user,array_to_string(windows_users,' '),yesdesk_id,metadata->'addresses',
                      array_to_string(ou_path,' '))),lower(%(q)s))>0)
               ORDER BY active_user_match DESC, CASE WHEN %(sort)s='heartbeat' THEN last_heartbeat END DESC NULLS LAST,
                        lower(hostname),device_id,ad_id LIMIT 101 OFFSET %(offset)s""",
            dict(full=full,support=bool(rds.level(managed_ad.session_permissions(user))),managed_rollout=managed_ad.rollout() != "off", username=user["username"], q=q, favorites=favorites, units=units,
                 depth=len(units), hotel=hotel, status=status, sort=sort, offset=offset),
        ).fetchall()
        paths = db.execute(
            "SELECT ou_path FROM ad_organizational_units UNION SELECT ou_path FROM ad_workstations ORDER BY ou_path",
        ).fetchall()
        hotels = db.execute(
            """SELECT DISTINCT hotel FROM ad_workstations WHERE hotel<>''
               UNION SELECT hotel FROM eligible_rds WHERE device_id IS NOT NULL ORDER BY hotel"""
        ).fetchall()
        sync = db.execute("SELECT attempted_at,successful_at,result,computer_count FROM ad_sync_status").fetchone()
        if not full:
            paths = []
            hotels = db.execute("SELECT DISTINCT hotel FROM eligible_rds WHERE device_id IS NOT NULL").fetchall()
            sync = None
        for row in rows:
            row["workstation_policy_eligible"] &= managed_ad.workstation_policy_ou(row["ou_path"])
        return {"rows": rows[:100], "has_next": len(rows) > 100,
                "ou_paths": [row["ou_path"] for row in paths],
                "hotels": [row["hotel"] for row in hotels], "sync": sync}

    @app.get("/v2/workspace/ad-tree")
    def workspace_ad_tree(catalog: Annotated[dict, Depends(workspace)]):
        catalog["hotels"] = list(dict.fromkeys(catalog["hotels"]))
        if path := os.environ.get("YESDESK_AD_TREE_FILE"):
            try:
                tree = json.loads(Path(path).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return catalog
            if not isinstance(tree, dict):
                return catalog
            for row in catalog["rows"]:
                entry = tree.get(str(row["ad_id"]))
                if not isinstance(entry, dict) or entry.get("ou_path") != row["ou_path"]:
                    continue
                nodes = entry.get("nodes")
                # The read-only export and the database snapshot refresh independently.
                if (isinstance(nodes, list) and nodes and isinstance(nodes[0], dict)
                        and nodes[0].get("label") == row["hotel"]):
                    row["ad_tree"] = nodes
        return catalog

    @app.put("/v2/catalog/{source}/{computer_id}/hotel")
    def assign_hotel(source: Literal["ad", "device"], computer_id: UUID, payload: HotelAssignment,
                     user: Annotated[dict, Depends(mutation_admin)]):
        raise HTTPException(410, "Hotels are assigned by Active Directory OU")

    def domain_host(host):
        return re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", host or "")

    @app.post("/v2/workspace/windows/deployment-plan")
    def windows_deployment_plan(db: Db, user: Annotated[dict, Depends(account)],
                                selection: WindowsDeploymentSelection,
                                provider: Literal["gpo", "ksc"]):
        if not has_ad_permission(user, "deployment"):
            raise HTTPException(403, "Deployment planning permission required")
        identifiers = list(dict.fromkeys(selection.computers))
        rows = db.execute(
            """SELECT a.object_id AS ad_id, lower(rtrim(a.dns_name,'.')) AS host,
                      d.id AS device_id, d.agent_hash IS NOT NULL AS registered, d.last_heartbeat,
                      d.agent_hash IS NOT NULL AND COALESCE(
                          d.last_heartbeat > clock_timestamp()-interval '2 minutes', false) AS online,
                      d.metadata->>'agent_version' AS agent_version,
                      m.metrics->>'client_version' AS client_version
               FROM ad_workstations a
               LEFT JOIN devices d ON d.enabled AND lower(rtrim(d.dns_name,'.'))=lower(rtrim(a.dns_name,'.'))
               LEFT JOIN windows_monitoring m ON m.device_id=d.id
               WHERE a.object_id=ANY(%s) AND (a.device_class IS NULL OR a.device_class='workstation') AND
                     (SELECT count(*) FROM ad_workstations b
                      WHERE lower(rtrim(b.dns_name,'.'))=lower(rtrim(a.dns_name,'.')))=1
               ORDER BY host""", (identifiers,),
        ).fetchall()
        if len(rows) != len(identifiers) or len({row["ad_id"] for row in rows}) != len(identifiers) or any(
            not domain_host(row["host"]) for row in rows
        ):
            raise HTTPException(409, "Domain computer missing or ambiguous")
        for row in rows:
            write_audit(db, user["username"], "windows_deployment_plan",
                        row["device_id"] or row["ad_id"], provider)
        return {"version": "4.5.0", "provider": provider, "targets": rows}

    @app.post("/v2/workspace/ad/{computer_id}/windows/{operation}")
    def authorize_windows(computer_id: UUID,
                          operation: Literal["events_system", "events_application", "events_security",
                                             "process_list", "process_stop", "service_list",
                                             "service_start", "service_stop", "service_restart",
                                             "service_mode", "terminal_powershell", "terminal_cmd",
                                             "deployment_status"],
                          db: Db, user: Annotated[dict, Depends(account)],
                          pid: Annotated[int | None, Query(ge=1, le=2147483647)] = None,
                          service: Annotated[str | None, Query(pattern=r"^[a-zA-Z0-9_.\- ]{1,128}$")] = None,
                          mode: Literal["Automatic", "Manual", "Disabled"] | None = None):
        service_change = operation.startswith("service_") and operation != "service_list"
        if ((operation == "process_stop") != (pid is not None)
                or service_change != (service is not None)
                or (operation == "service_mode") != (mode is not None)):
            raise HTTPException(422, "Invalid Windows operation parameters")
        service_names = {name.strip().lower() for name in
                         os.environ.get("YESDESK_WINDOWS_SERVICE_NAMES", "").split(",") if name.strip()}
        detail = f":pid={pid}" if pid is not None else ""
        if service is not None:
            detail = f":service={service}" + (f":mode={mode}" if mode else "")
        row = db.execute(
            """SELECT lower(rtrim(a.dns_name,'.')) AS host,
                      (SELECT (array_agg(d.id))[1] FROM devices d WHERE d.enabled
                       AND lower(rtrim(d.dns_name,'.'))=lower(rtrim(a.dns_name,'.'))
                       HAVING count(*)=1) AS device_id,
                      (SELECT i.sid FROM local_ad_identities i WHERE i.username=%s) AS sid
               FROM ad_workstations a WHERE a.object_id=%s
               AND (a.device_class IS NULL OR a.device_class='workstation')
               AND (SELECT count(*) FROM ad_workstations b
                    WHERE lower(rtrim(b.dns_name,'.'))=lower(rtrim(a.dns_name,'.')))=1""",
            (user["username"], computer_id),
        ).fetchone()
        target = (row["device_id"] or computer_id) if row else computer_id
        sid = row["sid"] if row else None

        permission = "deployment" if operation == "deployment_status" else "workstations"
        if (not sid or not has_ad_permission(user, permission)
                or (service_change and service.lower() not in service_names)
                or (operation.startswith("terminal_") and not has_ad_permission(user, "windows_terminal"))
                or (operation == "events_security" and not has_ad_permission(user, "windows_security"))):
            write_audit(db, user["username"], f"windows_{operation}", target, f"denied{detail}")
            db.commit()
            raise HTTPException(403, "Windows administration permission required")
        if not domain_host(row["host"]):
            raise HTTPException(404, "Domain computer unavailable")
        receipt = write_audit(db, user["username"], f"windows_{operation}", target,
                              f"authorized{detail}", receipt=pid is not None or service_change)
        result = {"host": row["host"], "sid": sid}
        if receipt is not None:
            result["receipt"] = receipt
        if operation == "service_list":
            result["services"] = sorted(service_names)
        if operation.startswith("terminal_"):
            result["login"] = user["login"]
        return result

    @app.post("/v2/workspace/windows/audit/{receipt}")
    def record_windows_result(receipt: int, result: Literal["completed", "unconfirmed"],
                              db: Db, user: Annotated[dict, Depends(account)]):
        if not has_ad_permission(user, "workstations"):
            raise HTTPException(403, "Windows administration permission required")
        if not 0 < receipt < 2**63:
            raise HTTPException(404, "Windows request unavailable")
        original = db.execute(
            """SELECT a.action,a.target,a.outcome FROM audit a JOIN local_ad_identities i
                 ON a.actor_sid=i.sid
               WHERE a.id=%s AND i.username=%s
                 AND a.recorded_at > clock_timestamp()-interval '10 minutes'
                 AND a.action IN ('windows_process_stop','windows_service_start','windows_service_stop',
                                  'windows_service_restart','windows_service_mode')
                 AND a.outcome LIKE 'authorized:%%'
               FOR UPDATE OF a""",
            (receipt, user["username"]),
        ).fetchone()
        if original is None:
            raise HTTPException(404, "Windows request unavailable")
        action = original["action"] + "_result"
        prefix = f"receipt={receipt}:"
        exists = db.execute(
            "SELECT 1 FROM audit WHERE target=%s AND action=%s AND starts_with(outcome,%s) LIMIT 1",
            (original["target"], action, prefix),
        ).fetchone()
        if exists is None:
            detail = original["outcome"].removeprefix("authorized:")
            write_audit(db, user["username"], action, original["target"], f"{prefix}{result}:{detail}")
        return {"recorded": True}

    @app.get("/v2/devices/{device_id}/monitoring")
    def monitoring(device_id: UUID, db: Db, user: Annotated[dict, Depends(account)],
                   programs: bool = False):
        host = rds.scope(db, device_id)
        if not host and rds.restricted(db,device_id):
            raise HTTPException(403,"Device outside support scope")
        if host and (not rds.level(managed_ad.session_permissions(user)) or
                     programs and not has_ad_permission(user,"servers")):
            raise HTTPException(403,"RDS monitoring denied")
        software_only = not host and user["role"] != "admin"
        if software_only and not (programs and has_ad_permission(user, "deployment")):
            raise HTTPException(403, "Monitoring permission required")
        row = db.execute(
            """SELECT d.metadata, d.last_heartbeat, m.received_at,
                      CASE WHEN %s THEN m.metrics ELSE m.metrics
                           - 'programs' - 'additional_programs' - 'additional_programs_truncated' - 'additional_programs_status'
                      END AS metrics,
                      COALESCE(d.agent_hash IS NOT NULL
                               AND d.last_heartbeat > now()-interval '2 minutes'
                               AND m.received_at > now()-interval '2 minutes', false) AS fresh
               FROM devices d LEFT JOIN windows_monitoring m ON m.device_id=d.id
               WHERE d.id=%s AND d.enabled""",
            (programs, device_id),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Device unavailable")
        if software_only:
            fields = {"programs", "programs_truncated", "additional_programs",
                      "additional_programs_truncated", "additional_programs_status",
                      "additional_programs_received_at", "software_received_at"}
            metrics = row["metrics"]
            row = {"received_at": row["received_at"],
                   "metrics": {k: v for k, v in metrics.items() if k in fields} if metrics else None}
        if programs and row["metrics"] and row["metrics"].get("programs"):
            agent_software.decorate_device_programs(db, row["metrics"]["programs"])
        if programs and row["metrics"] and row["metrics"].get("additional_programs"):
            entries = row["metrics"]["additional_programs"]
            identities = list({entry["user_sid"] for entry in entries if entry.get("user_sid")})
            names = db.execute(
                """SELECT DISTINCT ON (sid) sid,name FROM (
                     SELECT sid,display_name AS name,0 AS priority FROM ad_catalog_users WHERE sid=ANY(%s)
                     UNION ALL SELECT user_sid,username,1 FROM windows_sessions
                       WHERE device_id=%s AND user_sid=ANY(%s)
                   ) users ORDER BY sid,priority,name""", (identities, device_id, identities),
            ).fetchall()
            by_sid = {owner["sid"]: owner["name"] for owner in names if owner["name"]}
            for entry in entries:
                if entry.get("user_sid") in by_sid:
                    entry["owner_name"] = by_sid[entry["user_sid"]]
        write_audit(db, user["username"],
                    "read_device_programs" if programs else "read_device_monitoring", device_id, "allowed")
        return row

    @app.get("/v2/devices/{device_id}/audit")
    def device_audit(device_id: UUID, db: Db, user: Annotated[dict, Depends(scoped_auditor)],
                     offset: Annotated[int, Query(ge=0)] = 0,
                     limit: Annotated[int, Query(ge=1, le=101)] = 100,
                     since: AwareDatetime | None = None, until: AwareDatetime | None = None,
                     technical: bool | None = None,
                     category: Literal["connection", "files", "terminal", "software", "processes",
                                       "services", "sessions", "power", "policy", "other"] | None = None,
                     operator: Annotated[str, Query(max_length=128)] = "",
                     result: Literal["authorized", "started", "completed", "failed", "denied", "unconfirmed"] | None = None):
        if since and until and since >= until:
            raise HTTPException(422, "Invalid audit date range")
        return db.execute(
            """WITH entries AS (
                SELECT a.*, CASE
                  WHEN action LIKE 'session_grant_terminal-%%' THEN 'terminal'
                  WHEN action LIKE 'session_grant_file-%%' OR action LIKE 'windows_file_%%' THEN 'files'
                  WHEN action LIKE 'rds_%%' OR action LIKE 'session_grant_%%' THEN 'connection'
                  WHEN action LIKE 'windows_software_%%' OR action LIKE 'software_%%' THEN 'software'
                  WHEN action LIKE 'windows_process_%%' THEN 'processes'
                  WHEN action LIKE 'windows_service_%%' THEN 'services'
                  WHEN action LIKE 'windows_session_%%' THEN 'sessions'
                  WHEN action LIKE 'windows_power_%%' THEN 'power'
                  WHEN action IN ('windows_removal_recipe','windows_maintenance_policy') THEN 'policy'
                  ELSE 'other' END AS category,
                  CASE
                    WHEN split_part(outcome,':',1) IN ('authorized','allowed','consumed','issued') THEN 'authorized'
                    WHEN split_part(outcome,':',1) IN ('running','started','executed') THEN 'started'
                    WHEN split_part(outcome,':',1) IN ('completed','closed','approved','revoked') THEN 'completed'
                    WHEN outcome LIKE 'receipt=%%:completed:%%' THEN 'completed'
                    WHEN outcome LIKE 'receipt=%%:unconfirmed:%%' THEN 'unconfirmed'
                    WHEN split_part(outcome,':',1) IN ('failed','error') THEN 'failed'
                    WHEN split_part(outcome,':',1) IN ('scheduled','unconfirmed','expired') THEN 'unconfirmed'
                    WHEN split_part(outcome,':',1) IN ('denied','cancelled') THEN 'denied'
                    ELSE NULL END AS result,
                  action LIKE 'read_%%' OR action IN ('session_grant_status','session_grant_identity',
                    'session_grant_terminal-status', 'windows_software_candidates','windows_diagnostics',
                    'windows_process_list','windows_service_list','windows_file_list','software_inventory_refresh')
                    OR split_part(outcome,':',1) IN ('requested','queued','issued') AS technical
                FROM audit a WHERE a.target=%(target)s OR a.target IN (
                    SELECT ad_id::text FROM managed_rds_hosts WHERE device_id=%(device)s
                    UNION ALL SELECT id::text FROM corporate_session_grants WHERE device_id=%(device)s
                    UNION ALL SELECT id::text FROM windows_maintenance_policies WHERE device_id=%(device)s
                    UNION ALL SELECT id::text FROM windows_removal_recipes WHERE device_id=%(device)s
                )
            )
            SELECT actor,actor_display_name,action,target,outcome,recorded_at,category,result,technical
            FROM entries WHERE (%(technical)s::boolean IS DISTINCT FROM false OR NOT technical)
              AND (%(since)s::timestamptz IS NULL OR recorded_at >= %(since)s)
              AND (%(until)s::timestamptz IS NULL OR recorded_at < %(until)s)
              AND (%(category)s::text IS NULL OR category=%(category)s)
              AND (%(operator)s='' OR strpos(lower(concat_ws(' ',actor,actor_display_name)),lower(%(operator)s))>0)
              AND (%(result)s::text IS NULL OR result=%(result)s)
            ORDER BY recorded_at DESC,id DESC LIMIT %(limit)s OFFSET %(offset)s""",
            dict(target=str(device_id), device=device_id, technical=technical, since=since, until=until,
                 category=category, operator=operator, result=result, offset=offset, limit=limit),
        ).fetchall()

    @app.get("/v2/devices/{device_id}/history")
    def history(device_id: UUID, db: Db, user: Annotated[dict, Depends(scoped_user)],
                username: Annotated[str, Query(max_length=256)] = "",
                transport: Literal["console", "rdp", "unknown"] | None = None,
                since: AwareDatetime | None = None, until: AwareDatetime | None = None,
                offset: Annotated[int, Query(ge=0)] = 0):
        if since and until and since >= until:
            raise HTTPException(422, "Invalid history date range")
        write_audit(db, user["username"], "read_device_history", device_id, "allowed")
        return db.execute(
            """WITH live_sessions AS (
                 SELECT w.*, w.current AND COALESCE(d.windows_inventory_known,false)
                         AND (d.session_snapshot IS NULL OR w.last_seen=d.last_heartbeat)
                         AND d.agent_hash IS NOT NULL
                         AND COALESCE(d.last_heartbeat > now()-interval '2 minutes',false) AS live
                 FROM windows_sessions w JOIN devices d ON d.id=w.device_id
                 WHERE d.id=%(device)s AND d.enabled
               ), usage_events AS (
                 SELECT e.*,
                        lag(e.kind) OVER session_order AS previous_kind,
                        lead(e.observed_at) OVER session_order AS next_event_at
                 FROM windows_usage_events e JOIN devices d ON d.id=e.device_id
                 WHERE d.id=%(device)s AND d.enabled
                 WINDOW session_order AS (
                     PARTITION BY e.session_id,e.user_sid,e.logon_at
                     ORDER BY e.observed_at,e.received_at,e.event_id
                 )
               ), usage AS (
                 SELECT e.*, CASE WHEN e.kind IN ('rdp_connect','local_logon')
                                       OR (e.kind='unlock' AND e.previous_kind='lock')
                                  THEN e.observed_at END AS started_at
                 FROM usage_events e
               )
               SELECT * FROM (
                 SELECT w.user_sid AS employee_sid,w.username,COALESCE(u.display_name,w.username) AS display_name,
                        CASE WHEN w.ended_at IS NOT NULL OR w.absent_at IS NOT NULL THEN 'ended'
                             WHEN NOT w.live THEN 'unknown' ELSE w.state END AS kind,
                        w.transport,w.logon_at AS observed_at,w.last_seen AS received_at,
                        NULL::timestamptz AS started_at,w.ended_at,w.live AS current
                 FROM live_sessions w LEFT JOIN ad_catalog_users u ON u.sid=w.user_sid
                 UNION ALL
                 SELECT e.user_sid,e.username,COALESCE(u.display_name,e.username),e.kind,e.transport,
                        e.observed_at,e.received_at,e.started_at,
                        CASE WHEN e.started_at IS NOT NULL
                             THEN LEAST(e.next_event_at,w.ended_at) END,
                        e.started_at IS NOT NULL AND e.next_event_at IS NULL
                          AND COALESCE(w.live AND w.state='active' AND w.ended_at IS NULL,false)
                 FROM usage e LEFT JOIN ad_catalog_users u ON u.sid=e.user_sid
                 LEFT JOIN live_sessions w ON w.session_id=e.session_id AND w.user_sid=e.user_sid
                   AND w.logon_at=e.logon_at
                 UNION ALL
                 SELECT s.employee_sid,e.username,e.display_name,s.kind,s.transport,s.observed_at,s.received_at,
                        NULL,NULL,false
                 FROM session_events s JOIN employees e ON e.sid=s.employee_sid
                 JOIN devices d ON d.id=s.device_id
                 WHERE d.id=%(device)s AND d.enabled
               ) history
               WHERE (%(username)s = '' OR strpos(lower(username), lower(%(username)s)) > 0
                      OR strpos(lower(display_name), lower(%(username)s)) > 0)
                 AND (%(transport)s::text IS NULL OR transport=%(transport)s)
                 AND (%(since)s::timestamptz IS NULL OR
                      COALESCE(ended_at, CASE WHEN current THEN now() END, observed_at) >= %(since)s)
                 AND (%(until)s::timestamptz IS NULL OR observed_at < %(until)s)
               ORDER BY observed_at DESC,received_at DESC,employee_sid LIMIT 100 OFFSET %(offset)s""",
            {"device": device_id, "username": username, "transport": transport,
             "since": since, "until": until, "offset": offset},
        ).fetchall()

    @app.put("/v2/devices/{device_id}/preferences")
    def preferences(device_id: UUID, payload: Preference, db: Db, user: Annotated[dict, Depends(account)]):
        if not (has_ad_permission(user,"servers") and rds.scope(db,device_id)):
            admin(user)
        row = db.execute(
            """INSERT INTO local_device_preferences
               SELECT %s,id,%s,%s FROM devices WHERE id=%s AND enabled AND agent_hash IS NOT NULL
               ON CONFLICT (username,device_id) DO UPDATE SET favorite=excluded.favorite,
                 group_name=excluded.group_name RETURNING device_id""",
            (user["username"], payload.favorite, payload.group_name, device_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Device unavailable")
        return row

    def connection_policy(db, user, device_id, session_hash):
        if rds.restricted(db,device_id):
            return {"attended":False,"unattended":False}
        managed = managed_ad.rollout() != "off"
        row = db.execute(
            """SELECT (g.username IS NOT NULL AND COALESCE(p.attended,true)) AS attended,
                      (%(unattended)s AND g.username IS NOT NULL
                       AND COALESCE(p.unattended_until > clock_timestamp(),false)
                       AND EXISTS (
                         SELECT 1 FROM local_ad_mfa_sessions s JOIN local_ad_identities m ON m.sid=s.sid
                         WHERE s.token_hash=%(session)s AND m.username=%(username)s
                       )) AS unattended,d.agent_hash
               FROM devices d LEFT JOIN local_device_grants g ON g.device_id=d.id AND g.username=%(username)s
               LEFT JOIN corporate_access_policy p ON p.device_id=d.id
               WHERE d.id=%(device)s AND d.enabled AND d.windows_enrollment
                 AND d.agent_hash IS NOT NULL AND d.last_heartbeat > now()-interval '2 minutes'""",
            {"username": user["username"], "device": device_id,
             "unattended": unattended and not managed, "session": session_hash},
        ).fetchone()
        if not row:
            return {"attended": False, "unattended": False}
        if managed:
            row["unattended"] = (unattended and user.get("managed_ad", False) and
                                 managed_ad.device_lease(db, device_id, row["agent_hash"]))
        return {"attended": row["attended"], "unattended": row["unattended"]}

    @app.get("/v2/devices/{device_id}/connection-options")
    def options(device_id: UUID, db: Db, cred: Cred, user: Annotated[dict, Depends(admin)]):
        policy = connection_policy(db, user, device_id, local_session_hash(cred.credentials))
        launch = launch_identity(db, device_id) if any(policy.values()) else None
        return {
            "attended": {"eligible": policy["attended"], "available": bool(launch and policy["attended"])},
            "unattended": {"eligible": policy["unattended"], "available": bool(launch and policy["unattended"])},
            **({"launch": launch} if launch else {"reason": "endpoint_verification_unavailable"}),
        }

    @app.put("/v2/devices/{device_id}/corporate-policy")
    def configure_policy(device_id: UUID, payload: CorporatePolicy, db: Db,
                         user: Annotated[dict, Depends(mutation_admin)]):
        if rds.restricted(db,device_id):
            raise HTTPException(403,"Workstation policy unavailable")
        device = db.execute(
            "SELECT 1 FROM devices WHERE id=%s AND enabled AND windows_enrollment "
            "AND agent_hash IS NOT NULL FOR UPDATE",
            (device_id,),
        ).fetchone()
        if not device:
            write_audit(db, user["username"], "set_corporate_policy", device_id, "unmanaged_denied")
            db.commit()
            raise HTTPException(403, "Managed device required")
        expiry = payload.unattended_until
        if expiry is not None and (
            not unattended or expiry.utcoffset() is None
            or not datetime.now(timezone.utc) < expiry <= datetime.now(timezone.utc) + timedelta(days=30)
        ):
            raise HTTPException(422, "Unattended policy requires a future expiry within 30 days")
        db.execute(
            """INSERT INTO corporate_access_policy (device_id,attended,unattended_until) VALUES (%s,%s,%s)
               ON CONFLICT(device_id) DO UPDATE SET attended=excluded.attended,
                   unattended_until=excluded.unattended_until,updated_at=clock_timestamp()""",
            (device_id, payload.attended, expiry),
        )
        write_audit(db, user["username"], "set_corporate_policy", device_id,
                    f"attended:{payload.attended},unattended_until:{expiry}")
        return {"policy_stored": True, "endpoint_ready": False}

    LaunchCredentials = Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))]

    @app.post("/v2/devices/{device_id}/connection", responses={501: {"description": "Endpoint integration unavailable"}})
    def connect(device_id: UUID, db: Db, cred: LaunchCredentials,
                mode: Literal["consent", "unattended"] = "consent"):
        try:
            if cred is None:
                raise HTTPException(401, "Invalid session")
            user = current_local(db, cred.credentials)
        except HTTPException:
            write_audit(db, "unverified", f"connection_{mode}", device_id, "operator_session_denied")
            db.commit()
            raise
        if user["role"] != "admin":
            write_audit(db, user["username"], f"connection_{mode}", device_id, "role_denied")
            db.commit()
            raise HTTPException(403, "Administrator required")
        policy = connection_policy(db, user, device_id, local_session_hash(cred.credentials))
        if mode == "unattended" and policy["unattended"]:
            launch = launch_identity(db, device_id)
            if launch:
                sessions = db.execute(
                    """SELECT w.session_id, w.username, w.transport, w.state,
                              (extract(epoch FROM w.logon_at) * 1000000)::bigint AS logon_us
                       FROM windows_sessions w JOIN devices d ON d.id=w.device_id
                       WHERE w.device_id=%s AND w.current
                         AND d.windows_inventory_known IS TRUE
                         AND d.last_heartbeat > clock_timestamp()-interval '2 minutes'
                         AND w.last_seen > clock_timestamp()-interval '2 minutes'
                         AND w.transport IN ('console','rdp')
                         AND w.state IN ('active','locked')
                       ORDER BY (w.transport = 'console') DESC, w.session_id, w.logon_at DESC""",
                    (device_id,),
                ).fetchall()
                launch["windows_sessions"] = sessions
                write_audit(db, user["username"], "connection_unattended", device_id, "launch_allowed")
                db.commit()
                return JSONResponse(launch)
        eligible = policy["attended"] if mode == "consent" else policy["unattended"]
        write_audit(db, user["username"], f"connection_{mode}", device_id,
                    "endpoint_integration_required" if eligible else "denied")
        db.commit()
        if not eligible or mode == "unattended":
            raise HTTPException(403, "Device connection denied")
        raise HTTPException(501, "Endpoint enforcement is not configured")


def cli():
    import argparse
    import re

    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["bootstrap", "reset-mfa", "reset-ad-mfa", "grant-device", "revoke-device"])
    parser.add_argument("username")
    parser.add_argument("--device-id", type=UUID)
    args = parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.error("An interactive private terminal is required")
    if not re.fullmatch(USERNAME, args.username):
        parser.error("Invalid username")
    if managed_ad.ad_only() and args.operation in ("bootstrap", "reset-mfa"):
        parser.error("Local password authentication is disabled")
    if args.operation == "reset-ad-mfa":
        with psycopg.connect(database_url(), row_factory=dict_row) as db:
            db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
            matches = db.execute(
                """SELECT i.username,i.sid FROM local_ad_identities i
                   JOIN managed_ad_accounts m USING(username) JOIN local_accounts a USING(username)
                   WHERE i.login=%s AND a.enabled""", (args.username,),
            ).fetchall()
            if len(matches) != 1 or not managed_ad.operator_roles(matches[0]["sid"]):
                parser.error("An unambiguous enabled operator in Active Directory is required")
            username = matches[0]["username"]
            db.execute("UPDATE local_accounts SET totp_secret=NULL,totp_step=-1,"
                       "mfa_reset_requested_at=clock_timestamp() WHERE username=%s", (username,))
            db.execute("DELETE FROM local_sessions WHERE username=%s", (username,))
            write_audit(db, "server-cli", args.operation, args.username, "allowed")
        return
    if args.operation in ("grant-device", "revoke-device"):
        if not args.device_id:
            parser.error("--device-id is required")
        with psycopg.connect(database_url(), row_factory=dict_row) as db:
            db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
            if args.operation == "grant-device":
                operator = db.execute(
                    """SELECT a.role, i.sid, m.username IS NOT NULL AS managed
                       FROM local_accounts a LEFT JOIN local_ad_identities i USING(username)
                       LEFT JOIN managed_ad_accounts m USING(username)
                       WHERE a.username=%s AND a.enabled FOR SHARE OF a""", (args.username,),
                ).fetchone()
                if not operator:
                    parser.error("Enabled operator and registered device required")
                if operator["managed"]:
                    if "workstations" not in managed_ad.operator_roles(operator["sid"]):
                        parser.error("Workstation administration permission required")
                elif managed_ad.ad_only() or operator["role"] not in ("admin", "support"):
                    parser.error("Enabled operator and registered device required")
                row = db.execute(
                    """INSERT INTO local_device_grants
                       SELECT a.username,d.id FROM local_accounts a CROSS JOIN devices d
                       WHERE a.username=%s AND a.enabled
                         AND d.id=%s AND d.enabled
                       ON CONFLICT (username,device_id) DO UPDATE SET device_id=excluded.device_id
                       RETURNING device_id""", (args.username, args.device_id),
                ).fetchone()
                if not row:
                    parser.error("Enabled operator and registered device required")
            else:
                db.execute("DELETE FROM local_device_grants WHERE username=%s AND device_id=%s",
                           (args.username, args.device_id))
            write_audit(db, "server-cli", args.operation, args.device_id, f"account:{args.username}")
        return
    password = getpass("New password: ")
    if password != getpass("Repeat password: "):
        parser.error("Passwords differ")
    encoded = hash_password(password)
    secret = secrets.token_bytes(20)
    encrypted = key().encrypt(secret)
    with psycopg.connect(database_url()) as db:
        db.execute("SELECT pg_advisory_xact_lock(%s)", (SESSION_LOCK,))
        if args.operation == "bootstrap":
            if db.execute("SELECT 1 FROM local_accounts WHERE role='admin'").fetchone():
                parser.error("Administrator already provisioned")
            db.execute("INSERT INTO local_accounts(username,display_name,role,password_hash,totp_secret) "
                       "VALUES (%s,%s,'admin',%s,%s)",
                       (args.username, args.username, encoded, encrypted))
        else:
            updated = db.execute(
                "UPDATE local_accounts SET password_hash=%s,totp_secret=%s,totp_step=-1,mfa_reset_requested_at=NULL "
                "WHERE username=%s AND enabled AND role IN ('admin','support') RETURNING username",
                (encoded, encrypted, args.username),
            ).fetchone()
            if not updated:
                parser.error("Enabled privileged account required")
            db.execute("DELETE FROM local_sessions WHERE username=%s", (args.username,))
        write_audit(db, "server-cli", args.operation, args.username, "allowed")
    print(f"Authenticator setup key for {args.username} (30 s, 6 digits, SHA-1):")
    print(base64.b32encode(secret).decode())


if __name__ == "__main__":
    cli()
