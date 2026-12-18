"""Explicit, revocable RDS scope. Never grants a workstation lease."""

import re
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, Field

from managed_ad import session_permissions


def verify(db, payload, ad_id, workstation):
    if workstation or not payload.fqdn.endswith(".mcm.ru"):
        return False
    host = db.execute("SELECT * FROM eligible_rds WHERE ad_id=%s FOR UPDATE", (ad_id,)).fetchone()
    if not host:
        return False
    ok = (
        payload.rds_host
        and host["fqdn"] == payload.fqdn
        and host["computer_sid"] == payload.computer_sid
        and host["device_id"] in (None, payload.machine_guid)
        and host["endpoint_key"] in (None, payload.endpoint_key)
        and host["agent_hash"] in (None, payload.token_hash)
    )
    if ok:
        key = bytes.fromhex(payload.endpoint_key)
        ok = not db.execute(
            """SELECT 1 FROM corporate_transport_keys WHERE
                 (device_id=%s AND public_key<>%s) OR (device_id<>%s AND public_key=%s)
                 UNION ALL SELECT 1 FROM managed_device_leases WHERE device_id<>%s AND public_key=%s
                 UNION ALL SELECT 1 FROM managed_rds_hosts WHERE ad_id<>%s AND endpoint_key=%s""",
            (
                payload.machine_guid,
                key,
                payload.machine_guid,
                key,
                payload.machine_guid,
                key,
                ad_id,
                payload.endpoint_key,
            ),
        ).fetchone()
    if not ok:
        if not host["verification_failed"]:
            db.execute(
                """INSERT INTO audit(actor,action,target,outcome)
                       VALUES (%s,'rds_identity',%s,'denied')""",
                (payload.fqdn, str(ad_id)),
            )
        db.execute(
            "UPDATE managed_rds_hosts SET verification_failed=true,verified_until=NULL WHERE ad_id=%s",
            (ad_id,),
        )
        return False
    if not host["verified_until"] or host["verification_failed"]:
        db.execute(
            """INSERT INTO audit(actor,action,target,outcome)
                   VALUES (%s,'rds_identity',%s,'allowed')""",
            (payload.fqdn, str(ad_id)),
        )
    db.execute(
        """UPDATE managed_rds_hosts SET verification_failed=false,device_id=%s,agent_hash=%s,
                  endpoint_key=%s,verified_until=clock_timestamp()+interval '2 minutes' WHERE ad_id=%s""",
        (payload.machine_guid, payload.token_hash, payload.endpoint_key, ad_id),
    )
    return True


def restricted(db, device):
    # Expiry or revocation must not turn a server into a workstation.
    return (
        db.execute(
            """SELECT 1 FROM devices d WHERE d.id=%s AND (
          EXISTS (SELECT FROM managed_rds_hosts WHERE device_id=d.id OR computer_sid=d.computer_sid)
          OR EXISTS (SELECT FROM ad_workstations a WHERE a.dns_name=d.dns_name
                     AND a.device_class<>'workstation'))""",
            (device,),
        ).fetchone()
        is not None
    )


def scope(db, device):
    return db.execute("SELECT * FROM live_rds WHERE device_id=%s", (device,)).fetchone()


def level(roles):
    return "admin" if "servers" in roles else "support" if "workstations" in roles else None


def permitted(roles, op, args):
    if args.get("maintenance") or not level(roles):
        return False
    if op == "session_notify" or (op == "diagnostics" and args.get("category") == "sessions"):
        return True
    return level(roles) == "admin" and op in {
        "process_list",
        "process_stop",
        "process_restart",
        "process_priority",
        "service_list",
        "service_start",
        "service_stop",
        "service_restart",
        "service_mode",
        "service_pause",
        "service_continue",
        "session_disconnect",
        "session_logoff",
        "power_restart",
        "power_shutdown",
        "events_system",
        "events_application",
        "events_security",
        "diagnostics",
        "network_ping",
        "network_dns",
    }


class Approval(BaseModel):
    hotel: str = Field(min_length=1, max_length=128)
    display_name: str = Field(default="", max_length=128)


class Intent(BaseModel):
    target: str = Field(pattern=r"^[a-f0-9]{64}$")
    mode: Literal["view", "control"]


def install(app, Db, Cred, account, audit):
    from local_auth import local_session_hash

    def support(user: Annotated[dict, Depends(account)]):
        if not level(session_permissions(user)):
            raise HTTPException(403, "RDS access denied")
        return user

    def manager(user: Annotated[dict, Depends(support)]):
        if "servers" not in session_permissions(user):
            raise HTTPException(403, "Server administrator required")
        return user

    Manager = Annotated[dict, Depends(manager)]
    Support = Annotated[dict, Depends(support)]

    @app.get("/v2/rds")
    def hosts(db: Db, user: Manager, q: Annotated[str, Query(max_length=128)] = ""):
        rows = db.execute(
            """SELECT coalesce(a.object_id,r.ad_id) ad_id,a.hostname,coalesce(a.dns_name,r.fqdn) fqdn,
          a.operating_system,a.ou_path,r.display_name,coalesce(r.hotel,a.hotel) hotel,
          r.ad_id IS NOT NULL AND r.revoked_at IS NULL approved,
          d.agent_hash IS NOT NULL agent_registered, (d.yesdesk_id IS NOT NULL AND r.endpoint_key IS NOT NULL) client_registered,
          CASE WHEN r.revoked_at IS NOT NULL THEN 'revoked' WHEN r.ad_id IS NULL THEN 'candidate'
               WHEN e.ad_id IS NULL OR r.verification_failed THEN 'failed'
               WHEN d.id IS NULL THEN 'install' WHEN r.device_id IS NULL THEN 'verify'
               WHEN l.device_id IS NOT NULL AND d.last_heartbeat>now()-interval '2 minutes' THEN 'online'
               ELSE 'offline' END status
          FROM ad_workstations a FULL JOIN managed_rds_hosts r ON a.object_id=r.ad_id
          LEFT JOIN eligible_rds e ON e.ad_id=r.ad_id LEFT JOIN live_rds l ON l.ad_id=r.ad_id
          LEFT JOIN devices d ON d.dns_name=a.dns_name AND d.computer_sid=a.computer_sid AND d.enabled
          WHERE (r.ad_id IS NOT NULL OR (%(q)s<>'' AND a.device_class='server' AND a.account_enabled
            AND a.computer_sid IS NOT NULL)) AND strpos(lower(concat_ws(' ',a.hostname,a.dns_name,r.fqdn,
            r.display_name)),lower(%(q)s))>0 ORDER BY approved DESC,a.hostname LIMIT 200""",
            {"q": q.strip()},
        ).fetchall()
        return dict(
            rows=rows,
            hotels=[
                x["hotel"]
                for x in db.execute(
                    "SELECT DISTINCT hotel FROM ad_workstations WHERE hotel<>'' ORDER BY hotel"
                )
            ],
        )

    @app.put("/v2/rds/{ad_id}")
    def approve(ad_id: UUID, body: Approval, db: Db, user: Manager):
        row = db.execute(
            """SELECT * FROM ad_workstations WHERE object_id=%s AND account_enabled
            AND computer_sid IS NOT NULL AND device_class='server' AND EXISTS
            (SELECT 1 FROM ad_workstations WHERE hotel=%s AND hotel<>'') FOR SHARE""",
            (ad_id, body.hotel),
        ).fetchone()
        if not row or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}\.mcm\.ru", row["dns_name"]):
            raise HTTPException(409, "Ineligible host or hotel")
        conflict = db.execute(
            """SELECT 1 FROM managed_rds_hosts WHERE ad_id<>%s AND
             (computer_sid=%s OR fqdn=%s)""",
            (ad_id, row["computer_sid"], row["dns_name"]),
        ).fetchone()
        if (
            conflict
            or not db.execute(
                """INSERT INTO managed_rds_hosts AS h
            (ad_id,computer_sid,fqdn,hotel,display_name,added_by) VALUES (%s,%s,%s,%s,%s,%s)
            ON CONFLICT(ad_id) DO UPDATE SET hotel=excluded.hotel,display_name=excluded.display_name,
            added_by=CASE WHEN h.revoked_at IS NULL THEN h.added_by ELSE excluded.added_by END,
            added_at=CASE WHEN h.revoked_at IS NULL THEN h.added_at ELSE now() END,revoked_at=NULL,revoked_by=NULL
            WHERE h.computer_sid=excluded.computer_sid AND h.fqdn=excluded.fqdn RETURNING ad_id""",
                (
                    ad_id,
                    row["computer_sid"],
                    row["dns_name"],
                    body.hotel,
                    body.display_name.strip(),
                    user["username"],
                ),
            ).fetchone()
        ):
            raise HTTPException(409, "Host identity changed")
        audit(db, user["username"], "rds_approval", ad_id, "approved:" + body.hotel)
        return {"approved": True}

    @app.delete("/v2/rds/{ad_id}")
    def revoke(ad_id: UUID, db: Db, user: Manager):
        if not db.execute(
            """UPDATE managed_rds_hosts SET revoked_by=%s,revoked_at=now(),verified_until=NULL
            WHERE ad_id=%s AND revoked_at IS NULL RETURNING ad_id""",
            (user["username"], ad_id),
        ).fetchone():
            raise HTTPException(404, "RDS not found")
        audit(db, user["username"], "rds_approval", ad_id, "revoked")
        return {"approved": False}

    def require(db, device):
        host = scope(db, device)
        if not host:
            raise HTTPException(409, "RDS verification expired")
        return host

    @app.get("/v2/rds/{device}/sessions")
    def sessions(device: UUID, db: Db, user: Support):
        require(db, device)
        meta = db.execute(
            "SELECT session_snapshot,sessions_at FROM devices WHERE id=%s", (device,)
        ).fetchone()
        rows = db.execute(
            """SELECT w.session_id,w.username,u.display_name,w.transport,w.state,w.logon_at,
            w.last_input_at,w.session_target,w.last_seen=d.last_heartbeat AND d.windows_inventory_known fresh
            FROM windows_sessions w JOIN devices d ON d.id=w.device_id LEFT JOIN ad_catalog_users u ON u.sid=w.user_sid
            WHERE w.device_id=%s AND w.current AND w.ended_at IS NULL ORDER BY w.session_id""",
            (device,),
        ).fetchall()
        audit(db, user["username"], "read_rds_sessions", device, "allowed")
        return dict(**meta, rows=rows)

    @app.post("/v2/rds/{device}/shadow")
    def request(device: UUID, body: Intent, db: Db, user: Support):
        require(db, device)
        if not db.execute(
            """SELECT 1 FROM windows_sessions w JOIN devices d ON d.id=w.device_id
               WHERE w.device_id=%s AND w.current AND w.last_seen=d.last_heartbeat AND d.windows_inventory_known
               AND w.session_target=%s AND w.transport='rdp' AND w.state='active' AND w.ended_at IS NULL""",
            (device, body.target),
        ).fetchone():
            audit(db, user["username"], "rds_shadow_" + body.mode, device, "denied:stale")
            db.commit()
            raise HTTPException(409, "Choose a current session")
        rid = uuid4()
        db.execute(
            """INSERT INTO rds_shadow_requests(id,device_id,actor,target,mode)
            VALUES (%s,%s,%s,%s,%s)""",
            (rid, device, user["username"], body.target, body.mode),
        )
        audit(db, user["username"], "rds_shadow_" + body.mode, device, f"requested:{rid}:{body.target}")
        return {"id": rid}

    @app.post("/v2/rds/{device}/shadow/{rid}/authorize")
    def authorize(device: UUID, rid: UUID, job: UUID, db: Db, cred: Cred, user: Support):
        host = require(db, device)
        row = db.execute(
            """SELECT r.*,w.username,w.session_id,w.user_sid,w.logon_at,j.result
            FROM rds_shadow_requests r JOIN windows_sessions w ON w.device_id=r.device_id AND w.session_target=r.target
            JOIN devices d ON d.id=w.device_id JOIN native_windows_jobs j ON j.device_id=d.id AND j.agent_hash=d.agent_hash
            WHERE r.id=%s AND r.device_id=%s AND r.actor=%s AND r.stage='requested'
              AND r.requested_at>clock_timestamp()-interval '45 seconds'
              AND w.current AND w.ended_at IS NULL AND w.state='active' AND w.transport='rdp'
              AND d.windows_inventory_known AND w.last_seen=d.last_heartbeat
              AND j.id=%s AND j.operation='diagnostics' AND j.arguments->>'category'='sessions'
              AND j.username=r.actor AND j.session_hash=%s AND j.state='completed'
              AND j.created_at>=r.requested_at AND j.created_at>clock_timestamp()-interval '12 seconds'
              AND NOT EXISTS (SELECT FROM rds_shadow_requests WHERE job_id=j.id) FOR UPDATE OF r,j""",
            (rid, device, user["username"], job, local_session_hash(cred.credentials)),
        ).fetchone()
        if not row or not any(
            isinstance(x, dict)
            and x.get("target") == row["target"]
            and isinstance(x.get("values"), dict)
            and x["values"].get("session_id") == row["session_id"]
            and x["values"].get("state") == "active"
            and x["values"].get("transport") == "rdp"
            for x in (row["result"] or {}).get("rows", [])
        ):
            audit(db, user["username"], "rds_shadow", device, f"denied:{rid}")
            db.commit()
            raise HTTPException(409, "Session changed or expired")
        db.execute("UPDATE rds_shadow_requests SET stage='authorized',job_id=%s WHERE id=%s", (job, rid))
        audit(
            db,
            user["username"],
            "rds_shadow_" + row["mode"],
            device,
            f"authorized:{rid}:session={row['session_id']}:{row['user_sid']}:{row['logon_at'].isoformat()}",
        )
        return dict(fqdn=host["fqdn"], session=row["session_id"], mode=row["mode"])

    @app.post("/v2/rds/{device}/shadow/{rid}/{stage}")
    def report(device: UUID, rid: UUID, stage: Literal["started", "exited", "failed"], db: Db, user: Support):
        if not db.execute(
            """UPDATE rds_shadow_requests SET stage=%s WHERE id=%s AND device_id=%s
               AND actor=%s AND stage=%s RETURNING id""",
            (stage, rid, device, user["username"], "started" if stage == "exited" else "authorized"),
        ).fetchone():
            raise HTTPException(409, "Invalid launch state")
        audit(
            db,
            user["username"],
            "rds_shadow_client",
            device,
            ("unconfirmed:exited" if stage == "exited" else stage) + ":" + str(rid),
        )
        return {"recorded": True}
