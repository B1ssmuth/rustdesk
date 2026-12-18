import os
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import psycopg
from fastapi.testclient import TestClient
from psycopg.rows import dict_row
import base64
import json

import rds
from ad_sync import classify, dn_parts, normalized
from app import create_app
from local_auth import token_hash
from migrate import migrate
from native_windows import allowed
from settings import database_url


class RdsTests(unittest.TestCase):
    def test_classification(self):
        for name, flags, ou, expected in [
            ("Windows 10 Pro", 4096, "Workstations", "workstation"),
            ("Windows 11 Enterprise", 4096, "Workstations", "workstation"),
            ("Windows 11", 4098, "Workstations", "excluded"),
            ("Windows 11", 4096, "Servers", "excluded"),
            ("Windows Server 2016 Standard", 4096, "Servers", "server"),
            ("Windows Server 2019 Standard", 4096, "Hypervisors", "excluded"),
            ("Windows Server 2019 Standard", 8192, "Domain Controllers", "excluded"),
        ]:
            self.assertEqual(
                classify(
                    dict(operatingSystem=[name.encode()], userAccountControl=[flags]),
                    normalized(dn_parts(f"OU={ou},DC=mcm,DC=ru")),
                )[2],
                expected,
            )
        self.assertEqual(classify({}, ())[2], "unknown")

    def test_all_roles(self):
        for i in range(8):
            roles = {r for j, r in enumerate(("workstations", "deployment", "servers")) if i & (1 << j)}
            for op in ("session_notify", "diagnostics"):
                self.assertEqual(allowed(roles, op, {"category": "sessions"}, True), bool(i & 5))
            for op in ("service_start", "process_stop", "session_logoff", "session_disconnect"):
                self.assertEqual(allowed(roles, op, {}, True), bool(i & 4))
            for op in ("software_install", "software_remove", "file_list", "file_transfer", "session_lock"):
                self.assertFalse(allowed(roles, op, {}, True))

    @unittest.skipUnless(os.getenv("YESDESK_INTEGRATION") == "1", "Disposable PostgreSQL only")
    def test_scope_and_sessions(self):
        self.assertEqual(
            psycopg.conninfo.conninfo_to_dict(database_url())["dbname"], "yesdesk_enterprise_test"
        )
        migrate()
        host, device, other = uuid4(), uuid4(), uuid4()
        sid = "S-1-5-21-1-2-3-501"
        token = "T" * 43
        agent = {"Authorization": "Bearer " + token}
        auth = {"Authorization": "Bearer operator"}
        operator = dict(
            role="user", username="test-rds", permissions=["servers"], managed_ad=True, ad_mfa=True
        )
        base = f"/v2/rds/{device}"
        with (
            patch("local_auth.current_local", return_value=operator),
            psycopg.connect(database_url(), row_factory=dict_row, autocommit=True) as db,
        ):
            client = TestClient(create_app(None, None, None, {}, enrolled_agents=True))
            client.headers.update(auth)
            db.execute("TRUNCATE devices,ad_workstations,managed_rds_hosts CASCADE")
            for oid, name, kind, account in [
                (host, "rds", "server", sid),
                (other, "pc", "workstation", sid + "0"),
                (uuid4(), "other", "server", sid + "1"),
            ]:
                db.execute(
                    """INSERT INTO ad_workstations(object_id,hostname,dns_name,ou_path,hotel,computer_sid,
                     account_enabled,device_class) VALUES(%s,%s,%s,'{Office}','Office',%s,true,%s)""",
                    (oid, name, name + ".mcm.ru", account, kind),
                )
            self.assertEqual(len(client.get("/v2/rds?q=rds").json()["rows"]), 1)
            self.assertEqual(client.put(f"/v2/rds/{host}", json={"hotel": "Office"}).status_code, 200)
            self.assertFalse(client.get("/v2/workspace?rds_only=true").json()["rows"])
            for index, (machine, name) in enumerate([(device, "rds"), (other, "pc")]):
                db.execute(
                    """INSERT INTO devices(id,computer_sid,hostname,dns_name,yesdesk_id,agent_hash,
                         windows_enrollment) VALUES (%s,%s,%s,%s,%s,%s,true)""",
                    (
                        machine,
                        sid + ("0" if index else ""),
                        name,
                        name + ".mcm.ru",
                        str(123456 + index),
                        token_hash(token if not index else "P" * 43),
                    ),
                )
            msg = SimpleNamespace(
                rds_host=False,
                computer_sid=sid,
                machine_guid=device,
                fqdn="rds.mcm.ru",
                endpoint_key="a" * 64,
                token_hash=token_hash(token),
            )
            self.assertFalse(rds.verify(db, msg, host, False))
            msg.rds_host = True
            self.assertTrue(rds.verify(db, msg, host, False))
            msg.endpoint_key = "f" * 64
            self.assertFalse(rds.verify(db, msg, host, False))
            self.assertIsNone(rds.scope(db, device))
            msg.endpoint_key = "a" * 64
            self.assertTrue(rds.verify(db, msg, host, False))
            now = datetime.now(timezone.utc).isoformat()
            sessions = [
                dict(
                    session_id=n,
                    sid=sid + str(n),
                    username=f"LAB\\staff{n}",
                    logon_at=now,
                    transport="rdp",
                    state="disconnected" if n == 28 else "active",
                    last_input_at=now,
                    session_target=f"{n:064x}",
                )
                for n in range(1, 129)
            ]

            def post(rows, partial=False, pc=False):
                response = client.post(
                    "/v2/agents/inventory",
                    headers=agent if not pc else {"Authorization": "Bearer " + "P" * 43},
                    json=dict(
                        machine_guid=str(other if pc else device),
                        hostname="test",
                        os="Windows",
                        domain="LAB",
                        model="test",
                        cpu="x",
                        ram_bytes=1024,
                        disks=[],
                        sessions=rows,
                        partial=partial,
                    ),
                )
                self.assertEqual(response.status_code, 200, response.text)

            for total in (50, 128):
                post(sessions[:total])
                self.assertEqual(len(client.get(base + "/sessions").json()["rows"]), total)
            post([sessions[27]], pc=True)
            self.assertEqual(len(client.get("/v2/workspace?rds_only=true&q=staff28").json()["rows"]), 1)
            operator.update(role="admin", permissions=["workstations"])
            self.assertEqual(len(client.get("/v2/workspace?q=staff28").json()["rows"]), 2)
            self.assertEqual(client.get("/v2/rds").status_code, 403)
            operator["permissions"] = ["deployment"]
            self.assertEqual(client.get(base + "/sessions").status_code, 403)
            operator["permissions"] = ["deployment", "workstations", "servers"]
            self.assertEqual(
                client.post(
                    f"/v2/devices/{device}/native-windows/jobs",
                    json={"operation": "software_candidates", "arguments": {}, "confirmed": False},
                ).status_code,
                403,
            )
            post(sessions[:1], True)
            result = client.get(base + "/sessions").json()
            self.assertEqual(len(result["rows"]), 128)
            self.assertEqual(sum(r["fresh"] for r in result["rows"]), 1)
            target = sessions[0]["session_target"]
            rid = client.post(base + "/shadow", json={"mode": "view", "target": target}).json()["id"]
            db.execute(
                "INSERT INTO local_accounts(username,display_name,role,password_hash) VALUES ('test-rds','RDS','user','fixture')"
            )
            db.execute(
                "INSERT INTO local_ad_identities(username,sid,login) VALUES ('test-rds',%s,'rds-test')",
                (sid,),
            )
            db.execute("INSERT INTO managed_ad_accounts VALUES ('test-rds')")
            db.execute(
                "INSERT INTO local_sessions VALUES (%s,'test-rds',now()+interval '60 seconds')",
                (token_hash("operator"),),
            )
            db.execute("INSERT INTO local_ad_mfa_sessions VALUES (%s,%s)", (token_hash("operator"), sid))
            db.execute("""UPDATE devices SET metadata=metadata || '{"agent_version":"4.5.8"}'::jsonb""")
            queue = f"/v2/devices/{device}/native-windows/jobs"
            poll = f"/v2/agents/{device}/native-windows/"
            native = {**agent, "X-Yesdesk-Native-Protocol": "2"}
            client.post(poll + "poll", headers=native, json={"nonce": "a" * 48}).raise_for_status()
            operator.update(permissions=["workstations"])
            result = client.post(
                queue, json=dict(operation="diagnostics", arguments={"category": "sessions"}, confirmed=False)
            )
            self.assertEqual(result.status_code, 201, result.text)
            job = result.json()["id"]
            with patch("managed_ad.operator_roles", return_value={"workstations"}):
                signed = client.post(poll + "poll", headers=native, json={"nonce": "b" * 48}).json()["job"]
            self.assertEqual(json.loads(base64.b64decode(signed["payload"]))["rds_role"], "support")
            response = client.post(
                poll + f"jobs/{job}/result",
                headers=agent,
                json=dict(
                    nonce="b" * 48,
                    outcome="completed",
                    data={"rows": [dict(target=target, values=sessions[0])]},
                ),
            )
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(client.get(queue + "/" + job).json()["state"], "completed")
            uri = base + f"/shadow/{rid}/authorize?job={job}"
            self.assertEqual(client.post(uri).status_code, 200)
            self.assertEqual(client.post(uri).status_code, 409)
            for stage in ("started", "exited"):
                self.assertEqual(client.post(base + f"/shadow/{rid}/{stage}").status_code, 200)
            self.assertEqual(
                client.post(
                    base + "/shadow", json={"mode": "view", "target": sessions[27]["session_target"]}
                ).status_code,
                409,
            )
            post([dict(sessions[0], sid=sid + "999", session_target="b" * 64)], True)
            self.assertNotIn(
                target, [r["session_target"] for r in client.get(base + "/sessions").json()["rows"]]
            )
            post(None)
            self.assertEqual(client.get(base + "/sessions").json()["session_snapshot"], "error")
            post([])
            self.assertFalse(client.get(base + "/sessions").json()["rows"])
            operator.update(permissions=["servers"])
            self.assertEqual(client.delete(f"/v2/rds/{host}").status_code, 200)
            self.assertEqual(client.get(base + "/sessions").status_code, 409)
            self.assertFalse(rds.verify(db, msg, host, False))
            self.assertFalse(client.get("/v2/workspace?rds_only=true").json()["rows"])
            self.assertEqual(client.get(f"/v2/devices/{device}/monitoring").status_code, 403)
            self.assertEqual(
                client.post(poll + "poll", headers=native, json={"nonce": "c" * 48}).status_code, 403
            )
