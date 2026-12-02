from concurrent.futures import ThreadPoolExecutor
import hashlib
from ipaddress import ip_address, ip_network
import os
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import psycopg

from app import create_app
from auto_enrollment import PATH
from local_auth import token_hash
from migrate import migrate
from settings import database_url


PROXY = "192.0.2.9"
SOURCE = "198.51.100.11"
CONFIG = ((ip_network("198.51.100.0/24"),), {ip_address(PROXY)})
HEADERS = {"X-YesDesk-Client-IP": SOURCE}


class BoundaryTests(unittest.TestCase):
    def test_feature_disabled_and_untrusted_peer_cannot_supply_source(self):
        app = create_app(None, None, None, {}, enrolled_agents=True, auto_enrollment=CONFIG)
        client = TestClient(app, client=("203.0.113.9", 1234))
        denied = client.post(PATH, headers={**HEADERS, "X-Forwarded-For": SOURCE}, json={})
        self.assertEqual((denied.status_code, denied.json()["detail"]), (403, "source_not_allowed"))
        trusted = TestClient(app, client=(PROXY, 1234))
        for headers in ({"X-Forwarded-For": SOURCE}, {"X-YesDesk-Client-IP": "203.0.113.1"},
                        [("X-YesDesk-Client-IP", SOURCE), ("X-YesDesk-Client-IP", SOURCE)]):
            with self.subTest(headers=headers):
                self.assertEqual(trusted.post(PATH, headers=headers, json={}).status_code, 403)
        disabled = TestClient(create_app(None, None, None, {}, auto_enrollment=CONFIG), client=(PROXY, 1234))
        self.assertEqual(disabled.post(PATH, headers=HEADERS, json={}).json()["detail"], "enrollment_disabled")


@unittest.skipUnless(os.environ.get("YESDESK_INTEGRATION") == "1", "Requires disposable PostgreSQL")
class AutoEnrollmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if psycopg.conninfo.conninfo_to_dict(database_url()).get("dbname") != "yesdesk_enterprise_test":
            raise ValueError("Use the disposable yesdesk_enterprise_test database for this suite")
        migrate()

    def setUp(self):
        app = create_app(None, None, None, {}, enrolled_agents=True, auto_enrollment=CONFIG)
        self.client = TestClient(app, client=(PROXY, 1234))
        self.ad_id = uuid4()
        self.token = "A" * 43
        self.payload = dict(machine_guid=str(uuid4()), hostname="NEWPC", fqdn="newpc.mcm.ru",
                            computer_sid="S-1-5-21-12-13-14-123", yesdesk_id="10203040",
                            token_hash=hashlib.sha256(self.token.encode()).hexdigest())
        with psycopg.connect(database_url()) as db:
            db.execute("TRUNCATE devices, audit, ad_workstations, ad_sync_status, auto_enrollment_limits CASCADE")
            db.execute("INSERT INTO ad_sync_status VALUES (true, now(), now(), 'ok', 1)")
            db.execute("""INSERT INTO ad_workstations
                          (object_id,dns_name,hostname,ou_path,hotel,computer_sid,account_enabled)
                          VALUES (%s,%s,'NEWPC',ARRAY['Computers','North'],'North Hotel',%s,true)""",
                       (self.ad_id, self.payload["fqdn"], self.payload["computer_sid"]))

    def post(self, **overrides):
        return self.client.post(PATH, headers=HEADERS, json={**self.payload, **overrides})

    def test_concurrent_retry_registers_once_then_reports_to_the_catalog(self):
        with ThreadPoolExecutor(max_workers=2) as workers:
            responses = list(workers.map(lambda _: self.post(), range(2)))
        self.assertEqual([response.json() for response in responses], [{"registered": True}] * 2)
        self.assertEqual(self.post(yesdesk_id="40203010").status_code, 409)
        self.assertEqual(self.post(token_hash="b" * 64).status_code, 409)
        self.assertEqual(self.post(machine_guid=str(uuid4())).status_code, 409)
        session_sid = "S-1-5-21-12-13-14-102"
        data = dict(machine_guid=self.payload["machine_guid"], hostname="NEWPC", domain="mcm.ru",
                    model="Test PC", os="Windows", ram_bytes=2**34, cpu="Test CPU",
                    disks=[{"name": "C:", "bytes": 2**38}], addresses=["198.51.100.11"],
                    sessions=[dict(session_id=1, sid=session_sid, username="MCM\\fixture",
                                   transport="console", state="active", logon_at="2026-01-03T08:30:00Z")])
        response = self.client.post("/v2/agents/inventory", json=data,
                                    headers={"Authorization": f"Bearer {self.token}"})
        self.assertEqual(response.json(), {"status": "ok"})
        self.assertEqual(self.client.get("/v2/workspace", headers={"Authorization": f"Bearer {self.token}"}).status_code, 401)
        operator_token = "ls_" + "b" * 43
        with psycopg.connect(database_url()) as db:
            self.assertEqual(db.execute("SELECT id,yesdesk_id FROM devices").fetchall(),
                             [(UUID(self.payload["machine_guid"]), self.payload["yesdesk_id"])])
            self.assertEqual(db.execute("SELECT outcome FROM audit WHERE action='auto_enroll_windows' ORDER BY id").fetchall(),
                             [("registered",), ("retry_confirmed",)])
            self.assertEqual(db.execute("SELECT count(*) FROM local_device_grants").fetchone(), (0,))
            db.execute("DELETE FROM local_accounts WHERE username='auto-enrollment-admin'")
            db.execute("INSERT INTO local_accounts(username,display_name,role,password_hash) "
                       "VALUES ('auto-enrollment-admin','Test Admin','admin','fixture')")
            db.execute("INSERT INTO local_sessions VALUES (%s,'auto-enrollment-admin', now()+interval '1 minute')",
                       (token_hash(operator_token),))
            db.execute("INSERT INTO ad_catalog_users VALUES (%s,'Fixture Worker') ON CONFLICT(sid) DO UPDATE "
                       "SET display_name=excluded.display_name", (session_sid,))
        headers = {"Authorization": f"Bearer {operator_token}"}
        workspace = self.client.get("/v2/workspace", headers=headers, params={"status": "online"})
        self.assertEqual(workspace.status_code, 200, workspace.text)
        row, = workspace.json()["rows"]
        self.assertEqual((row["ad_id"], row["ou_path"], row["hotel"], row["windows_user"], row["yesdesk_id"]),
                         (str(self.ad_id), ["Computers", "North"], "North Hotel", "Fixture Worker", "10203040"))
        self.assertTrue(row["last_heartbeat"])
        self.assertEqual(row["metadata"]["addresses"], data["addresses"])
        self.assertEqual(row["metadata"]["disks"], data["disks"])

    def test_stale_disabled_ambiguous_and_mismatched_ad_records(self):
        self.assertEqual(self.post(computer_sid="S-1-5-21-12-13-14-999").status_code, 403)
        with psycopg.connect(database_url()) as db:
            db.execute("UPDATE ad_workstations SET account_enabled=false")
        self.assertEqual(self.post().status_code, 403)
        with psycopg.connect(database_url()) as db:
            db.execute("UPDATE ad_workstations SET account_enabled=true")
            db.execute("""INSERT INTO ad_workstations(object_id,dns_name,hostname,ou_path,computer_sid,account_enabled)
                          VALUES (%s,%s,'NEWPC','{}',%s,true)""",
                       (uuid4(), self.payload["fqdn"], "S-1-5-21-12-13-14-999"))
        self.assertEqual(self.post().status_code, 403)
        with psycopg.connect(database_url()) as db:
            db.execute("DELETE FROM ad_workstations WHERE object_id<>%s", (self.ad_id,))
            db.execute("UPDATE ad_sync_status SET successful_at=now()-interval '31 minutes'")
        self.assertEqual(self.post().json()["detail"], "directory_snapshot_unavailable")

    def test_legacy_registration_is_never_claimed_or_modified(self):
        legacy_token = "z" * 43
        legacy_hash = hashlib.sha256(legacy_token.encode()).hexdigest()
        with psycopg.connect(database_url()) as db:
            db.execute("""INSERT INTO devices(id,computer_sid,dns_name,hostname,yesdesk_id,agent_hash,windows_enrollment)
                          VALUES (%s,%s,%s,'NEWPC',%s,%s,true)""",
                       (self.payload["machine_guid"], self.payload["computer_sid"], self.payload["fqdn"].upper() + ".",
                        self.payload["yesdesk_id"], legacy_hash))
            db.execute("""INSERT INTO ad_workstations(object_id,dns_name,hostname,ou_path,computer_sid,account_enabled)
                          VALUES (%s,'otherpc.mcm.ru','OTHERPC','{}','S-1-5-21-12-13-14-999',true)""", (uuid4(),))
        self.assertEqual(self.post().status_code, 409)
        self.assertEqual(self.post(token_hash=legacy_hash).status_code, 409)
        self.assertEqual(self.post(machine_guid=str(uuid4()), hostname="OTHERPC", fqdn="otherpc.mcm.ru",
                                   computer_sid="S-1-5-21-12-13-14-999").status_code, 409)
        with psycopg.connect(database_url()) as db:
            self.assertEqual(db.execute("SELECT agent_hash,yesdesk_id,auto_enrollment_ad_id FROM devices").fetchone(),
                             (legacy_hash, self.payload["yesdesk_id"], None))

    def test_rate_limit_and_size_limit_do_not_audit_credentials(self):
        with self.assertLogs("uvicorn.error", level="INFO") as logged:
            oversized = self.client.post(PATH, headers={**HEADERS, "Content-Type": "application/json"},
                                         content=iter([b" " * 1500, b" " * 1500]))
            self.assertEqual(oversized.status_code, 413)
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE auto_enrollment_limits SET attempts=60 WHERE source=%s", (SOURCE,))
            self.assertEqual(self.post().status_code, 429)
            self.assertEqual(self.client.post(PATH, headers={"X-YesDesk-Client-IP": "198.51.100.20"},
                                             json={"token_hash": self.payload["token_hash"]}).status_code, 422)
        self.assertIn("enrollment_body_too_large", "\n".join(logged.output))
        self.assertIn("enrollment_rate_limited", "\n".join(logged.output))
        self.assertNotIn(self.payload["token_hash"], "\n".join(logged.output))
