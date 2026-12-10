from datetime import datetime, timezone
import os
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient
import psycopg
from psycopg.rows import dict_row

from app import create_app
from local_auth import start_local_session, token_hash
from migrate import migrate
from settings import database_url
from software_deployment import CFB_MAGIC, inspect_package
from software_gpo import Scope, exact_policy_acl, find_registration


class PackageInspectionTests(unittest.TestCase):
    def test_validate_metadata_architecture_and_signature(self):
        with TemporaryDirectory() as temporary:
            msi = Path(temporary) / "fixture.msi"
            msi.write_bytes(CFB_MAGIC)
            product, upgrade = uuid4(), uuid4()
            properties = (f"header\nheader\nheader\nProductCode\t{product}\n"
                          f"UpgradeCode\t{upgrade}\nProductName\tFixture\nProductVersion\t2.4.0\n")
            with patch("software_deployment.command", side_effect=[properties, "Template: x64;0", "Property"]), \
                    patch("software_deployment.verify_signature", return_value=True) as signature:
                self.assertEqual(inspect_package(msi, "msi", "2.4.0", "x64")[:2], (product, upgrade))
                signature.assert_called_once_with(msi)
            with patch("software_deployment.command", side_effect=[properties, "Template: x64;0"]):
                with self.assertRaises(HTTPException):
                    inspect_package(msi, "msi", "2.5.0", "x64")
            msi.write_bytes(b"not an installer")
            with self.assertRaises(HTTPException):
                inspect_package(msi, "msi", "2.4.0", "x64")


    def test_registration_matches_signed_path_and_mode(self):
        product = uuid4()
        unc = r"\\files.example.test\packages\test.msi"
        row = {"productCode": [f"{{{product}}}".encode()], "packageFlags": [b"1040"],
               "msiFileList": [("0:" + unc).encode()], "packageType": [b"5"], "msiScriptName": [b"A"],
               "revision": [b"3"]}
        policy = {"gpsi": True, "packages": [row]}
        self.assertEqual(find_registration(policy, product, unc, "install"), 3)
        self.assertIsNone(find_registration(policy, product, unc, "remove"))
        row["msiFileList"].append(b"1:bad.mst")
        with self.assertRaises(HTTPException):
            find_registration(policy, product, unc, "install")


    def test_security_filter_disallows_a_second_apply_principal(self):
        def binary_sid(authority, parts):
            return bytes((1, len(parts))) + authority.to_bytes(6, "big") + struct.pack(f"<{len(parts)}I", *parts)

        def ace(principal):
            rights = UUID("edacfd8f-ffb3-11d1-b41d-00a0c968f939")
            return struct.pack("<BBHII", 5, 0, 28 + len(principal), 0x100, 1) + rights.bytes_le + principal

        group = binary_sid(5, [21, 99, 42, 9, 15])
        read = struct.pack("<BBHI", 0, 0, 8 + len(group), 0x20010) + group
        auth_users = binary_sid(5, [11])
        sid = "S-1-5-21-99-42-9-15"

        def descriptor(entries):
            acl = struct.pack("<BBHHH", 4, 0, 8 + sum(map(len, entries)), len(entries), 0)
            return struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl + b"".join(entries)

        self.assertTrue(exact_policy_acl(descriptor([read, ace(group)]), sid))
        self.assertFalse(exact_policy_acl(descriptor([read, ace(group), ace(auth_users)]), sid))


@unittest.skipUnless(os.environ.get("YESDESK_INTEGRATION") == "1", "Requires disposable PostgreSQL")
class SoftwareCatalogTests(unittest.TestCase):
    def test_approval_is_independent_and_publishes_one_immutable_msi(self):
        if psycopg.conninfo.conninfo_to_dict(database_url()).get("dbname") != "yesdesk_enterprise_test":
            self.fail("Use the disposable yesdesk_enterprise_test database")
        migrate()
        category, product, first, second = uuid4(), uuid4(), uuid4(), uuid4()
        uploader = f"up-{first.hex}"
        approver = f"ap-{second.hex}"
        roles = {uploader: "S-1-5-21-99-42-9-15", approver: "S-1-5-21-99-42-9-16"}
        memberships = {
            roles[uploader]: {"deployment", "package_approval"},
            roles[approver]: {"package_approval"},
        }
        authorization = patch("managed_ad.operator_roles", side_effect=memberships.__getitem__)
        with authorization, psycopg.connect(database_url(), row_factory=dict_row) as db:
            headers = {}
            for username, sid in roles.items():
                db.execute("INSERT INTO local_accounts(username,display_name,role,password_hash) "
                           "VALUES (%s,%s,'admin','fixture')", (username, username))
                db.execute("INSERT INTO local_ad_identities(username,sid,login) VALUES (%s,%s,%s)",
                           (username, sid, username))
                db.execute("INSERT INTO managed_ad_accounts VALUES (%s)", (username,))
                token = start_local_session(db, username, renewable=False, ad_sid=sid)["token"]
                headers[username] = {"Authorization": f"Bearer {token}"}
        self.addCleanup(self.cleanup_rows, category, product, [uploader, approver])
        with TemporaryDirectory() as temporary, TestClient(create_app(None, None, None, {}, enrolled_agents=True)) as client, \
                authorization, patch.dict(os.environ, {"YESDESK_SOFTWARE_STORAGE": temporary,
                                                       "YESDESK_SOFTWARE_UNC": r"\\files.example.test\packages"}):
            root = Path(temporary)
            (root / "private").mkdir()
            (root / "published").mkdir()
            up, ap = headers[uploader], headers[approver]
            self.assertEqual(client.put(f"/v2/software/categories/{category}", headers=up,
                                        json={"name": str(category)}).status_code, 200)
            self.assertEqual(client.put(f"/v2/software/products/{product}", headers=up,
                                        json={"category_id": str(category), "name": "Fixture"}).status_code, 200)
            path = f"/v2/software/products/{product}/packages"
            upload = {**up, "Content-Type": "application/octet-stream"}
            params = {"filename": "sample.msi", "version": "2.4.0", "architecture": "x64"}
            metadata = (first, second, "Fixture", "Fixture Publisher", True)

            def revoke_while_uploading(*_):
                memberships[roles[uploader]].remove("deployment")
                return metadata

            with patch("software_deployment.inspect_package", side_effect=revoke_while_uploading):
                self.assertEqual(client.post(path, headers=upload, params=params, content=b"test-msi").status_code, 403)
                self.assertEqual(list((root / "private").iterdir()), [])
            memberships[roles[uploader]].add("deployment")
            with patch("software_deployment.inspect_package", return_value=metadata):
                response = client.post(path, headers=upload, params=params, content=b"test-msi")
                self.assertEqual(response.status_code, 201, response.text)
                self.assertEqual(client.post(path, headers=upload, params=params, content=b"test-msi").status_code, 409)
            package = response.json()
            approval = f"/v2/software/packages/{package['id']}/approve"
            self.assertEqual(client.post(approval, headers=up).status_code, 409)
            pilot_scope = Scope(id="pilot", label="Pilot", gpo=uuid4(), pilot=True,
                                group="CN=Pilot,OU=Groups,DC=example,DC=test",
                                link_ou="OU=Lab,DC=example,DC=test")
            (root / "pilot").mkdir()
            pilot_config = {
                "YESDESK_SOFTWARE_SINGLE_APPROVER_PILOT": "1",
                "YESDESK_SOFTWARE_PILOT_SCOPE": "pilot",
                "YESDESK_SOFTWARE_PILOT_UNC": r"\\fixture\pilot",
            }
            with patch.dict(os.environ, pilot_config), \
                    patch("software_gpo.configuration", return_value=("DC=example,DC=test", [pilot_scope])), \
                    patch("software_deployment.verify_signature", return_value=True):
                approved_pilot = client.post(approval, headers=up)
                self.assertEqual(approved_pilot.status_code, 200, approved_pilot.text)
                self.assertTrue(approved_pilot.json()["pilot"])
                self.assertEqual(list((root / "published").iterdir()), [])
                self.assertEqual(len(list((root / "pilot").iterdir())), 1)
                row = client.get("/v2/software/catalog", headers=up, params={"category": str(category)}).json()["packages"][0]
                self.assertIsNone(row["approved_at"])
                self.assertEqual(row["pilot_scope"], "pilot")
                self.verify_assignment(client, up, package["id"], approved_pilot.json()["unc"], first, pilot=True)
                from software_gpo import require_pilot_scope
                require_pilot_scope(row, pilot_scope, True)
                with self.assertRaises(HTTPException):
                    require_pilot_scope(row, pilot_scope.model_copy(update={"pilot": False}), True)
            self.assertEqual(client.post(approval, headers=up).status_code, 409)
            with self.assertRaises(HTTPException):
                require_pilot_scope(row, pilot_scope, True)
            self.assertEqual(client.get("/v2/workspace", headers=ap).status_code, 403)
            self.assertEqual(client.get("/v2/software/jobs", headers=ap).status_code, 403)
            self.assertEqual(client.get("/v2/software/settings", headers=ap).json()["permissions"], ["approve"])
            memberships[roles[approver]] = {"audit"}
            self.assertEqual(client.post(approval, headers=ap).status_code, 403)
            self.assertEqual(client.get("/v2/audit", headers=ap).status_code, 200)
            memberships[roles[approver]] = {"package_approval"}
            self.assertEqual(client.get("/v2/audit", headers=ap).status_code, 403)
            with patch("software_deployment.verify_signature", return_value=True):
                approved = client.post(approval, headers=ap)
            self.assertEqual(approved.status_code, 200, approved.text)
            self.assertTrue(approved.json()["unc"].endswith(package["sha256"] + ".msi"))
            self.assertEqual(len(list((root / "published").iterdir())), 1)
            catalog = client.get("/v2/software/catalog", headers=up, params={"category": str(category)}).json()
            self.assertEqual(catalog["packages"][0]["msi_upgrade_code"], str(second))
            self.assertIsNotNone(catalog["packages"][0]["approved_at"])
            memberships[roles[uploader]] = {"package_approval"}
            self.assertEqual(client.post(path, headers=upload, params=params, content=b"test-msi").status_code, 403)
            memberships[roles[approver]].add("deployment")
            self.verify_assignment(client, ap, package["id"], approved.json()["unc"], first)

            memberships[roles[uploader]].add("deployment")
            unsigned_params = {**params, "version": "2.5.0"}
            with patch("software_deployment.inspect_package", return_value=(uuid4(), *metadata[1:4], False)):
                refused = client.post(path, headers=upload, params=unsigned_params, content=b"unsigned-msi")
                self.assertEqual(refused.json()["detail"], "msi_unsigned_confirmation_required")
                accepted = client.post(path, headers=upload, params={**unsigned_params, "accept_unsigned": True},
                                       content=b"unsigned-msi")
            self.assertEqual(accepted.status_code, 201, accepted.text)
            self.assertEqual(accepted.json()["signature"], "unsigned")
            unsigned_id = accepted.json()["id"]
            approve_unsigned = f"/v2/software/packages/{unsigned_id}/approve"
            self.assertEqual(client.post(approve_unsigned, headers=up, params={"accept_unsigned": True}).status_code, 409)
            with patch("software_deployment.verify_signature", return_value=False):
                refused = client.post(approve_unsigned, headers=ap)
                self.assertEqual(refused.json()["detail"], "msi_unsigned_confirmation_required")
                published = client.post(approve_unsigned, headers=ap, params={"accept_unsigned": True})
            self.assertEqual(published.status_code, 200, published.text)
            self.assertTrue(published.json()["unc"].endswith(accepted.json()["sha256"] + ".msi"))
            with psycopg.connect(database_url()) as db:
                events = db.execute("SELECT outcome FROM audit WHERE target=%s", (unsigned_id,)).fetchall()
                self.assertTrue({("unsigned",), ("unsigned_warning_accepted",), ("unsigned_approved",)}
                                .issubset(events))


    def verify_assignment(self, client, headers, package_id, unc, product_code, *, pilot=False):
        computer, sid = uuid4(), f"S-1-5-21-99-42-10-{uuid4().int % 2**32}"
        scope = Scope(id="pilot", label="Pilot", gpo=uuid4(), pilot=True,
                      group="CN=Pilot,OU=Groups,DC=example,DC=test",
                      link_ou="OU=Lab,DC=example,DC=test")
        host = f"pc-{computer.hex}.example.test"
        with psycopg.connect(database_url()) as db:
            db.execute("INSERT INTO ad_workstations (object_id,dns_name,hostname,ou_path,hotel,computer_sid,account_enabled) "
                       "VALUES (%s,%s,'PC-Test',ARRAY['Lab'],'Lab',%s,true)", (computer, host, sid))
        self.addCleanup(self.cleanup_computer, computer)
        policy = {"name": "Pilot", "version": 1, "acl": True, "linked": True, "gpsi": False,
                  "targets": [(computer, host)], "packages": []}
        body = {"package": package_id, "scope": scope.id, "computers": [str(computer)]}
        with patch("software_gpo.configuration", return_value=("DC=example,DC=test", [scope])), \
                patch("software_gpo.live_scope", return_value=policy):
            filtered = client.post("/v2/software/preview", headers=headers, json={**body, "hotel": "Other"})
            self.assertEqual(filtered.json()["targets"], [])
            preview = client.post("/v2/software/preview", headers=headers, json=body)
            self.assertEqual(preview.status_code, 200, preview.text)
            self.assertFalse(preview.json()["targets"][0]["registered"])
            self.assertEqual(preview.json()["pilot_approval"], pilot)
            body["fingerprint"] = preview.json()["fingerprint"]
            policy["version"] = 2
            changed = client.post("/v2/software/jobs", headers=headers, json=body)
            self.assertEqual(changed.status_code, 409, changed.text)
            policy["version"] = 1
            created = client.post("/v2/software/jobs", headers=headers, json=body)
            self.assertEqual(created.status_code, 201, created.text)
            job = created.json()["id"]
            self.addCleanup(self.cleanup_job, job)
            path = f"/v2/software/jobs/{job}/reconcile"
            self.assertEqual(client.post(path, headers=headers).json()["job"]["state"], "created")
            policy["packages"] = [{"productCode": [str(product_code).encode()], "packageFlags": [b"1040"],
                                  "msiFileList": [("0:" + unc).encode()], "packageType": [b"5"],
                                  "msiScriptName": [b"A"], "revision": [b"1"]}]
            policy["gpsi"] = True
            response = client.post(path, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["job"]["state"], "assigned")
            self.assertEqual(response.json()["targets"][0]["status"], "unconfirmed")
            self.assertEqual(client.get("/v2/software/jobs", headers=headers,
                                        params={"computer": str(computer), "history": "false"}).status_code, 200)
            self.assertEqual(client.get("/v2/software/inventory", headers=headers,
                                        params={"computer": str(computer), "details": "true"}).status_code, 200)
            self.assertEqual(client.get("/v2/software/inventory", headers=headers).status_code, 200)
            self.assertEqual(client.post(path.replace("reconcile", "retry"), headers=headers).status_code, 200)
            self.assertEqual(client.post(path, headers=headers).json()["job"]["state"], "created")
            policy["packages"][0]["revision"] = [b"2"]
            self.assertEqual(client.post(path, headers=headers).json()["job"]["state"], "assigned")

            device = uuid4()
            token = "A" + uuid4().hex + uuid4().hex[:10]
            with psycopg.connect(database_url()) as db:
                db.execute(
                    """INSERT INTO devices(id,computer_sid,hostname,dns_name,yesdesk_id,agent_hash,
                                           metadata,windows_enrollment,last_heartbeat)
                       VALUES (%s,%s,'PC-Test',%s,%s,%s,'{"agent_version":"4.5.1"}',true,now())""",
                    (device, sid, host, device.hex[:12], token_hash(token)),
                )
            self.addCleanup(self.cleanup_device, device)
            refresh = client.post(f"/v2/software/inventory/{computer}/refresh", headers=headers)
            self.assertEqual(refresh.status_code, 202, refresh.text)
            entry = {"name": "Fixture", "version": "2.4.0", "registry_view": "64"}
            report = {"machine_guid": str(device), "uptime_seconds": 30,
                      "booted_at": datetime.now(timezone.utc).isoformat(),
                      "gpus": [], "mac_addresses": [], "disks": [], "software_scanned": True,
                      "programs": [entry]}
            agent = {"Authorization": f"Bearer {token}"}
            monitored = client.post("/v2/agents/monitoring", headers=agent, json=report)
            self.assertEqual(monitored.status_code, 200, monitored.text)
            self.assertEqual(client.post(path, headers=headers).json()["targets"][0]["status"], "unconfirmed")
            observed = datetime.now(timezone.utc).isoformat()
            report["installer_events"] = [
                {"record_id": 1, "observed_at": observed, "kind": "start", "package_path": unc},
            ]
            self.assertEqual(client.post("/v2/agents/monitoring", headers=agent, json=report).status_code, 200)
            self.assertEqual(client.post(path, headers=headers).json()["targets"][0]["status"], "installing")
            event = {"record_id": 2, "observed_at": observed, "kind": "install",
                     "product_name": "Fixture", "product_version": "2.4.0", "publisher": "Other", "result": 3010}
            report["installer_events"].append(event)
            self.assertEqual(client.post("/v2/agents/monitoring", headers=agent, json=report).status_code, 200)
            self.assertEqual(client.post(path, headers=headers).json()["targets"][0]["status"], "installing")
            event.update(record_id=3, publisher="Fixture Publisher")
            self.assertEqual(client.post("/v2/agents/monitoring", headers=agent, json=report).status_code, 200)
            self.assertEqual(client.post(path, headers=headers).json()["targets"][0]["status"], "restart_required")
            event.update(record_id=4, result=1603)
            self.assertEqual(client.post("/v2/agents/monitoring", headers=agent, json=report).status_code, 200)
            self.assertEqual(client.post(path, headers=headers).json()["targets"][0]["status"], "failed")
            entry["product_code"] = str(product_code)
            report["software_identity_version"] = 1
            self.assertEqual(client.post("/v2/agents/monitoring", headers=agent, json=report).status_code, 200)
            result = client.post(path, headers=headers)
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json()["job"]["state"], "completed")
            report_rows = client.get("/v2/software/inventory", headers=headers,
                                     params={"computer": str(computer)}).json()["rows"]
            self.assertEqual(report_rows[0]["computers"], 1)
            self.assertEqual(report_rows[0]["available"], None if pilot else "2.4.0")
            with psycopg.connect(database_url()) as db:
                self.assertIsNone(db.execute("SELECT 1 FROM software_inventory_refresh WHERE device_id=%s",
                                             (device,)).fetchone())

    def cleanup_device(self, device):
        with psycopg.connect(database_url()) as db:
            db.execute("DELETE FROM devices WHERE id=%s", (device,))

    def cleanup_job(self, job):
        with psycopg.connect(database_url()) as db:
            db.execute("DELETE FROM software_job_targets WHERE job_id=%s", (job,))
            db.execute("DELETE FROM software_jobs WHERE id=%s", (job,))

    def cleanup_computer(self, computer):
        with psycopg.connect(database_url()) as db:
            db.execute("DELETE FROM ad_workstations WHERE object_id=%s", (computer,))

    def cleanup_rows(self, category, product, usernames):
        with psycopg.connect(database_url()) as db:
            db.execute("DELETE FROM software_packages WHERE product_id=%s", (product,))
            db.execute("DELETE FROM software_products WHERE id=%s", (product,))
            db.execute("DELETE FROM software_categories WHERE id=%s", (category,))
            db.execute("DELETE FROM local_accounts WHERE username=ANY(%s)", (usernames,))
