import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient
import psycopg
from psycopg.rows import dict_row

from app import create_app
from local_auth import start_local_session
from migrate import migrate
from settings import database_url
from software_deployment import CFB_MAGIC, inspect_package
from software_gpo import Scope, find_registration


class PackageInspectionTests(unittest.TestCase):
    def test_validate_metadata_architecture_and_signature(self):
        with TemporaryDirectory() as temporary:
            msi = Path(temporary) / "fixture.msi"
            msi.write_bytes(CFB_MAGIC)
            product, upgrade = uuid4(), uuid4()
            properties = (f"header\nheader\nheader\nProductCode\t{product}\n"
                          f"UpgradeCode\t{upgrade}\nProductName\tFixture\nProductVersion\t2.4.0\n")
            with patch("software_deployment.command", side_effect=[properties, "Template: x64;0", "Property"]), \
                    patch("software_deployment.verify_signature") as signature:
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
        with psycopg.connect(database_url(), row_factory=dict_row) as db:
            headers = {}
            for username, sid in roles.items():
                db.execute("INSERT INTO local_accounts(username,display_name,role,password_hash) "
                           "VALUES (%s,%s,'admin','fixture')", (username, username))
                db.execute("INSERT INTO local_ad_identities(username,sid,login) VALUES (%s,%s,%s)",
                           (username, sid, username))
                token = start_local_session(db, username, renewable=False, ad_sid=sid)["token"]
                headers[username] = {"Authorization": f"Bearer {token}"}
        self.addCleanup(self.cleanup_rows, category, product, [uploader, approver])
        with TemporaryDirectory() as temporary, TestClient(create_app(None, None, None, {})) as client, \
                patch.dict(os.environ, {"YESDESK_SOFTWARE_STORAGE": temporary,
                                        "YESDESK_SOFTWARE_UNC": r"\\files.example.test\packages",
                                        "YESDESK_SOFTWARE_UPLOAD_SIDS": roles[uploader],
                                        "YESDESK_SOFTWARE_APPROVE_SIDS": ",".join(roles.values()),
                                        "YESDESK_SOFTWARE_DEPLOY_SIDS": roles[approver]}):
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
            with patch("software_deployment.inspect_package", return_value=(first, second, "Fixture", "", True)):
                params = {"filename": "sample.msi", "version": "2.4.0", "architecture": "x64"}
                response = client.post(path, headers=upload, params=params, content=b"test-msi")
                self.assertEqual(response.status_code, 201, response.text)
                self.assertEqual(client.post(path, headers=upload, params=params, content=b"test-msi").status_code, 409)
            package = response.json()
            approval = f"/v2/software/packages/{package['id']}/approve"
            self.assertEqual(client.post(approval, headers=up).status_code, 409)
            with patch("software_deployment.verify_signature"):
                approved = client.post(approval, headers=ap)
            self.assertEqual(approved.status_code, 200, approved.text)
            self.assertTrue(approved.json()["unc"].endswith(package["sha256"] + ".msi"))
            self.assertEqual(len(list((root / "published").iterdir())), 1)
            catalog = client.get("/v2/software/catalog", headers=up, params={"category": str(category)}).json()
            self.assertEqual(catalog["packages"][0]["msi_upgrade_code"], str(second))
            self.assertIsNotNone(catalog["packages"][0]["approved_at"])
            self.verify_assignment(client, ap, package["id"], approved.json()["unc"], first)

    def verify_assignment(self, client, headers, package_id, unc, product_code):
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
