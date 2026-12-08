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
                                        "YESDESK_SOFTWARE_APPROVE_SIDS": ",".join(roles.values())}):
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

    def cleanup_rows(self, category, product, usernames):
        with psycopg.connect(database_url()) as db:
            db.execute("DELETE FROM software_packages WHERE product_id=%s", (product,))
            db.execute("DELETE FROM software_products WHERE id=%s", (product,))
            db.execute("DELETE FROM software_categories WHERE id=%s", (category,))
            db.execute("DELETE FROM local_accounts WHERE username=ANY(%s)", (usernames,))
