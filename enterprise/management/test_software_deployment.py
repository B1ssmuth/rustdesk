import hashlib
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
from software_deployment import CFB_MAGIC, inspect_msi, msi_version, verify_signature


class PackageInspectionTests(unittest.TestCase):
    def test_extract_full_msi_version_and_compare_first_three_components(self):
        with TemporaryDirectory() as temporary:
            msi = Path(temporary) / "fixture.msi"
            msi.write_bytes(CFB_MAGIC)
            product, upgrade = uuid4(), uuid4()
            properties = (f"header\nheader\nheader\nProductCode\t{product}\n"
                          f"UpgradeCode\t{upgrade}\nProductName\tFixture\nProductVersion\t24.0.37.92\n")
            with patch("software_deployment.command", side_effect=[properties, "Template: Intel;0", "Property"]):
                result = inspect_msi(msi)
                self.assertEqual((result["version"], result["architecture"]), ("24.0.37.92", "x86"))
                self.assertEqual((result["product_code"], result["upgrade_code"]), (product, upgrade))
            without_upgrade_code = properties.replace(f"UpgradeCode\t{upgrade}\n", "")
            with patch("software_deployment.command", side_effect=[without_upgrade_code, "Template: Intel;0", "Property"]):
                self.assertIsNone(inspect_msi(msi)["upgrade_code"])
            self.assertEqual(msi_version(result["version"]), msi_version("24.0.37.93"))
            self.assertLess(msi_version("23.01.00.0"), msi_version(result["version"]))
            self.assertIsNone(msi_version("256.0.37.92"))
            with patch("software_deployment.command", side_effect=[
                properties, "Template: x64;0", "File Media", "head\nhead\nhead\n1\t1\t\tloose.cab",
            ]):
                with self.assertRaises(HTTPException):
                    inspect_msi(msi)

    def test_signature_classification(self):
        import subprocess
        cases = [
            ("", b"MSI file has no signature\n", 1, False),
            ("\x05DigitalSignature", b"Signature Index: 0\nSignature verification: ok\n", 0, True),
            ("\x05DigitalSignature", b"Signature Index: 0\nCertificate verify error\nSignature verification: failed\n",
             1, "signer_untrusted"),
            ("\x05DigitalSignature", b"Certificate verify error\nmismatch!!!\n", 1, "msi_signature_invalid"),
            ("\x05DigitalSignature", b"Signature Index: 0\nCertificate verify error\n"
             b"Timestamp Server Signature verification: failed\nSignature verification: ok\n", 0, "tsa_untrusted"),
            ("\x05DigitalSignature", b"Signature Index: 0\nCertificate verify error\n"
             b"Timestamp Server Signature verification: failed\nSignature verification: failed\n", 1, "signer_and_tsa_untrusted"),
            ("\x05DigitalSignature", b"Certificate verify error\nCertificate revoked\n", 1, "msi_signature_invalid"),
            ("\x05DigitalSignature", b"Signature Index: 0\nSignature verification: ok\n"
             b"Timestamp Server Signature verification: failed\n", 0, "msi_timestamp_invalid"),
            ("\x05DigitalSignature", b"MSI file has no signature\n", 1, "msi_signature_invalid"),
        ]
        for streams, output, status, expected in cases:
            def run(args, stdout, **_):
                stdout.write(output)
                return subprocess.CompletedProcess(args, status)
            with self.subTest(expected=expected), patch("software_deployment.command", return_value=streams), \
                    patch("software_deployment.subprocess.run", side_effect=run), \
                    patch("software_deployment.verify_without_ca") as proof:
                if isinstance(expected, bool):
                    self.assertIs(verify_signature(Path("fixture.msi")), expected)
                    proof.assert_not_called()
                elif expected.endswith("_untrusted"):
                    self.assertEqual(verify_signature(Path("fixture.msi")), expected)
                    proof.assert_called_once_with(Path("fixture.msi"), output)
                    proof.side_effect = HTTPException(422, "msi_signature_invalid")
                    with self.assertRaises(HTTPException) as error:
                        verify_signature(Path("fixture.msi"))
                    self.assertEqual(error.exception.detail, "msi_signature_invalid")
                else:
                    with self.assertRaises(HTTPException) as error:
                        verify_signature(Path("fixture.msi"))
                    self.assertEqual(error.exception.detail, expected)


@unittest.skipUnless(os.environ.get("YESDESK_INTEGRATION") == "1", "Requires disposable PostgreSQL")
class AgentSoftwareTests(unittest.TestCase):
    def test_upload_confirmation_integrity_and_revoked_permission(self):
        self.assertEqual(psycopg.conninfo.conninfo_to_dict(database_url()).get("dbname"),
                         "yesdesk_enterprise_test")
        migrate()
        username = f"deploy-{uuid4().hex[:12]}"
        sid = "S-1-5-21-99-42-9-67115"
        with patch("managed_ad.operator_roles", return_value={"workstations", "deployment"}), \
                psycopg.connect(database_url(), row_factory=dict_row) as db:
            db.execute("INSERT INTO local_accounts(username,display_name,role,password_hash) "
                       "VALUES (%s,%s,'admin','fixture')", (username, username))
            db.execute("INSERT INTO local_ad_identities(username,sid,login) VALUES (%s,%s,%s)", (username, sid, username))
            db.execute("INSERT INTO managed_ad_accounts VALUES (%s)", (username,))
            token = start_local_session(db, username, renewable=False, ad_sid=sid)["token"]
        upload = {"Authorization": f"Bearer {token}", "Content-Type": "application/octet-stream"}
        path = "/v2/software/agent/packages"
        data = uuid4().bytes
        sha256 = hashlib.sha256(data).hexdigest()
        metadata = {"name": "Fixture", "version": "23.01.00.0", "publisher": "Fixture Publisher",
                    "architecture": "x64", "product_code": str(uuid4()), "upgrade_code": str(uuid4())}
        with TemporaryDirectory() as root, TestClient(create_app(None, None, None, {})) as client, \
                patch.dict(os.environ, {"YESDESK_SOFTWARE_STORAGE": root}), \
                patch("managed_ad.operator_roles", return_value={"workstations", "deployment"}) as roles, \
                patch("agent_software.inspect", return_value=(metadata, "unsigned")) as inspect:
            private = Path(root) / "private"
            private.mkdir()
            params = {"filename": "test.msi"}
            self.assertEqual(client.post(path, headers=upload, params=params, content=data).status_code, 409)
            self.assertFalse(list(private.iterdir()))
            params["accept_unsigned"] = "true"
            result = client.post(path, headers=upload, params=params, content=data)
            self.assertEqual(result.status_code, 201, result.text)
            row = result.json()
            self.assertEqual((row["sha256"], row["metadata"]["version"]), (sha256, "23.01.00.0"))
            self.assertEqual((private / (sha256 + ".msi")).read_bytes(), data)
            self.assertEqual(client.post(path, headers=upload, params=params, content=data).json()["id"], row["id"])
            self.assertTrue(any(item["id"] == row["id"] for item in client.get(path, headers=upload).json()["rows"]))
            self.assertEqual(client.post("/v2/software/packages/" + row["id"] + "/approve",
                                         headers=upload).status_code, 404)
            self.assertEqual(client.post(path, headers={**upload, "Content-Length": "536870913"},
                                         params=params, content=data).status_code, 413)
            for state in ("signer_untrusted", "tsa_untrusted", "signer_and_tsa_untrusted"):
                inspect.return_value = (metadata, state)
                new_bytes = state.encode()
                pending = client.post(path, headers=upload, params=params, content=new_bytes)
                self.assertEqual(pending.status_code, 409)
                self.assertEqual(pending.json()["detail"], f"msi_{state}_confirmation_required")
                self.assertFalse((private / (hashlib.sha256(new_bytes).hexdigest() + ".msi")).exists())
                result = client.post(path, headers=upload, params={**params, "accept_signature": state}, content=new_bytes)
                self.assertEqual(result.status_code, 201, result.text)
                self.assertEqual(result.json()["signature"], state)
            inspect.side_effect = lambda *_: (setattr(roles, "return_value", {"workstations"}) or (metadata, "unsigned"))
            self.assertEqual(client.post(path, headers=upload, params=params, content=b"revoked").status_code, 403)
        with psycopg.connect(database_url()) as db:
            outcomes = {value for value, in db.execute(
                "SELECT outcome FROM audit WHERE action='software_package_upload' AND actor=%s", (f"ad:{username}",)
            )}
            self.assertEqual(outcomes, {"unsigned_warning_accepted", "signer_untrusted_warning_accepted",
                                       "tsa_untrusted_warning_accepted", "signer_and_tsa_untrusted_warning_accepted"})


if __name__ == "__main__":
    unittest.main()
