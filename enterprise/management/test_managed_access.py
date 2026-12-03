import base64
from datetime import datetime, timedelta, timezone
import os
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient
import psycopg
from psycopg.rows import dict_row
from pyasn1.codec.der.encoder import encode
from pyasn1.type import univ

from app import create_app
from corporate_grants import EndpointProof, proof_bytes
from enrollment_broker import (
    CONTEXT_ZERO, NTDS_OBJECT_SID, NTDS_SECURITY, DirectoryObjectName, ManagedEnrollment,
    certificate_matches, register_managed,
)
from local_auth import token_hash, totp_code
import managed_ad
from migrate import migrate
from settings import database_url


COMPUTER_SID = "S-1-5-21-99-98-97-101"
OPERATOR_SID = "S-1-5-21-99-98-97-102"
AD_SETTINGS = {"YESDESK_MANAGED_ACCESS": "pilot", "YESDESK_AD_BASE": "OU=Managed,DC=mcm,DC=ru",
               "YESDESK_MANAGED_COMPUTER_GROUP": "YESDesk-Pilot-PCs"}


def machine_payload(endpoint_key="1" * 64):
    return ManagedEnrollment(endpoint_key=endpoint_key,machine_guid=uuid4(), hostname="MANAGED-PC", fqdn="managed-pc.mcm.ru",
                          computer_sid=COMPUTER_SID, yesdesk_id="10203040", token_hash=token_hash("M" * 43))


class ManagedDirectoryTests(unittest.TestCase):
    def test_operator_filter_requires_nested_security_group_and_enabled_user(self):
        class Directory:
            server = object()
            response = []

            def search(self, base, query, **_kwargs):
                if "objectCategory=group" in query:
                    self_response = dict(type="searchResEntry", dn="CN=YESDesk IT (test),DC=mcm,DC=ru")
                    self.response = [self_response]
                    self_test.assertEqual(base, managed_ad.DOMAIN_DN)
                    self_test.assertIn("sAMAccountName=YESDesk-IT-Admins", query)
                    self_test.assertIn("groupType:1.2.840.113556.1.4.803:=2147483648", query)
                else:
                    self_test.assertIn("(sAMAccountName=fixture)", query)
                    self_test.assertIn(managed_ad.ENABLED, query)
                    self_test.assertIn(
                        r"(memberOf:1.2.840.113556.1.4.1941:=CN=YESDesk IT \28test\29,DC=mcm,DC=ru)", query,
                    )
                    self.response = []  # AD finds no matching group member.

        self_test = self
        with patch.dict(os.environ, AD_SETTINGS), patch.object(
            managed_ad, "read_directory", side_effect=lambda read, **_: read(Directory(), AD_SETTINGS["YESDESK_AD_BASE"], []),
        ):
            self.assertIsNone(managed_ad.authenticate_operator("fixture@mcm.ru", "password"))

    def test_certificate_requires_exact_dns_and_ad_object_sid(self):
        payload = machine_payload()
        key = Ed25519PrivateKey.generate()
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test enrollment CA")])
        now = datetime.now(timezone.utc)

        def certificate(dns, sid):
            entry = DirectoryObjectName().subtype(implicitTag=CONTEXT_ZERO)
            entry["type"] = NTDS_OBJECT_SID
            entry["sid"] = sid.encode("ascii")
            entries = univ.SequenceOf(componentType=entry.clone())
            entries.append(entry)
            cert = (x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
                    .public_key(key.public_key()).serial_number(1).not_valid_before(now - timedelta(seconds=5))
                    .not_valid_after(now + timedelta(minutes=5))
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
                    .add_extension(x509.UnrecognizedExtension(NTDS_SECURITY, encode(entries)), critical=False)
                    .sign(key, None))
            from cryptography.hazmat.primitives.serialization import Encoding
            return cert.public_bytes(Encoding.DER)

        self.assertTrue(certificate_matches(certificate(payload.fqdn, COMPUTER_SID), payload))
        self.assertFalse(certificate_matches(certificate(payload.fqdn, OPERATOR_SID), payload))
        self.assertFalse(certificate_matches(certificate("other.mcm.ru", COMPUTER_SID), payload))


@unittest.skipUnless(os.environ.get("YESDESK_INTEGRATION") == "1", "Requires disposable PostgreSQL")
class ManagedAccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if psycopg.conninfo.conninfo_to_dict(database_url()).get("dbname") != "yesdesk_enterprise_test":
            raise ValueError("Use the disposable yesdesk_enterprise_test database for this suite")
        migrate()

    def test_enrollment_launch_retry_and_live_revocation(self):
        ad_id, signer, endpoint = uuid4(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        payload = machine_payload(endpoint.public_key().public_bytes_raw().hex())
        with psycopg.connect(database_url(), row_factory=dict_row) as db:
            db.execute("TRUNCATE devices, audit, ad_workstations, ad_sync_status, local_login_limits CASCADE")
            db.execute("DELETE FROM local_accounts WHERE username IN (SELECT username FROM local_ad_identities WHERE sid=%s)",
                       (OPERATOR_SID,))
            db.execute("INSERT INTO ad_sync_status VALUES (true, now(), now(), 'ok', 1)")
            db.execute("""INSERT INTO ad_workstations
                          (object_id,dns_name,hostname,ou_path,hotel,computer_sid,account_enabled)
                          VALUES (%s,%s,%s,ARRAY['Managed'],'',%s,true)""",
                       (ad_id, payload.fqdn, payload.hostname, payload.computer_sid))
            self.assertTrue(register_managed(db, payload, ad_id, True, 1800))
            self.assertTrue(register_managed(db, payload, ad_id, True, 1800))
            self.assertFalse(register_managed(db, payload.model_copy(update={"yesdesk_id": "33333333"}), ad_id, True, 1800))
            self.assertFalse(register_managed(db, payload.model_copy(update={"token_hash": "1" * 64}), ad_id, True, 1800))
            db.execute("UPDATE devices SET last_heartbeat=now() WHERE id=%s", (payload.machine_guid,))

        with patch.dict(os.environ, AD_SETTINGS), patch.object(
            managed_ad, "authenticate_operator",
            side_effect=lambda name, pw: (OPERATOR_SID, "Domain fixture") if name == "fixture" and pw == "pw" else None,
        ), patch.object(managed_ad, "operator_allowed", return_value=True) as member:
            cli = TestClient(create_app(None, None, None, {}, enrolled_agents=True,
                                        corporate_signer=signer, unattended=True))
            login = "/v2/auth/ad/session"
            credentials = {"username": "fixture", "password": "pw"}
            self.assertEqual(cli.post(login, json={**credentials, "username": "ordinary"}).status_code, 401)
            self.assertEqual(cli.post(login, json={**credentials, "code": "123456"}).status_code, 401)
            setup = cli.post(login, json=credentials).json()
            self.assertNotIn("token", setup)
            code = totp_code(base64.b32decode(setup["totp_secret"]), int(time.time()) // 30)
            result = cli.post(login, json={**credentials, "code": code, "setup": setup["totp_setup"]})
            self.assertEqual(result.status_code, 200, result.text)
            operator = result.json()
            self.assertTrue(operator["profile"]["managed_ad"])
            self.assertEqual(cli.post(login, json={**credentials, "code": code}).status_code, 401)
            auth = {"Authorization": "Bearer " + operator["token"]}
            agent = {"Authorization": "Bearer " + "M" * 43}
            device_id = str(payload.machine_guid)
            self.assertEqual(cli.get("/v2/workspace", headers=auth).json()["rows"][0]["device_id"], device_id)
            transport = dict(machine_guid=device_id, yesdesk_id=payload.yesdesk_id,
                             endpoint_key=endpoint.public_key().public_bytes_raw().hex())
            identity_path = "/v2/agents/corporate-identity"
            self.assertEqual(cli.post(identity_path, headers=agent,
                                      json={**transport, "endpoint_key": "2" * 64}).status_code, 403)
            self.assertEqual(cli.post(identity_path, headers=agent, json=transport).status_code, 200)
            path = f"/v2/devices/{device_id}"
            self.assertEqual(cli.post(path + "/connection?mode=unattended", headers=auth).status_code, 200)

            def proof(purpose, nonce, grant=None):
                body = dict(operator=operator["profile"]["username"], mode="unattended",
                            connection_id=nonce, handshake=nonce.hex + uuid4().hex,
                            timestamp=int(time.time()), signature="0" * 128)
                if grant is not None:
                    body["handshake"] = grant[1]
                parsed = EndpointProof(**body)
                body["connection_id"] = str(nonce)
                body["signature"] = endpoint.sign(proof_bytes(
                    purpose, payload.machine_guid, parsed, token_hash(grant[0]) if grant else "",
                )).hex()
                if grant is not None:
                    body["grant"] = grant[0]
                return body

            grants = path + "/session-grants"
            for _ in range(2):
                nonce = uuid4()
                issue = proof("issue", nonce)
                response = cli.post(grants, headers=auth, json=issue)
                self.assertEqual(response.status_code, 201, response.text)
                token = response.json()["grant"], issue["handshake"]
                self.assertEqual(cli.post(grants, headers=auth, json=issue).status_code, 409)
                redeem = proof("redeem", nonce, token)
                self.assertEqual(cli.post(grants + "/redeem", json=redeem).status_code, 204)
                self.assertEqual(cli.post(grants + "/redeem", json=redeem).status_code, 403)
            status = proof("status", nonce, token)
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 204)
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE managed_device_leases SET valid_until=now()")
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 403)
            with psycopg.connect(database_url(), row_factory=dict_row) as db:
                self.assertTrue(register_managed(db, payload, ad_id, True, 1800))
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 204)
            member.return_value = False
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 403)
            self.assertEqual(cli.get("/v2/auth/me", headers=auth).status_code, 401)
            member.return_value = True
            self.assertEqual(cli.get("/v2/auth/me", headers=auth).status_code, 401)
            with psycopg.connect(database_url()) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM local_device_grants").fetchone(), (0,))
                self.assertEqual(db.execute("SELECT count(*) FROM corporate_access_policy").fetchone(), (0,))
