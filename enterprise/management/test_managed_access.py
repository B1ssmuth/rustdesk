import hashlib
import hmac
import json
import base64
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, PropertyMock, patch
from uuid import uuid4

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
import psycopg
from psycopg.rows import dict_row
import gssapi
import jwt

from app import create_app
from corporate_grants import EndpointProof, proof_bytes
from managed_enrollment import PATH, KerberosDenied, KerberosEnvelope, ManagedEnrollment, authenticate, install_route
from local_auth import local_session_hash, token_hash, totp_code
import managed_ad
from migrate import migrate
from settings import database_url


COMPUTER_SID = "S-1-5-21-99-98-97-101"
OPERATOR_SID = "S-1-5-21-99-98-97-102"
AD_SETTINGS = {"YESDESK_MANAGED_ACCESS": "domain", "YESDESK_AD_BASE": "DC=mcm,DC=ru"}


def machine_payload(endpoint_key="1" * 64):
    return ManagedEnrollment(endpoint_key=endpoint_key,machine_guid=uuid4(), hostname="MANAGED-PC", fqdn="managed-pc.mcm.ru",
                          computer_sid=COMPUTER_SID, yesdesk_id="10203040", token_hash=token_hash("M" * 43),
                             sent_at=int(time.time()), request_id=uuid4())


class ManagedKerberosTests(unittest.TestCase):
    def setUp(self):
        self.payload = machine_payload()
        self.envelope = KerberosEnvelope(ticket="dGlja2V0", sealed="c2VhbGVk")
        self.context = Mock(complete=True, mech=gssapi.MechType.kerberos, initiator_name="MANAGED-PC$@MCM.RU")
        self.context.step.return_value = None
        self.context.unwrap.return_value = Mock(
            encrypted=True, qop=0, message=self.payload.model_dump_json().encode(),
        )
        self.acceptor = Mock()
        self.enterContext(patch("managed_enrollment.gssapi.SecurityContext", return_value=self.context))

    def test_one_leg_kerberos_binds_machine_account_and_confidential_payload(self):
        self.assertEqual(authenticate(self.acceptor, self.envelope), ("MANAGED-PC$", self.payload))
        self.context.step.assert_called_once_with(b"ticket")
        self.context.unwrap.assert_called_once_with(b"sealed")

    def test_mismatched_identity_non_private_payload_and_stale_request_are_denied(self):
        for invalid_name, stage in (
            ("MANAGED-PC@MCM.RU", "machine_principal"),
            ("MANAGED-PC$@OTHER.RU", "machine_principal"),
            ("OTHER-PC$@MCM.RU", "hostname_binding"),
        ):
            with self.subTest(invalid_name=invalid_name):
                self.context.initiator_name = invalid_name
                with self.assertRaisesRegex(KerberosDenied, f"^{stage}$"):
                    authenticate(self.acceptor, self.envelope)
        self.context.initiator_name = "MANAGED-PC$@MCM.RU"
        message = self.context.unwrap.return_value
        for encrypted, qop in ((False, 0), (True, 1)):
            with self.subTest(encrypted=encrypted, qop=qop):
                message.encrypted, message.qop = encrypted, qop
                with self.assertRaisesRegex(KerberosDenied, "^privacy$"):
                    authenticate(self.acceptor, self.envelope)
        message.encrypted, message.qop = True, 0
        message.message = self.payload.model_copy(
            update={"sent_at": self.payload.sent_at - 61},
        ).model_dump_json().encode()
        with self.assertRaisesRegex(KerberosDenied, "^freshness$") as stale:
            authenticate(self.acceptor, self.envelope)
        self.assertEqual(stale.exception.skew, "behind")
        message.message = self.payload.model_copy(
            update={"sent_at": self.payload.sent_at + 120},
        ).model_dump_json().encode()
        with self.assertRaises(KerberosDenied) as future:
            authenticate(self.acceptor, self.envelope)
        self.assertEqual(future.exception.skew, "ahead")

    def test_context_must_complete_with_kerberos_and_no_reply(self):
        for complete, mech, reply, stage in (
            (False, gssapi.MechType.kerberos, None, "context_incomplete"),
            (False, gssapi.MechType.kerberos, b"continue", "context_incomplete"),
            (True, gssapi.MechType.kerberos, b"ap-rep", "unexpected_acceptor_token"),
            (True, gssapi.OID.from_int_seq("1.3.6.1.5.5.2"), None, "wrong_mechanism"),
        ):
            with self.subTest(stage=stage, reply=reply):
                self.context.complete = complete
                self.context.mech = mech
                self.context.step.return_value = reply
                with self.assertRaisesRegex(KerberosDenied, f"^{stage}$"):
                    authenticate(self.acceptor, self.envelope)
        self.context.unwrap.assert_not_called()

    def assert_http_denial(self, envelope, log_fields):
        app = FastAPI()
        get_db = Mock()
        install_route(app, get_db, self.acceptor, 60)
        with patch.object(managed_ad, "computer_scope") as computer_scope, self.assertLogs("uvicorn.error") as logs:
            response = TestClient(app).post(PATH, json=envelope)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"detail": "machine_authentication_failed"})
        self.assertEqual([record.getMessage() for record in logs.records], [
            f"managed_enroll outcome=kerberos_denied {log_fields}",
        ])
        self.assertIsNone(logs.records[0].exc_info)
        computer_scope.assert_not_called()
        get_db.assert_not_called()

    def test_error_token_does_not_hide_deferred_gss_accept_failure(self):
        error = gssapi.exceptions.GSSError(1 << 16, 123, token=b"private-error-token")
        self.context.step.return_value = error.token
        with patch.object(type(self.context), "complete", new_callable=PropertyMock, create=True) as complete:
            complete.side_effect = error
            self.assert_http_denial(self.envelope.model_dump(), "stage=gss_accept gss_major=65536 gss_minor=123")
            complete.assert_called_once_with()
        self.context.unwrap.assert_not_called()

    def test_unwrap_failure_logs_only_gss_codes(self):
        self.context.unwrap.side_effect = gssapi.exceptions.GSSError(6 << 16, 456, token=b"private-error-token")
        self.assert_http_denial(self.envelope.model_dump(), "stage=gss_unwrap gss_major=393216 gss_minor=456")

    def test_malformed_requests_log_only_the_failed_stage(self):
        self.context.unwrap.return_value.message = b"private-invalid-json"
        for envelope, stage in (
            ({"ticket": "private-ticket"}, "envelope"),
            ({"ticket": "private-ticket", "sealed": self.envelope.sealed}, "ticket_base64"),
            ({"ticket": self.envelope.ticket, "sealed": "private-sealed"}, "sealed_base64"),
            (self.envelope.model_dump(), "payload"),
        ):
            with self.subTest(stage=stage):
                self.assert_http_denial(envelope, f"stage={stage}")


class ManagedDirectoryTests(unittest.TestCase):
    def test_workstation_policy_excludes_nested_infrastructure_ous(self):
        for infrastructure in ("Windows Servers", "NAS Storage", "Hyper-V", "ESXi", "Domain Controllers"):
            with self.subTest(infrastructure=infrastructure):
                self.assertFalse(managed_ad.workstation_policy_ou(["Workstations", infrastructure, "Nested"]))
        self.assertTrue(managed_ad.workstation_policy_ou(["Workstations", "Branch"]))

    def test_operator_identity_normalizes_single_valued_ldap_attributes(self):
        raw = {
            "objectSid": [bytes.fromhex(managed_ad.sid_filter(OPERATOR_SID).replace("\\", ""))],
            "sAMAccountName": [b"Fixture.User"],
            "displayName": ["Иван Иванов".encode("utf-8")],
        }
        directory = Mock()
        entry = {"dn": "CN=Fixture,DC=mcm,DC=ru", "raw_attributes": raw}
        with patch.dict(os.environ, AD_SETTINGS), patch.object(
            managed_ad, "read_directory", side_effect=lambda read, **_: read(directory, managed_ad.DOMAIN_DN, []),
        ), patch.object(managed_ad, "entitlement_entries", return_value=[entry]), patch.object(
            managed_ad, "security_roles", return_value={"workstations"},
        ):
            self.assertEqual(managed_ad.operator_lookup("(sAMAccountName=fixture.user)"),
                             ((OPERATOR_SID, "Иван Иванов", "fixture.user"), {"workstations"}))
            raw["displayName"] = []
            self.assertEqual(managed_ad.operator_lookup("(sAMAccountName=fixture.user)"),
                             ((OPERATOR_SID, "fixture.user", "fixture.user"), {"workstations"}))
            raw["sAMAccountName"] = [b"fixture.user", b"other"]
            with self.assertRaises(managed_ad.DirectoryUnavailable):
                managed_ad.operator_lookup("(sAMAccountName=fixture.user)")

    def test_operator_roles_retries_without_caching_allow_or_deny(self):
        with patch.dict(os.environ, AD_SETTINGS), patch.object(
            managed_ad, "read_directory", side_effect=[
                OSError("LDAPS offline"), (None, {"workstations"}), None, (None, {"deployment"}),
            ],
        ) as directory:
            with self.assertRaisesRegex(managed_ad.DirectoryUnavailable, "^OSError$"):
                managed_ad.operator_roles(OPERATOR_SID)
            self.assertEqual(managed_ad.operator_roles(OPERATOR_SID), {"workstations"})
            self.assertEqual(managed_ad.operator_roles(OPERATOR_SID), set())
            self.assertEqual(managed_ad.operator_roles(OPERATOR_SID), {"deployment"})
            self.assertEqual(directory.call_count, 4)

    def test_operator_roles_resolve_security_groups_and_computed_membership_by_sid(self):
        def binary(sid):
            return bytes.fromhex(managed_ad.sid_filter(sid).replace(chr(92), ""))

        group_sid = binary("S-1-5-21-99-98-97-200")
        other_sid = binary("S-1-5-21-99-98-97-201")
        dn = "CN=Fixture,DC=mcm,DC=ru"
        directory = Mock(result={"result": 0})
        membership = [other_sid, group_sid]

        def search(base, query, *, attributes, **options):
            if "objectCategory=group" in query:
                self.assertEqual(base, managed_ad.DOMAIN_DN)
                self.assertIn(r"(sAMAccountName=deployment\28test\29)", query)
                self.assertIn("groupType:1.2.840.113556.1.4.803:=2147483648", query)
                raw = {"sAMAccountName": [b"Deployment(Test)"], "objectSid": [group_sid]}
            elif attributes == ["tokenGroups"]:
                self.assertEqual(base, dn)
                self.assertEqual(options["search_scope"], managed_ad.BASE)
                self.assertIn(managed_ad.ENABLED, query)
                self.assertIn(f"(objectSid={managed_ad.sid_filter(OPERATOR_SID)})", query)
                raw = {"tokenGroups": membership}
            else:
                self.assertIn(managed_ad.ENABLED, query)
                raw = {"objectSid": [binary(OPERATOR_SID)], "sAMAccountName": [b"fixture"]}
            directory.response = [dict(type="searchResEntry", dn=dn, raw_attributes=raw)]

        directory.search.side_effect = search
        with patch.dict(os.environ, {**AD_SETTINGS, "YESDESK_AD_DEPLOYMENT_GROUP": "Deployment(Test)"}), patch.object(
            managed_ad, "read_directory", side_effect=lambda read, **_: read(directory, managed_ad.DOMAIN_DN, []),
        ):
            self.assertEqual(managed_ad.operator_roles(OPERATOR_SID), {"deployment"})
            membership.remove(group_sid)
            self.assertEqual(managed_ad.operator_roles(OPERATOR_SID), set())
            membership.clear()
            with self.assertRaises(managed_ad.DirectoryUnavailable):
                managed_ad.operator_roles(OPERATOR_SID)

    def test_three_security_groups_and_all_memberships(self):
        def binary(sid):
            return bytes.fromhex(managed_ad.sid_filter(sid).replace(chr(92), ""))

        group_sids = [binary(f"S-1-5-21-99-98-97-{n}") for n in range(200, 203)]
        groups = ["YESDesk-IT-Admins", "YESDesk-Deployment-Admins", "YESDesk-Server-Admins"]
        directory = Mock(result={"result": 0})

        def search(base, query, *, attributes, **options):
            if "objectCategory=group" in query:
                self.assertNotIn("old-files", query)
                directory.response = []
                for name, sid in zip(groups, group_sids):
                    self.assertIn(name.lower(), query)
                    directory.response.append(dict(type="searchResEntry", raw_attributes={
                        "sAMAccountName": [name.encode()], "objectSid": [sid]}))
            else:
                raw = ({"tokenGroups": membership} if attributes == ["tokenGroups"] else
                       {"objectSid": [binary(OPERATOR_SID)], "sAMAccountName": [b"fixture"]})
                directory.response = [dict(type="searchResEntry", dn="CN=Fixture,DC=mcm,DC=ru", raw_attributes=raw)]

        directory.search.side_effect = search
        with patch.dict(os.environ, {**AD_SETTINGS, "YESDESK_AD_WINDOWS_FILES_GROUP": "old-files"}, clear=True), patch.object(
            managed_ad, "read_directory", side_effect=lambda read, **_: read(directory, managed_ad.DOMAIN_DN, []),
        ):
            for mask in range(8):
                with self.subTest(mask=mask):
                    membership = [binary(OPERATOR_SID)] + [sid for i, sid in enumerate(group_sids) if mask & (1 << i)]
                    expected = {"workstations", "windows_terminal", "windows_files", "windows_security", "audit"} if mask & 1 else set()
                    if mask & 2:
                        expected.add("deployment")
                    if mask & 4:
                        expected.add("servers")
                    self.assertEqual(managed_ad.operator_roles(OPERATOR_SID), expected)

    def test_domain_rollout_requires_domain_root_without_workstation_ou(self):
        with patch.dict(os.environ, AD_SETTINGS, clear=True):
            self.assertEqual(managed_ad.rollout(), "domain")
            for base in ("OU=Workstations,DC=mcm,DC=ru", "DC=other,DC=ru"):
                with self.subTest(base=base), patch.dict(os.environ, {"YESDESK_AD_BASE": base}):
                    with self.assertRaises(ValueError):
                        managed_ad.rollout()

    def test_scope_uses_authenticated_identity_and_ad_device_classification(self):
        ad_id = uuid4()
        directory = Mock()

        def search(base, query, *, attributes, **_kwargs):
            self.assertEqual(base, AD_SETTINGS["YESDESK_AD_BASE"])
            self.assertIn("(objectCategory=computer)(objectClass=computer)", query)
            self.assertIn("(sAMAccountName=MANAGED-PC$)", query)
            self.assertIn("(dNSHostName=managed-pc.mcm.ru)", query)
            self.assertIn(managed_ad.sid_filter(COMPUTER_SID), query)
            self.assertIn(managed_ad.ENABLED, query)
            self.assertIn("userAccountControl:1.2.840.113556.1.4.803:=4096", query)
            self.assertCountEqual(attributes, ["objectGUID", "operatingSystem", "userAccountControl"])

        directory.search.side_effect = search
        cases = (
            ("workstation", "CN=Computers", [b"Windows 11 Pro"], [b"4096"], True),
            ("laptop", "OU=Laptops,OU=Branch", [b"Windows 10 Enterprise LTSC"], [b"69632"], True),
            ("similar OU name", "OU=Servers Support", [b"Windows 11 Pro"], [b"4096"], True),
            ("server outside server OU", "CN=Computers", [b"Windows Server 2022 Standard"], [b"4096"], False),
            ("server in nested OU", "OU=Database,OU=Servers,OU=Site", [b"Windows Server 2025"], [b"4096"], False),
            ("nested server OU overrides client OS", r"OU=Child,OU=Se\72VeRs,OU=Site",
             [b"Windows 11 Pro"], [b"4096"], False),
            ("domain controller OU overrides client OS", "OU=Domain Controllers",
             [b"Windows 11 Pro"], [b"4096"], False),
            ("domain controller account type", "CN=Computers", [b"Windows 11 Pro"], [b"8192"], False),
            ("conflicting server trust", "CN=Computers", [b"Windows 11 Pro"], [b"12288"], False),
            ("read-only domain controller", "CN=Computers", [b"Windows 11 Pro"], [b"67112960"], False),
            ("disabled computer", "CN=Computers", [b"Windows 11 Pro"], [b"4098"], False),
            ("missing account type", "CN=Computers", [b"Windows 11 Pro"], [], False),
            ("invalid account type", "CN=Computers", [b"Windows 11 Pro"], [b"unknown"], False),
            ("missing OS", "CN=Computers", [], [b"4096"], False),
            ("unknown OS", "CN=Computers", [b"Windows"], [b"4096"], False),
            ("non-Windows OS", "CN=Computers", [b"Ubuntu 24.04"], [b"4096"], False),
            ("ambiguous OS", "CN=Computers", [b"Windows 11 Pro", b"Windows Server"], [b"4096"], False),
        )
        with patch.dict(os.environ, AD_SETTINGS), patch.object(
            managed_ad, "read_directory",
            side_effect=lambda read, **_: read(directory, AD_SETTINGS["YESDESK_AD_BASE"], []),
        ) as read_directory:
            for name, parent, os_values, controls, allowed in cases:
                with self.subTest(name=name):
                    directory.response = [{
                        "type": "searchResEntry",
                        "dn": f"CN=MANAGED-PC,{parent},DC=mcm,DC=ru",
                        "raw_attributes": {
                            "objectGUID": [ad_id.bytes_le],
                            "operatingSystem": os_values,
                            "userAccountControl": controls,
                        },
                    }]
                    self.assertEqual(managed_ad.computer_scope("MANAGED-PC$", "managed-pc.mcm.ru", COMPUTER_SID),
                                     (ad_id, allowed))
            directory.response = []
            self.assertIsNone(managed_ad.computer_scope("MANAGED-PC$", "managed-pc.mcm.ru", COMPUTER_SID))
            read_directory.side_effect = OSError("LDAPS unavailable")
            self.assertIsNone(managed_ad.computer_scope("MANAGED-PC$", "managed-pc.mcm.ru", COMPUTER_SID))
            read_directory.reset_mock()
            self.assertIsNone(managed_ad.computer_scope("MANAGED-PC$", "managed-pc.other.ru", COMPUTER_SID))
            read_directory.assert_not_called()


@unittest.skipUnless(os.environ.get("YESDESK_INTEGRATION") == "1", "Requires disposable PostgreSQL")
class ManagedAccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if psycopg.conninfo.conninfo_to_dict(database_url()).get("dbname") != "yesdesk_enterprise_test":
            raise ValueError("Use the disposable yesdesk_enterprise_test database for this suite")
        migrate()

    def verify_native_jobs(self, cli, device_id, auth, agent, member):
        route = f"/v2/devices/{device_id}/native-windows"
        agent_route = f"/v2/agents/{device_id}/native-windows"
        nonce = "e" * 48

        def poll():
            response = cli.post(agent_route + "/poll", headers=agent, json={"nonce": nonce})
            self.assertEqual(response.status_code, 200, response.text)
            return response.json()["job"]

        def queue(operation="process_list", **kwargs):
            marker = {"operator_paths": True} if operation.startswith("file_") else {}
            return cli.post(route + "/jobs", headers=auth, json={"operation": operation, **marker, **kwargs})

        def enqueue(operation="process_list", **kwargs):
            response = queue(operation, **kwargs)
            self.assertEqual(response.status_code, 201, response.text)
            return response.json()["id"]

        self.assertEqual(cli.get(route, headers=auth).json()["status"], "unsupported")
        self.assertEqual(queue().status_code, 409)
        self.assertEqual(cli.post(f"/v2/agents/{uuid4()}/native-windows/poll", headers=agent,
                                  json={"nonce": nonce}).status_code, 403)
        self.assertIsNone(poll())
        self.assertEqual(cli.get(route, headers=auth).json()["status"], "ready")
        self.assertEqual(queue("shell", arguments={"command": "ignored"}).status_code, 422)
        self.assertEqual(queue("process_stop", arguments={"pid": 42, "started": "20260101000000000000"})
                         .status_code, 422)
        self.assertEqual(queue("process_stop", confirmed=True, arguments={"pid": 4, "started": "20260101000000000000"})
                         .status_code, 422)
        self.assertEqual(queue("events_security").status_code, 403)
        self.assertEqual(queue("power_shutdown", confirmed=True).status_code, 403)

        job = enqueue()
        self.assertEqual(enqueue(), job, "queued reads share the same job")
        wrong_endpoint = f"/v2/devices/{uuid4()}/native-windows/jobs/{job}"
        self.assertEqual(cli.get(wrong_endpoint, headers=auth).status_code, 404)
        bundle = poll()
        raw = base64.b64decode(bundle["payload"])
        proof = hmac.new(b"M" * 43, b"YES Desk native job v1\n" + raw, hashlib.sha256).hexdigest()
        self.assertEqual(bundle["mac"], proof)
        task = json.loads(raw)
        self.assertEqual((task["id"], task["device_id"], task["operator_sid"], task["nonce"]),
                         (job, device_id, OPERATOR_SID, nonce))
        self.assertEqual(task["operation"], "process_list")
        self.assertEqual(enqueue(), job, "running reads share the same job")
        self.assertIsNone(poll())
        self.assertEqual(cli.delete(route + "/jobs/" + job, headers=auth).status_code, 409)
        report = agent_route + "/jobs/" + job + "/result"
        outcome = {"outcome": "completed", "data": {"rows": []}}
        self.assertEqual(cli.post(report, headers=agent, json={**outcome, "nonce": "f" * 48}).status_code, 403)
        self.assertEqual(cli.post(report, headers=agent, json={**outcome, "nonce": nonce}).status_code, 200)
        self.assertEqual(cli.post(report, headers=agent, json={**outcome, "nonce": nonce}).status_code, 200)
        self.assertEqual(cli.get(route + "/jobs/" + job, headers=auth).json()["state"], "completed")

        job = enqueue()
        self.assertEqual(cli.delete(route + "/jobs/" + job, headers=auth).json()["state"], "cancelled")
        self.assertIsNone(poll())
        job = enqueue()
        with psycopg.connect(database_url()) as db:
            db.execute("UPDATE native_windows_jobs SET expires_at=now()-interval '1 second' WHERE id=%s", (job,))
        self.assertIsNone(poll())
        self.assertEqual(cli.get(route + "/jobs/" + job, headers=auth).json()["state"], "expired")

        with patch.dict(os.environ, {"YESDESK_WINDOWS_SERVICE_NAMES": "Example"}):
            service_job = enqueue("service_list")
            self.assertIsNotNone(poll())
            service = dict(name="Example", display="Example service", description="Fixture",
                           status="Running", mode="Automatic")
            self.assertEqual(cli.post(agent_route + f"/jobs/{service_job}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {"rows": [service], "truncated": False},
            }).status_code, 200)
            result = cli.get(route + f"/jobs/{service_job}", headers=auth).json()["result"]
            self.assertEqual(result, {"rows": [service], "truncated": False, "allowed": ["example"]})

        self.assertEqual(queue("service_mode", confirmed=True,
                               arguments={"service": "Example", "mode": "Manual"}).status_code, 409)
        agent = {**agent, "X-Yesdesk-Native-Protocol": "2", "X-Yesdesk-Agent-Software": "1",
                 "X-Yesdesk-Agent-Files": "4", "X-Yesdesk-Operator-Admin": "1"}
        self.assertIsNone(poll())
        with patch.dict(os.environ, {"YESDESK_WINDOWS_SERVICE_NAMES": ""}):
            service_job = enqueue("service_list")
            self.assertIsNotNone(poll())
            response = cli.post(agent_route + f"/jobs/{service_job}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {"rows": [
                    {"name": "Example", "manageable": True}, {"name": "WinDefend", "manageable": False},
                    {"name": "Unknown"},
                ]},
            })
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(cli.get(route + f"/jobs/{service_job}", headers=auth).json()["result"]["allowed"],
                             ["example"])
            service = enqueue("service_mode", confirmed=True, arguments={"service": "Example", "mode": "DelayedAuto"})
            self.assertEqual(cli.delete(route + "/jobs/" + service, headers=auth).json()["state"], "cancelled")
            service = enqueue("service_start", confirmed=True, arguments={"service": "Example"})
            self.assertIsNotNone(poll())
            response = cli.post(agent_route + f"/jobs/{service}/result", headers=agent, json={
                "nonce": nonce, "outcome": "failed", "code": "service_disabled", "windows_error": 1058,
            })
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(cli.get(route + f"/jobs/{service}", headers=auth).json()["result"],
                             {"code": "service_disabled", "windows_error": 1058})
        previous_agent = agent
        agent = {**agent, "X-Yesdesk-Maintenance": "1"}
        self.assertIsNone(poll())
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            key = ec.generate_private_key(ec.SECP256R1())
            key_file = directory / "maintenance.pem"
            key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                    serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
            policy_file = directory / "maintenance.json"
            policy_file.write_text(json.dumps({device_id: {"example": ["service_start"]}}))
            with patch.dict(os.environ, {"YESDESK_MAINTENANCE_SIGNING_KEY_FILE": str(key_file),
                                         "YESDESK_MAINTENANCE_POLICY_FILE": str(policy_file),
                                         "YESDESK_WINDOWS_SERVICE_NAMES": ""}):
                self.assertEqual(queue("service_stop", maintenance=True, confirmed=True,
                                       arguments={"service": "Example"}).status_code, 403)
                service = enqueue("service_start", maintenance=True, confirmed=True,
                                  arguments={"service": "Example"})
                envelope = json.loads(base64.b64decode(poll()["payload"]))
                signed = envelope["arguments"]["maintenance_ticket"]
                raw = base64.b64decode(signed["payload"])
                key.public_key().verify(base64.b64decode(signed["signature"]), raw, ec.ECDSA(hashes.SHA256()))
                task = json.loads(raw)
                self.assertEqual(task["id"], service)
                self.assertEqual(task["operator_sid"], OPERATOR_SID)
                self.assertEqual(task["arguments"], {"service": "Example"})
                result = {"nonce": nonce, "outcome": "completed", "data": {"changed": True,
                          "service_result": {"changed": True}, "executor_sid": "S-1-5-18", "executor_context": "maintenance"}}
                self.assertEqual(cli.post(agent_route + f"/jobs/{service}/result", headers=agent, json=result).status_code, 200)
                revoked = enqueue("service_start", maintenance=True, confirmed=True, arguments={"service": "Example"})
                policy_file.write_text("{}")
                self.assertIsNone(poll())
                self.assertEqual(cli.get(route + f"/jobs/{revoked}", headers=auth).json()["state"], "cancelled")
        agent = previous_agent
        self.assertIsNone(poll())

        restart = enqueue("process_restart", confirmed=True,
                          arguments={"pid": 42, "started": "20260101000000000000"})
        restart_args = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
        self.assertIs(restart_args["operator_context"], True)
        report = agent_route + f"/jobs/{restart}/result"
        invalid = {"nonce": nonce, "outcome": "completed", "data": {"restarted": True, "pid": True}}
        self.assertEqual(cli.post(report, headers=agent, json=invalid).status_code, 422)
        self.assertEqual(cli.post(report, headers=agent, json={
            **invalid, "data": {"restarted": True, "pid": 43},
        }).status_code, 200)

        priority = {"pid": 42, "started": "20260101000000000000", "priority": "above_normal"}
        self.assertEqual(queue("process_priority", arguments=priority).status_code, 422)
        self.assertEqual(queue("process_priority", confirmed=True,
                               arguments=priority | {"priority": "unknown"}).status_code, 422)
        priority_job = enqueue("process_priority", confirmed=True, arguments=priority)
        self.assertEqual(json.loads(base64.b64decode(poll()["payload"]))["arguments"],
                         priority | {"operator_context": True})
        self.assertEqual(cli.post(agent_route + f"/jobs/{priority_job}/result", headers=agent, json={
            "nonce": nonce, "outcome": "failed", "code": "windows_permission",
        }).status_code, 200)

        with patch.dict(os.environ, {"YESDESK_AGENT_POWER_ENABLED": "1"}):
            power = enqueue("power_restart", confirmed=True)
            self.assertIsNotNone(poll())
            response = cli.post(agent_route + f"/jobs/{power}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed",
                "data": {"scheduled": True, "seconds": 45, "restart": True},
            })
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(cli.get(route + "/jobs/" + power, headers=auth).json()["state"], "scheduled")
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE native_windows_jobs SET scheduled_at=now()-interval '10 seconds' WHERE id=%s",
                           (power,))
            response = cli.post("/v2/agents/monitoring", headers=agent, json={
                "machine_guid": device_id, "uptime_seconds": 1,
                "booted_at": datetime.now(timezone.utc).isoformat(),
                "gpus": [], "mac_addresses": [], "disks": [],
            })
            self.assertEqual(response.status_code, 200, response.text)
            observed = cli.get(route + "/jobs/" + power, headers=auth).json()
            self.assertEqual(observed["state"], "completed")
            self.assertTrue(observed["result"]["restart_observed"])

        self.assertEqual(queue("diagnostics", arguments={"category": "network"}).status_code, 409)
        with psycopg.connect(database_url()) as db:
            db.execute("UPDATE devices SET metadata=metadata || '{\"agent_version\":\"4.5.7\"}'::jsonb WHERE id=%s",
                       (device_id,))
        self.assertEqual(queue("diagnostics", arguments={"category": "arbitrary"}).status_code, 422)
        self.assertEqual(queue("diagnostics", arguments={"category": "network", "host": "outside"}).status_code, 422)
        diagnostic = enqueue("diagnostics", arguments={"category": "network"})
        self.assertIsNotNone(poll())
        response = cli.post(agent_route + f"/jobs/{diagnostic}/result", headers=agent, json={
            "nonce": nonce, "outcome": "completed", "data": {"rows": [], "truncated": False},
        })
        self.assertEqual(response.status_code, 200, response.text)

        self.assertEqual(queue("service_pause", arguments={"service": "Example"}).status_code, 422)
        pause = enqueue("service_pause", confirmed=True, arguments={"service": "Example"})
        self.assertIsNotNone(poll())
        self.assertEqual(cli.post(agent_route + f"/jobs/{pause}/result", headers=agent, json={
            "nonce": nonce, "outcome": "failed", "code": "service_state",
        }).status_code, 200)

        with patch.dict(os.environ, {"YESDESK_AGENT_POWER_ENABLED": "1"}):
            self.assertEqual(queue("power_shutdown", confirmed=True, arguments={"seconds": 301}).status_code, 422)
            shutdown = enqueue("power_shutdown", confirmed=True, arguments={"seconds": 120})
            self.assertIsNotNone(poll())
            report = agent_route + f"/jobs/{shutdown}/result"
            completion = {"nonce": nonce, "outcome": "completed",
                          "data": {"scheduled": True, "seconds": 45, "restart": False}}
            self.assertEqual(cli.post(report, headers=agent, json=completion).status_code, 422)
            completion["data"]["seconds"] = 120
            self.assertEqual(cli.post(report, headers=agent, json=completion).status_code, 200)
            self.assertEqual(cli.get(route + f"/jobs/{shutdown}", headers=auth).json()["state"], "scheduled")
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE native_windows_jobs SET expires_at=now()-interval '1 second' WHERE id=%s",
                           (shutdown,))
            self.assertEqual(cli.get(route + f"/jobs/{shutdown}", headers=auth).json()["state"], "unconfirmed")

        target = "a" * 64
        agent = {**agent, "X-Yesdesk-Native-Protocol": "", "X-Yesdesk-Agent-Software": "",
                 "X-Yesdesk-Agent-Files": ""}
        self.assertIsNone(poll())
        self.assertEqual(queue("print_cancel", confirmed=True, arguments={"target": target}).status_code, 409)
        agent = {**agent, "X-Yesdesk-Native-Protocol": "2", "X-Yesdesk-Agent-Software": "",
                 "X-Yesdesk-Agent-Files": ""}
        self.assertIsNone(poll())
        self.assertTrue(cli.get(route, headers=auth).json()["extended"])
        self.assertEqual(queue("print_cancel", arguments={"target": target}).status_code, 422)
        self.assertEqual(queue("session_logoff", confirmed=True, arguments={
            "session": 1, "target": target, "message": "unexpected",
        }).status_code, 422)
        self.assertEqual(queue("session_notify", confirmed=True, arguments={
            "session": 0, "target": target, "message": "message",
        }).status_code, 422)

        with patch.dict(os.environ, {"YESDESK_WINDOWS_PING_NETWORKS": "10.10.0.0/16,2001:db8:20::/64",
                                     "YESDESK_WINDOWS_DNS_SUFFIXES": "corp.test"}):
            self.assertEqual(queue("network_ping", arguments={"target": "10.10.255.255"}).status_code, 403)
            self.assertEqual(queue("network_ping", arguments={"target": "192.0.2.1"}).status_code, 403)
            self.assertEqual(queue("network_dns", arguments={"target": "notcorp.test"}).status_code, 403)
            dns = enqueue("network_dns", arguments={"target": "NODE.CORP.TEST."})
            signed = json.loads(base64.b64decode(poll()["payload"]))
            self.assertEqual(signed["arguments"], {"target": "node.corp.test", "scope": "corp.test"})
            self.assertEqual(cli.post(agent_route + f"/jobs/{dns}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {"status": "Resolved", "addresses": ["10.10.0.2"]},
            }).status_code, 200)
            ping = enqueue("network_ping", arguments={"target": "2001:db8:20::1"})
            with patch.dict(os.environ, {"YESDESK_WINDOWS_PING_NETWORKS": ""}):
                self.assertIsNone(poll())
            self.assertEqual(cli.get(route + "/jobs/" + ping, headers=auth).json()["state"], "cancelled")

        lock_args = {"session": 4, "target": target}
        self.assertEqual(queue("session_lock", arguments=lock_args).status_code, 422)
        self.assertEqual(queue("session_lock", arguments=lock_args, confirmed=True).status_code, 409)
        before_lock = agent
        agent = {**agent, "X-Yesdesk-Session-Lock": "1", "X-Yesdesk-Operator-Admin": "1",
                 "X-Yesdesk-Agent-Software": "1", "X-Yesdesk-Agent-Files": "4"}
        self.assertIsNone(poll())
        self.assertTrue(cli.get(route, headers=auth).json()["session_lock"])
        locked = enqueue("session_lock", arguments=lock_args, confirmed=True)
        self.assertEqual(json.loads(base64.b64decode(poll()["payload"]))["arguments"], lock_args)
        self.assertEqual(cli.post(agent_route + f"/jobs/{locked}/result", headers=agent, json={
            "nonce": nonce, "outcome": "completed", "data": {"changed": False},
        }).status_code, 422)
        self.assertEqual(cli.post(agent_route + f"/jobs/{locked}/result", headers=agent, json={
            "nonce": nonce, "outcome": "completed", "data": {"changed": True},
        }).status_code, 200)
        agent = before_lock
        self.assertIsNone(poll())

        actions = [
            ("print_cancel", {"target": target}),
            ("session_disconnect", {"session": 4, "target": target}),
            ("session_logoff", {"session": 4, "target": target}),
            ("session_notify", {"session": 4, "target": target, "message": "Maintenance"}),
        ]
        for operation, args in actions:
            selected = enqueue(operation, confirmed=True, arguments=args)
            signed = json.loads(base64.b64decode(poll()["payload"]))
            self.assertEqual((signed["operation"], signed["arguments"]), (operation, args))
            self.assertEqual(cli.post(agent_route + f"/jobs/{selected}/result", headers=agent, json={
                "nonce": nonce, "outcome": "failed", "code": "result_unconfirmed",
            }).status_code, 200)
            self.assertEqual(cli.get(route + "/jobs/" + selected, headers=auth).json()["state"], "unconfirmed")

        old_roles = member.return_value
        try:
            member.return_value = {"workstations"}
            self.assertEqual(queue("software_candidates").status_code, 403)
            member.return_value = {"deployment"}
            self.assertEqual(queue("process_list").status_code, 403)
            candidate = enqueue("software_candidates")
            self.assertIsNotNone(poll())
            msi_code = "23170f69-40c1-2702-2301-000001000000"
            exe_target = "b" * 64
            rows = [
                {"target": target, "name": "Fixture MSI", "version": "1.0", "publisher": "Fixture",
                 "kind": "msi", "product_code": msi_code},
                {"target": exe_target, "name": "Fixture EXE", "version": "1.0", "publisher": "Fixture",
                 "kind": "exe", "product_code": None},
            ]
            self.assertEqual(cli.post(agent_route + f"/jobs/{candidate}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {"rows": rows},
            }).status_code, 200)
            choices = cli.get(route + "/jobs/" + candidate, headers=auth).json()["result"]
            self.assertEqual(choices["candidate_job"], candidate)
            msi_args = {"target": target, "candidate_job": candidate}
            self.assertEqual(queue("software_remove", arguments=msi_args).status_code, 422)
            self.assertEqual(queue("software_remove", confirmed=True, arguments={
                **msi_args, "command": "ignored",
            }).status_code, 422)
            with patch("native_windows.known_gpsi", return_value=True):
                self.assertEqual(queue("software_remove", confirmed=True, arguments=msi_args).status_code, 409)
            self.assertEqual(queue("software_remove", confirmed=True, arguments=msi_args).status_code, 409)
            agent = {**agent, "X-Yesdesk-Agent-Software": "1", "X-Yesdesk-Agent-Files": "4",
                     "X-Yesdesk-Operator-Admin": "1"}
            self.assertIsNone(poll())
            removal = enqueue("software_remove", confirmed=True, arguments=msi_args)
            signed = json.loads(base64.b64decode(poll()["payload"]))
            self.assertEqual(signed["arguments"], {"target": target, "operator_context": True})
            report = agent_route + f"/jobs/{removal}/result"
            result = {"removed": True, "exit_code": 3010, "timed_out": False, "reboot_required": True}
            self.assertEqual(cli.post(report, headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": result,
            }).status_code, 200)
            self.assertEqual(cli.get(route + "/jobs/" + removal, headers=auth).json()["state"], "scheduled")
            inventory = {
                "machine_guid": device_id, "uptime_seconds": 1, "software_scanned": True,
                "software_identity_version": 1, "programs": [], "programs_truncated": True,
                "booted_at": datetime.now(timezone.utc).isoformat(), "gpus": [], "mac_addresses": [], "disks": [],
            }
            self.assertEqual(cli.post("/v2/agents/monitoring", headers=agent, json=inventory).status_code, 200)
            self.assertEqual(cli.get(route + "/jobs/" + removal, headers=auth).json()["state"], "scheduled")
            self.assertEqual(cli.post("/v2/agents/monitoring", headers=agent,
                                      json={**inventory, "programs_truncated": False}).status_code, 200)
            observed = cli.get(route + "/jobs/" + removal, headers=auth).json()
            self.assertEqual(observed["state"], "completed")
            self.assertTrue(observed["result"]["inventory_confirmed"])
            exe = enqueue("software_remove", confirmed=True, arguments={"target": exe_target, "candidate_job": candidate})
            self.assertIsNotNone(poll())
            self.assertEqual(cli.post(agent_route + f"/jobs/{exe}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {
                    "removed": False, "exit_code": None, "timed_out": True, "reboot_required": False,
                },
            }).status_code, 200)
            history = cli.get(route + "/software-history", headers=auth).json()["rows"]
            self.assertEqual([(row["product"]["kind"], row["state"]) for row in history],
                             [("exe", "unconfirmed"), ("msi", "completed")])
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE native_windows_jobs SET created_at=now()-interval '11 minutes' WHERE id=%s", (exe,))
            with TemporaryDirectory() as storage, patch.dict(os.environ, {"YESDESK_SOFTWARE_STORAGE": storage}):
                private = Path(storage) / "private"
                private.mkdir()
                installer = b"fixture package bytes"
                digest = hashlib.sha256(installer).hexdigest()
                (private / (digest + ".msi")).write_bytes(installer)
                package = uuid4()
                metadata = dict(name="Fixture MSI", publisher="Fixture", version="24.0.37.92",
                                architecture="x64", product_code=msi_code, upgrade_code=str(uuid4()))
                with psycopg.connect(database_url()) as db:
                    db.execute("""INSERT INTO agent_software_packages
                                  (id,sha256,size_bytes,filename,kind,metadata,signature,uploaded_by)
                                  VALUES (%s,%s,%s,'fixture.msi','msi',%s::jsonb,'verified','fixture')""",
                               (package, digest, len(installer), json.dumps(metadata)))
                args = {"package": str(package)}
                agent = {**agent, "X-Yesdesk-Agent-Software": "", "X-Yesdesk-Agent-Files": ""}
                self.assertIsNone(poll())
                self.assertEqual(queue("software_install", confirmed=True, arguments=args).status_code, 409)
                agent = {**agent, "X-Yesdesk-Agent-Software": "1"}
                self.assertIsNone(poll())
                self.assertEqual(queue("software_install", arguments=args).status_code, 422)
                job = enqueue("software_install", confirmed=True, arguments=args)
                signed = json.loads(base64.b64decode(poll()["payload"]))
                self.assertEqual(signed["arguments"]["sha256"], digest)
                self.assertIsNone(poll())
                job_route = agent_route + f"/jobs/{job}"
                self.assertEqual(cli.get(job_route + "/installer", headers={
                    **agent, "X-Yesdesk-Job-Nonce": "1" * 48,
                }).status_code, 403)
                downloaded = cli.get(job_route + "/installer", headers={**agent, "X-Yesdesk-Job-Nonce": nonce})
                self.assertEqual(downloaded.status_code, 200, downloaded.text)
                self.assertEqual(downloaded.content, installer)
                self.assertEqual(cli.post(job_route + "/installer-progress", headers=agent, json={
                    "nonce": nonce, "received": 4,
                }).status_code, 200)
                self.assertEqual(cli.get(route + "/jobs/" + job, headers=auth).json()["received"], 4)
                start = job_route + "/installer-start"
                member.return_value = {"workstations"}
                self.assertEqual(cli.post(start, headers=agent, json={"nonce": nonce}).status_code, 403)
                member.return_value = {"workstations", "deployment"}
                permit = cli.post(start, headers=agent, json={"nonce": nonce})
                self.assertEqual(permit.status_code, 200, permit.text)
                self.assertEqual(cli.post(start, headers=agent, json={"nonce": nonce}).status_code, 403)
                self.assertEqual(cli.post(job_route + "/result", headers=agent, json={
                    "nonce": nonce, "outcome": "completed", "data": {
                        "installed": True, "exit_code": 3010, "timed_out": False, "reboot_required": True,
                    },
                }).status_code, 200)
                self.assertEqual(cli.get(route + "/jobs/" + job, headers=auth).json()["state"], "scheduled")
                self.assertEqual(cli.post("/v2/agents/monitoring", headers=agent, json={
                    **inventory, "programs_truncated": False, "programs": [
                        {"name": "Fixture MSI", "version": "24.0.37", "publisher": "Fixture",
                         "product_code": msi_code, "registry_view": "64"},
                    ],
                }).status_code, 200)
                final = cli.get(route + "/jobs/" + job, headers=auth).json()
                self.assertEqual(final["state"], "completed")
                self.assertTrue(final["result"]["inventory_confirmed"])
                self.assertTrue(final["result"]["reboot_required"])
                key_file = Path(storage) / "maintenance.pem"
                key_file.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
                agent_before_msi_maintenance = agent
                agent = {**agent, "X-Yesdesk-Agent-Files": "4", "X-Yesdesk-Operator-Admin": "1",
                         "X-Yesdesk-Maintenance": "2"}
                self.assertIsNone(poll())
                with patch.dict(os.environ, {"YESDESK_MAINTENANCE_SIGNING_KEY_FILE": str(key_file)}):
                    candidate = enqueue("software_candidates")
                    self.assertIsNotNone(poll())
                    self.assertEqual(cli.post(agent_route + f"/jobs/{candidate}/result", headers=agent, json={
                        "nonce": nonce, "outcome": "completed", "data": {"rows": [{**rows[0], "version": "24.0.37"}]},
                    }).status_code, 200)
                    msi_args = {"target": target, "candidate_job": candidate}
                    self.assertEqual(queue("software_remove", confirmed=True, maintenance=True,
                                           arguments=msi_args).status_code, 403)
                    response = cli.post(route + "/removal-recipes", headers=auth,
                                        json={**msi_args, "ou_path": ["Managed"], "confirmed": True})
                    self.assertEqual(response.status_code, 201, response.text)
                    self.assertTrue(cli.get(route + f"/jobs/{candidate}", headers=auth)
                                    .json()["result"]["rows"][0]["maintenance"])
                    removal = enqueue("software_remove", confirmed=True, maintenance=True, arguments=msi_args)
                    outbound = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
                    ticket = outbound["maintenance_ticket"]
                    self.assertEqual(json.loads(base64.b64decode(ticket["payload"]))["arguments"],
                                     {"target": target, "kind": "msi"})
                    self.assertEqual(cli.post(agent_route + f"/jobs/{removal}/result", headers=agent, json={
                        "nonce": nonce, "outcome": "completed", "data": {
                            "removed": True, "exit_code": 0, "timed_out": False, "reboot_required": False,
                            "executor_sid": "S-1-5-18", "executor_context": "maintenance",
                        },
                    }).status_code, 200)
                    self.assertEqual(cli.get(route + f"/jobs/{removal}", headers=auth).json()["state"], "scheduled")
                    self.assertEqual(cli.post("/v2/agents/monitoring", headers=agent,
                                              json={**inventory, "programs_truncated": False}).status_code, 200)
                    self.assertEqual(cli.get(route + f"/jobs/{removal}", headers=auth).json()["state"], "completed")
                agent = agent_before_msi_maintenance
                self.assertIsNone(poll())
        finally:
            member.return_value = old_roles

        user_msi_roles = member.return_value
        previous_agent = agent
        try:
            member.return_value = {"workstations", "deployment"}
            agent = {**agent, "X-Yesdesk-Agent-Software": "1", "X-Yesdesk-Agent-Files": "4",
                     "X-Yesdesk-Operator-Admin": "1"}
            self.assertIsNone(poll())
            candidate = enqueue("software_candidates")
            self.assertIs(json.loads(base64.b64decode(poll()["payload"]))["arguments"]["operator_context"], True)
            personal = {"target": "d" * 64, "name": "Personal MSI", "version": "1.0", "publisher": "Fixture",
                        "kind": "msi", "product_code": str(uuid4()), "scope": "operator"}
            self.assertEqual(cli.post(agent_route + f"/jobs/{candidate}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {"rows": [personal]},
            }).status_code, 200)
            removal = enqueue("software_remove", confirmed=True,
                              arguments={"candidate_job": candidate, "target": personal["target"]})
            signed = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
            self.assertEqual(signed, {"target": personal["target"], "operator_context": True, "operator_product": True})
            self.assertEqual(cli.post(agent_route + f"/jobs/{removal}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed",
                "data": {"removed": True, "exit_code": 0, "timed_out": False, "reboot_required": False},
            }).status_code, 200)
            final = cli.get(route + f"/jobs/{removal}", headers=auth).json()
            self.assertEqual(final["state"], "completed")
            self.assertTrue(final["result"]["inventory_confirmed"])

            candidate = enqueue("software_candidates")
            self.assertIsNotNone(poll())
            appx = {**personal, "target": "e" * 64, "kind": "appx", "product_code": None,
                    "package_name": "Example.App_1.2.3.4_x64__8wekyb3d8bbwe"}
            report = agent_route + f"/jobs/{candidate}/result"
            self.assertEqual(cli.post(report, headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {"rows": [appx | {"scope": None}]},
            }).status_code, 422)
            self.assertEqual(cli.post(report, headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {"rows": [appx]},
            }).status_code, 200)
            result = cli.get(route + f"/jobs/{candidate}", headers=auth).json()["result"]
            self.assertEqual(result["rows"][0]["user_sid"], OPERATOR_SID)
            removal = enqueue("software_remove", confirmed=True,
                              arguments={"candidate_job": candidate, "target": appx["target"]})
            signed = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
            self.assertEqual(signed, {"target": appx["target"], "operator_context": True,
                                      "operator_product": True, "appx_product": True})
            self.assertEqual(cli.post(agent_route + f"/jobs/{removal}/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed",
                "data": {"removed": True, "exit_code": 0, "timed_out": False, "reboot_required": False},
            }).status_code, 200)
            with TemporaryDirectory() as temporary:
                approval_file = Path(temporary) / "approved.json"
                approval_file.write_text("{}")
                agent = {**agent, "X-Yesdesk-Approved-Removal": "1"}
                fingerprint = "c" * 64
                reviewed = {"name": "CPU-Z", "version": "1.0", "publisher": "Fixture",
                            "reason": "removal_approval_required", "approval_target": fingerprint}
                with patch.dict(os.environ, {"YESDESK_APPROVED_UNINSTALLERS_FILE": str(approval_file)}):
                    pending = enqueue("software_candidates")
                    self.assertTrue(json.loads(base64.b64decode(poll()["payload"]))["arguments"]["explain_approval"])
                    body = {"nonce": nonce, "outcome": "completed", "data": {"rows": [], "blocked": [reviewed]}}
                    self.assertEqual(cli.post(agent_route + f"/jobs/{pending}/result", headers=agent, json=body).status_code, 200)
                    self.assertEqual(queue("software_remove", confirmed=True, arguments={
                        "candidate_job": pending, "target": fingerprint,
                    }).status_code, 409)
                    agent = {**agent, "X-Yesdesk-Maintenance": "2", "X-Yesdesk-Removal-Recipes": "1"}
                    self.assertIsNone(poll())
                    pending = enqueue("software_candidates")
                    self.assertTrue(json.loads(base64.b64decode(poll()["payload"]))["arguments"]["approval_details"])
                    published_digest = "a" * 64
                    reviewed.update(image_sha256=published_digest, image_path=r"C:\Program Files\Fixture\uninstall.exe")
                    self.assertEqual(cli.post(agent_route + f"/jobs/{pending}/result", headers=agent, json=body).status_code, 200)
                    approval = {"candidate_job": pending, "target": fingerprint, "ou_path": ["Managed"],
                                "confirmed": True, "verified_sha256": published_digest}
                    approval_route = route + "/removal-recipes"
                    self.assertEqual(cli.post(approval_route, headers=auth,
                                              json={**approval, "verified_sha256": "f" * 64}).status_code, 422)
                    self.assertEqual(cli.post(approval_route, headers=auth,
                                              json={**approval, "ou_path": ["Unknown"]}).status_code, 409)
                    member.return_value = {"workstations"}
                    self.assertEqual(cli.post(approval_route, headers=auth, json=approval).status_code, 403)
                    member.return_value = {"workstations", "deployment"}
                    request = cli.post(approval_route, headers=auth, json=approval)
                    self.assertEqual(request.status_code, 201, request.text)
                    recipe_id = request.json()["id"]
                    catalog = cli.get("/v2/windows-removal-recipes", headers=auth).json()
                    self.assertTrue(any(row["id"] == recipe_id for row in catalog["rows"]))
                    approved_candidate = enqueue("software_candidates")
                    self.assertIsNotNone(poll())
                    self.assertEqual(cli.post(agent_route + f"/jobs/{approved_candidate}/result",
                                              headers=agent, json=body).status_code, 200)
                    removal_args = {"candidate_job": approved_candidate, "target": fingerprint}
                    self.assertEqual(queue("software_remove", confirmed=True, maintenance=True,
                                           arguments=removal_args).status_code, 403)
                    key = ec.generate_private_key(ec.SECP256R1())
                    key_file = Path(temporary) / "maintenance.pem"
                    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))
                    profiles = Path(temporary) / "profiles.json"
                    profiles.write_text(json.dumps({fingerprint: {"profile": "standalone-s", "sha256": published_digest}}))
                    restart_file = Path(temporary) / "restart.json"
                    restart_image = r"C:\Program Files\Fixture\Example.exe"
                    restart_file.write_text(json.dumps([{"ou_path": ["Managed"], "image": restart_image,
                                                        "sha256": published_digest}]))
                    with patch.dict(os.environ, {"YESDESK_MAINTENANCE_SIGNING_KEY_FILE": str(key_file),
                                                 "YESDESK_ELEVATED_UNINSTALLER_PROFILES_FILE": str(profiles),
                                                 "YESDESK_MANAGED_RESTART_FILE": str(restart_file)}):
                        removal = enqueue("software_remove", confirmed=True, maintenance=True, arguments=removal_args)
                        outbound = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
                        ticket = outbound["maintenance_ticket"]
                        signed = base64.b64decode(ticket["payload"])
                        key.public_key().verify(base64.b64decode(ticket["signature"]), signed, ec.ECDSA(hashes.SHA256()))
                        self.assertEqual(json.loads(signed)["arguments"],
                                         {"target": fingerprint, "kind": "exe", "profile": "standalone-s",
                                          "sha256": published_digest})
                        self.assertEqual(cli.post(agent_route + f"/jobs/{removal}/result", headers=agent, json={
                            "nonce": nonce, "outcome": "failed", "code": "windows_permission", "windows_error": 5,
                        }).status_code, 200)
                        args = {"pid": 42, "started": "20260101000000000000", "session": 2, "image": restart_image}
                        self.assertEqual(queue("process_restart", confirmed=True, maintenance=True,
                                               arguments={**args, "image": r"C:\fake.exe"}).status_code, 403)
                        managed_restart = enqueue("process_restart", confirmed=True, maintenance=True, arguments=args)
                        outbound = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
                        ticket = outbound["maintenance_ticket"]
                        self.assertEqual(json.loads(base64.b64decode(ticket["payload"]))["arguments"],
                                         {**args, "sha256": published_digest})
                        restarted = {"restarted": True, "pid": 43, "executor_sid": "S-1-5-18",
                                     "executor_context": "maintenance", "run_as_sid": OPERATOR_SID}
                        self.assertEqual(cli.post(agent_route + f"/jobs/{managed_restart}/result", headers=agent, json={
                            "nonce": nonce, "outcome": "completed", "data": restarted,
                        }).status_code, 200)
                        self.assertEqual(cli.get(route + f"/jobs/{managed_restart}", headers=auth).json()["result"],
                                         {"restarted": True, "pid": 43})
                        agent = {**agent, "X-Yesdesk-Maintenance": "3"}
                        self.assertIsNone(poll())
                        policy_route = "/v2/windows-maintenance-policies"
                        service = {"kind": "service", "target": "Example", "operations": ["service_stop"],
                                   "device_id": device_id, "confirmed": True}
                        member.return_value = {"workstations"}
                        self.assertEqual(cli.post(policy_route, headers=auth, json=service).status_code, 403)
                        member.return_value = {"workstations", "deployment"}
                        service_policy = cli.post(policy_route, headers=auth, json=service)
                        self.assertEqual(service_policy.status_code, 201, service_policy.text)
                        job = enqueue("service_stop", maintenance=True, confirmed=True,
                                      arguments={"service": "Example"})
                        service_id = service_policy.json()["id"]
                        self.assertEqual(cli.delete(f"{policy_route}/{service_id}", headers=auth).status_code, 200)
                        self.assertIsNone(poll())
                        self.assertEqual(cli.get(route + f"/jobs/{job}", headers=auth).json()["state"], "cancelled")
                        rows = cli.get(policy_route, headers=auth).json()["rows"]
                        self.assertTrue(any(row["id"] == service_id and row["revoked_by"] == row["approved_by"] and row["revoked_at"] for row in rows))

                        restart_policy = cli.post(policy_route, headers=auth, json={
                            "kind": "restart", "target": restart_image, "ou_path": ["Managed"], "confirmed": True,
                            "sha256": published_digest, "args_sha256": "f" * 64,
                        })
                        self.assertEqual(restart_policy.status_code, 201, restart_policy.text)
                        job = enqueue("process_restart", confirmed=True, maintenance=True, arguments=args)
                        ticket = json.loads(base64.b64decode(poll()["payload"]))["arguments"]["maintenance_ticket"]
                        self.assertEqual(json.loads(base64.b64decode(ticket["payload"]))["arguments"]["args_sha256"], "f" * 64)
                        self.assertEqual(cli.post(agent_route + f"/jobs/{job}/result", headers=agent, json={
                            "nonce": nonce, "outcome": "failed", "code": "restart_arguments",
                        }).status_code, 200)

                        inno = cli.post(approval_route, headers=auth, json={
                            **approval, "ou_path": None, "device_id": device_id,
                            "execution": "inno-silent", "dependency_sha256": "9" * 64,
                        })
                        self.assertEqual(inno.status_code, 201, inno.text)
                        removal = enqueue("software_remove", confirmed=True, maintenance=True, arguments=removal_args)
                        ticket = json.loads(base64.b64decode(poll()["payload"]))["arguments"]["maintenance_ticket"]
                        self.assertEqual(json.loads(base64.b64decode(ticket["payload"]))["arguments"],
                                         {"target": fingerprint, "kind": "exe", "profile": "inno-silent",
                                          "sha256": published_digest, "dependency_sha256": "9" * 64})
                        self.assertEqual(cli.post(agent_route + f"/jobs/{removal}/result", headers=agent, json={
                            "nonce": nonce, "outcome": "failed", "code": "uninstaller_dependencies",
                        }).status_code, 200)
                        self.assertEqual(cli.delete(f"/v2/windows-removal-recipes/{inno.json()['id']}",
                                                    headers=auth).status_code, 200)

                        agent = {**agent, "X-Yesdesk-Session-Lock": "1"}
                        self.assertIsNone(poll())
                        external = {"target": "2" * 64, "kind": "msi", "name": "External Fixture",
                                    "version": "2.0", "publisher": "Fixture", "product_code": str(uuid4())}
                        candidate = enqueue("software_candidates")
                        self.assertIsNotNone(poll())
                        self.assertEqual(cli.post(agent_route + f"/jobs/{candidate}/result", headers=agent, json={
                            "nonce": nonce, "outcome": "completed", "data": {"rows": [external]},
                        }).status_code, 200)
                        external_args = {"candidate_job": candidate, "target": external["target"]}
                        self.assertEqual(queue("software_remove", confirmed=True, maintenance=True,
                                               arguments=external_args).status_code, 403)
                        response = cli.post(approval_route, headers=auth, json={
                            **external_args, "device_id": device_id, "confirmed": True,
                            "execution": "machine-msi-cache", "dependency_sha256": "7" * 64,
                        })
                        self.assertEqual(response.status_code, 201, response.text)
                        self.assertEqual(queue("software_remove", confirmed=True, maintenance=True,
                                               arguments=external_args).status_code, 403)
                        candidate = enqueue("software_candidates", arguments={"review_target": external["target"]})
                        options = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
                        self.assertEqual(options["review_target"], external["target"])
                        self.assertEqual(cli.post(agent_route + f"/jobs/{candidate}/result", headers=agent, json={
                            "nonce": nonce, "outcome": "completed", "data": {"rows": [external], "blocked": [],
                                "review": {"target": external["target"], "dependency_sha256": "7" * 64,
                                           "signature_status": "not_applicable"}},
                        }).status_code, 200)
                        external_args["candidate_job"] = candidate
                        removal = enqueue("software_remove", confirmed=True, maintenance=True, arguments=external_args)
                        ticket = json.loads(base64.b64decode(poll()["payload"]))["arguments"]["maintenance_ticket"]
                        self.assertEqual(json.loads(base64.b64decode(ticket["payload"]))["arguments"],
                                         {"target": external["target"], "kind": "msi", "profile": "machine-msi-cache",
                                          "sha256": "7" * 64})
                        self.assertEqual(cli.post(agent_route + f"/jobs/{removal}/result", headers=agent, json={
                            "nonce": nonce, "outcome": "failed", "code": "installer_integrity",
                        }).status_code, 200)

                    queued = enqueue("software_remove", confirmed=True, arguments=removal_args)
                    with psycopg.connect(database_url()) as db:
                        db.execute("UPDATE ad_workstations SET ou_path=ARRAY['Other'] WHERE account_enabled")
                    self.assertIsNone(poll())
                    self.assertEqual(cli.get(route + f"/jobs/{queued}", headers=auth).json()["state"], "cancelled")
                    with psycopg.connect(database_url()) as db:
                        db.execute("UPDATE ad_workstations SET ou_path=ARRAY['Managed'] WHERE account_enabled")
                    queued = enqueue("software_remove", confirmed=True, arguments=removal_args)
                    self.assertEqual(cli.delete(f"/v2/windows-removal-recipes/{recipe_id}", headers=auth).status_code, 200)
                    self.assertIsNone(poll())
                    self.assertEqual(cli.get(route + f"/jobs/{queued}", headers=auth).json()["state"], "cancelled")
                    approval_file.write_text(json.dumps({device_id: [fingerprint]}))
                    blocked_by_revocation = enqueue("software_candidates")
                    self.assertIsNotNone(poll())
                    self.assertEqual(cli.post(agent_route + f"/jobs/{blocked_by_revocation}/result",
                                              headers=agent, json=body).status_code, 200)
                    self.assertEqual(cli.get(route + f"/jobs/{blocked_by_revocation}", headers=auth)
                                     .json()["result"]["rows"], [])
                    fingerprint = "8" * 64
                    reviewed["approval_target"] = fingerprint
                    approval_file.write_text(json.dumps({device_id: [fingerprint]}))
                    approved = enqueue("software_candidates")
                    self.assertIsNotNone(poll())
                    self.assertEqual(cli.post(agent_route + f"/jobs/{approved}/result", headers=agent, json=body).status_code, 200)
                    result = cli.get(route + f"/jobs/{approved}", headers=auth).json()["result"]
                    self.assertTrue(result["rows"][0]["approved_exe"])
                    removal = enqueue("software_remove", confirmed=True,
                                      arguments={"candidate_job": approved, "target": fingerprint})
                    issued = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
                    self.assertEqual(issued, {"target": fingerprint, "operator_context": True, "approved_exe": True})
                    self.assertEqual(cli.post(agent_route + f"/jobs/{removal}/result", headers=agent, json={
                        "nonce": nonce, "outcome": "failed", "code": "windows_permission", "windows_error": 5,
                    }).status_code, 200)
                    approval_file.write_text("{}")
                    self.assertEqual(queue("software_remove", confirmed=True, arguments={
                        "candidate_job": approved, "target": fingerprint,
                    }).status_code, 409)
        finally:
            member.return_value = user_msi_roles
            agent = previous_agent
            self.assertIsNone(poll())

        file_roles = member.return_value
        try:
            self.assertEqual(queue("file_list").status_code, 403)
            member.return_value = {"workstations", "windows_files"}
            self.assertEqual(queue("file_list").status_code, 409)
            agent = {**agent, "X-Yesdesk-Agent-Files": "2"}
            self.assertIsNone(poll())
            self.assertNotIn("file_operator_browser", cli.get(route, headers=auth).json())
            self.assertEqual(queue("file_list").status_code, 409)
            agent = {**agent, "X-Yesdesk-Agent-Files": "3"}
            self.assertIsNone(poll())
            self.assertTrue(cli.get(route, headers=auth).json()["file_operator_browser"])
            self.assertNotIn("file_browser", cli.get(route, headers=auth).json())
            self.assertEqual(queue("file_list", operator_paths=False).status_code, 409)
            arguments = {"drive": "C", "components": ["Отчёт"]}
            job = enqueue("file_list", arguments=arguments)
            envelope = json.loads(base64.b64decode(poll()["payload"]))
            self.assertEqual((envelope["operation"], envelope["arguments"]), ("file_list", arguments | {"operator_context": True}))
            self.assertIsNone(poll())
            result_route = agent_route + "/jobs/" + job + "/result"
            folder = dict(name="Архив", directory=True, size=None, modified="2026-01-01T10:00:00Z")
            output = {"nonce": nonce, "outcome": "completed",
                      "data": {"entries": [{**folder, "name": ".."}], "truncated": False}}
            self.assertEqual(cli.post(result_route, headers=agent, json=output).status_code, 422)
            output["data"]["entries"] = [folder]
            self.assertEqual(cli.post(result_route, headers=agent, json=output).status_code, 200)
            result_route = route + "/jobs/" + job
            self.assertEqual(cli.get(result_route, headers=auth).json()["result"], output["data"])
            self.assertEqual(queue("file_list", arguments=arguments | {"offset": 512}).status_code, 409)
            agent = {**agent, "X-Yesdesk-Agent-Files": "4", "X-Yesdesk-Operator-Admin": "1"}
            self.assertIsNone(poll())
            page = enqueue("file_list", arguments=arguments | {"offset": 512})
            signed_page = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
            self.assertEqual(signed_page["offset"], 512)
            self.assertEqual(cli.post(agent_route + "/jobs/" + page + "/result", headers=agent, json={
                "nonce": nonce, "outcome": "completed", "data": {"entries": [
                    {"name": "Temp", "directory": True, "size": None, "modified": "2026-01-01",
                     "browse": True, "operable": True}], "truncated": False, "next_offset": None},
            }).status_code, 200)
            create = arguments | {"action": "mkdir", "name": "Проверка"}
            self.assertEqual(queue("file_change", arguments=create).status_code, 422)
            self.assertEqual(queue("file_change", confirmed=True,
                                   arguments=create | {"recursive": True}).status_code, 422)
            self.assertEqual(queue("file_change", confirmed=True,
                                   arguments=create | {"name": "COM¹"}).status_code, 422)
            change_args = arguments | {"action": "move", "name": "Проверка", "destination": "Копия",
                                       "destination_components": ["Архив"], "destination_drive": "D", "recursive": True}
            change = enqueue("file_change", confirmed=True, arguments=change_args)
            signed_change = json.loads(base64.b64decode(poll()["payload"]))["arguments"]
            self.assertEqual(signed_change, change_args | {"operator_context": True, "limit": 64 * 1024**2})
            change_route = agent_route + "/jobs/" + change
            result = {"nonce": nonce, "outcome": "completed", "data": {"changed": True}}
            self.assertEqual(cli.post(change_route + "/result", headers=agent, json=result).status_code, 422)
            headers = {**agent, "X-Yesdesk-Job-Nonce": nonce}
            member.return_value = {"workstations"}
            self.assertEqual(cli.post(change_route + "/change-commit", headers=headers).status_code, 403)
            member.return_value = {"workstations", "windows_files"}
            self.assertEqual(cli.post(change_route + "/change-commit", headers=headers).status_code, 200)
            self.assertEqual(cli.post(change_route + "/change-commit", headers=headers).status_code, 409)
            self.assertEqual(cli.post(change_route + "/result", headers=agent, json=result).status_code, 422)
            member.return_value = {"workstations"}
            self.assertEqual(cli.post(change_route + "/move-delete", headers=headers).status_code, 403)
            member.return_value = {"workstations", "windows_files"}
            self.assertEqual(cli.post(change_route + "/move-delete", headers=headers).status_code, 200)
            self.assertEqual(cli.post(change_route + "/move-delete", headers=headers).status_code, 409)
            self.assertEqual(cli.post(change_route + "/result", headers=agent, json=result).status_code, 200)
            self.assertEqual(cli.get(route + "/jobs/" + change, headers=auth).json()["state"], "completed")
            with TemporaryDirectory() as storage, patch.dict(os.environ, {"YESDESK_SOFTWARE_STORAGE": storage}):
                Path(storage, "private").mkdir()
                content = b"managed file fixture"
                digest = hashlib.sha256(content).hexdigest()
                target = arguments | {"name": "Проверка.txt"}
                download = enqueue("file_transfer", arguments=target | {"direction": "download"})
                self.assertEqual(json.loads(base64.b64decode(poll()["payload"]))["id"], download)
                machine_headers = {**agent, "X-Yesdesk-Job-Nonce": nonce}
                agent_job = agent_route + "/jobs/" + download
                self.assertEqual(cli.post(agent_job + "/download", headers=machine_headers,
                                          content=content).status_code, 201)
                done = {"nonce": nonce, "outcome": "completed", "data": {"transferred": True}}
                self.assertEqual(cli.post(agent_job + "/result", headers=agent, json=done).status_code, 200)
                delivery = route + "/jobs/" + download + "/download"
                received = cli.get(delivery, headers=auth)
                self.assertEqual((received.content, received.headers["X-Yesdesk-File-SHA256"]), (content, digest))
                self.assertEqual(cli.get(delivery, headers=auth).status_code, 409)

                payload = target | {"direction": "upload", "size": len(content)}
                self.assertEqual(queue("file_transfer", arguments=payload).status_code, 422)
                upload = enqueue("file_transfer", confirmed=True, arguments=payload)
                self.assertIsNone(poll())
                upload_path = route + "/jobs/" + upload + "/upload"
                self.assertEqual(cli.post(upload_path, headers=auth, content=content).status_code, 201)
                envelope = json.loads(base64.b64decode(poll()["payload"]))
                self.assertEqual(envelope["arguments"]["sha256"], digest)
                agent_job = agent_route + "/jobs/" + upload
                self.assertEqual(cli.get(agent_job + "/upload", headers={
                    **machine_headers, "X-Yesdesk-Job-Nonce": "1" * 48,
                }).status_code, 403)
                self.assertEqual(cli.get(agent_job + "/upload", headers=machine_headers).content, content)
                member.return_value = {"workstations"}
                self.assertEqual(cli.post(agent_job + "/upload-commit", headers=machine_headers).status_code, 403)
                member.return_value = {"workstations", "windows_files"}
                self.assertEqual(cli.post(agent_job + "/upload-commit", headers=machine_headers).status_code, 200)
                self.assertEqual(cli.post(agent_job + "/upload-commit", headers=machine_headers).status_code, 409)
                self.assertEqual(cli.post(agent_job + "/result", headers=agent, json=done).status_code, 200)
                with patch.dict(os.environ, {"YESDESK_WORKSTATION_TRANSFER_MAX_MIB": "128"}):
                    large = payload | {"size": 65 * 1024**2}
                    self.assertEqual(cli.get(route, headers=auth).json()["file_transfer_limit"], 128 * 1024**2)
                    oversized = enqueue("file_transfer", confirmed=True, arguments=large)
                    self.assertEqual(cli.delete(route + "/jobs/" + oversized, headers=auth).json()["state"], "cancelled")
                    self.assertEqual(queue("file_transfer", confirmed=True,
                                           arguments=payload | {"size": 129 * 1024**2}).status_code, 413)
            member.return_value = {"workstations"}
            self.assertEqual(cli.get(result_route, headers=auth).status_code, 403)
        finally:
            member.return_value = file_roles

        distinct = [enqueue("events_system", arguments={"eventId": event_id})
                    for event_id in range(8)]
        self.assertEqual(len(set(distinct)), 8)
        self.assertEqual(queue().status_code, 429)
        self.assertEqual(enqueue("events_system", arguments={"eventId": 0}), distinct[0])
        for item in distinct:
            self.assertEqual(cli.delete(route + "/jobs/" + item, headers=auth).json()["state"], "cancelled")

        job = enqueue()
        permission = member.return_value
        try:
            member.return_value = {"audit"}
            self.assertIsNone(poll())
            self.assertEqual(cli.get(route + "/jobs/" + job, headers=auth).status_code, 403)
        finally:
            member.return_value = permission
        self.assertEqual(cli.get(route + "/jobs/" + job, headers=auth).json()["state"], "cancelled")

    def test_enrollment_launch_retry_and_live_revocation(self):
        secrets = TemporaryDirectory()
        self.addCleanup(secrets.cleanup)
        mfa_file = Path(secrets.name) / "mfa-key"
        mfa_file.write_bytes(Fernet.generate_key())
        mfa_env = patch.dict(os.environ, {"YESDESK_MFA_KEY_FILE": str(mfa_file)})
        mfa_env.start()
        self.addCleanup(mfa_env.stop)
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

        with patch.dict(os.environ, AD_SETTINGS), patch.object(
            managed_ad, "authenticate_operator",
            side_effect=lambda name, pw: (OPERATOR_SID, "Domain fixture", "fixture") if name == "fixture" and pw == "pw" else None,
        ), patch.object(managed_ad, "operator_roles", return_value={"workstations", "audit"}) as member, patch.object(
            managed_ad, "computer_scope", return_value=(ad_id, True),
        ) as computer, patch("managed_enrollment.authenticate") as kerberos:
            with patch.dict(os.environ, {"YESDESK_CORPORATE_TERMINAL_BETA_ENABLED": "0"}):
                without_beta = TestClient(create_app(None, None, None, {}, enrolled_agents=True,
                    corporate_signer=signer, unattended=True, machine_acceptor=Mock()))
            with patch.dict(os.environ, {"YESDESK_CORPORATE_TERMINAL_BETA_ENABLED": "1"}):
                cli = TestClient(create_app(None, None, None, {}, enrolled_agents=True,
                    corporate_signer=signer, unattended=True, machine_acceptor=Mock()))
            with patch.dict(os.environ, {"YESDESK_AD_ONLY": "1"}):
                for route in ("/v2/auth/login", "/v2/auth/session", "/v2/accounts"):
                    denied = cli.post(route, json={"username": "fixture", "password": "pw"})
                    self.assertEqual(denied.status_code, 410, denied.text)
            envelope = dict(ticket="dGlja2V0", sealed="c2VhbGVk")
            # Bare directory attributes and transport keys never create a verified lease.
            self.assertEqual(cli.post("/v2/agents/auto-enroll", json=payload.model_dump(mode="json")).status_code, 403)
            self.assertEqual(cli.post(PATH, json=payload.model_dump(mode="json")).status_code, 403)
            kerberos.side_effect = KerberosDenied("gss_accept")
            self.assertEqual(cli.post(PATH, json=envelope).status_code, 403)
            kerberos.side_effect = None
            kerberos.return_value = ("MANAGED-PC$", payload)
            computer.return_value = None
            self.assertEqual(cli.post(PATH, json=envelope).status_code, 403)
            computer.return_value = (ad_id, False)
            outside = cli.post(PATH, json=envelope)
            self.assertEqual(outside.status_code, 200, outside.text)
            self.assertEqual(outside.json(), {"registered": True, "managed_access": False})
            with psycopg.connect(database_url()) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM managed_device_leases").fetchone(), (0,))
            computer.return_value = (ad_id, True)
            kerberos.return_value = ("MANAGED-PC$", payload.model_copy(update={"request_id": uuid4()}))
            self.assertEqual(cli.post(PATH, json=envelope).status_code, 200)
            self.assertEqual(cli.post(PATH, json=envelope).status_code, 403)
            for attr, value in [("yesdesk_id", "33333333"), ("token_hash", "1" * 64), ("endpoint_key", "2" * 64)]:
                kerberos.return_value = ("MANAGED-PC$", payload.model_copy(update={attr: value, "request_id": uuid4()}))
                self.assertEqual(cli.post(PATH, json=envelope).status_code, 403)
            with psycopg.connect(database_url(), row_factory=dict_row) as db:
                db.execute("UPDATE devices SET last_heartbeat=now() WHERE id=%s", (payload.machine_guid,))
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
            self.assertEqual(operator["profile"]["login"], "fixture")
            self.assertEqual(operator["profile"]["display_name"], "Domain fixture")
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
            monitoring = path + "/monitoring"
            self.assertIsNone(cli.get(monitoring, headers=auth).json()["metrics"])
            prior_roles = member.return_value
            for mask in range(1, 8):
                with self.subTest(role_mask=mask):
                    member.return_value = {r for i, r in enumerate(("workstations", "deployment", "servers"))
                                           if mask & (1 << i)}
                    for route, bits in (("/v2/workspace", 1), (monitoring, 1),
                                        (monitoring + "?programs=true", 3),
                                        ("/v2/software/agent/devices", 2),
                                        ("/v2/windows-removal-recipes", 2)):
                        response = cli.get(route, headers=auth)
                        self.assertEqual(response.status_code, 200 if mask & bits else 403, route)
                        if bits == 3 and not mask & 1 and mask & 2:
                            self.assertEqual(set(response.json()), {"received_at", "metrics"})
                    for protocol in ("ssh", "rdp", "sftp"):
                        check = cli.post("/v2/servers/authorize/" + protocol, headers=auth)
                        self.assertEqual(check.status_code, 200 if mask & 4 else 403)
            member.return_value = prior_roles
            self.assertIn(cli.get(monitoring, headers=agent).status_code, (401, 403))
            self.assertIn(cli.get(path + "/audit", headers=agent).status_code, (401, 403))
            now = datetime.now(timezone.utc).replace(microsecond=0)
            logon = now - timedelta(minutes=10)
            usage = dict(session_id=91, sid=OPERATOR_SID, username="MCM\\fixture",
                         logon_at=logon.isoformat(), transport="rdp")
            events = [
                dict(usage, event_id=str(uuid4()), kind=kind, observed_at=when.isoformat())
                for kind, when in (
                    ("rdp_connect", now - timedelta(minutes=5)),
                    ("rdp_disconnect", now - timedelta(minutes=2)),
                )
            ]
            report = dict(machine_guid=device_id, cpu_percent=42, ram_used_bytes=1024, uptime_seconds=600,
                          booted_at=logon.isoformat(), gpus=[], mac_addresses=["02:00:00:00:00:01"],
                          disks=[{"name": "C:", "bytes": 1000, "free_bytes": 100}],
                          software_scanned=True, programs=[{"name": "Тест", "registry_view": "64"}],
                          additional_programs=[{"name": "Example App", "registry_view": "64",
                                                "installer_type": "appx", "user_sid": OPERATOR_SID,
                                                "package_name": "Example.App_1.2.3.4_x64__8wekyb3d8bbwe"}],
                          usage_events=events)
            submission = "/v2/agents/monitoring"
            self.assertEqual(cli.post(submission, headers=agent,
                                      json={**report, "machine_guid": str(uuid4())}).status_code, 403)
            response = cli.post(submission, headers=agent, json=report)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(cli.post(submission, headers=agent, json={
                **report, "cpu_percent": 60, "software_scanned": False, "programs": None
            }).status_code, 200)
            result = cli.get(monitoring, headers=auth).json()
            self.assertTrue(result["fresh"])
            self.assertEqual(result["metrics"]["cpu_percent"], 60)
            self.assertNotIn("programs", result["metrics"])
            self.assertNotIn("additional_programs", result["metrics"])
            software = cli.get(monitoring + "?programs=true", headers=auth).json()["metrics"]
            self.assertEqual(software["additional_programs"][0]["user_sid"], OPERATOR_SID)
            failed_read = {**report, "additional_programs_status": "failed", "additional_programs": [], "usage_events": []}
            self.assertEqual(cli.post(submission, headers=agent, json=failed_read).status_code, 200)
            software = cli.get(monitoring + "?programs=true", headers=auth).json()["metrics"]
            self.assertEqual(software["additional_programs_status"], "failed")
            self.assertEqual(software["additional_programs"][0]["user_sid"], OPERATOR_SID)
            self.assertEqual(cli.post(submission, headers=agent, json=failed_read | {
                "additional_programs_status": "complete",
            }).status_code, 200)
            software = cli.get(monitoring + "?programs=true", headers=auth).json()["metrics"]
            self.assertEqual(software["additional_programs"], [])
            self.assertEqual(cli.get(monitoring, headers=auth, params={"programs": True})
                             .json()["metrics"]["programs"][0]["name"], "Тест")
            result = cli.get(path + "/history", headers=auth, params={
                "transport": "rdp", "username": "FIXTURE", "since": (now - timedelta(minutes=3)).isoformat()
            })
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual([event["kind"] for event in result.json()], ["rdp_disconnect", "rdp_connect"])
            self.assertEqual(datetime.fromisoformat(result.json()[1]["ended_at"]),
                             datetime.fromisoformat(events[1]["observed_at"]))
            self.assertEqual(cli.get(path + "/history", headers=auth, params={"transport": "console"}).json(), [])
            self.assertIn("read_device_programs",
                          [entry["action"] for entry in cli.get(path + "/audit", headers=auth).json()])
            # Reconnecting to the same Windows logon starts a separate interval.
            resumed = [
                dict(usage, event_id=str(uuid4()), kind=kind, observed_at=when.isoformat())
                for kind, when in (
                    ("rdp_connect", now - timedelta(seconds=90)),
                    ("lock", now - timedelta(seconds=60)),
                    ("unlock", now - timedelta(seconds=45)),
                    ("rdp_disconnect", now - timedelta(seconds=15)),
                )
            ]
            self.assertEqual(cli.post(submission, headers=agent, json={
                **report, "cpu_percent": 60, "usage_events": [*events, *resumed],
            }).status_code, 200)
            result = cli.get(path + "/history", headers=auth, params={"transport": "rdp"})
            intervals = [(datetime.fromisoformat(event["ended_at"]) -
                          datetime.fromisoformat(event["started_at"])).total_seconds()
                         for event in result.json() if event["started_at"] is not None]
            self.assertEqual(intervals, [30, 30, 180])
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE windows_monitoring SET received_at=now()-interval '3 minutes' WHERE device_id=%s",
                           (payload.machine_guid,))
            stale = cli.get(monitoring, headers=auth).json()
            self.assertFalse(stale["fresh"])
            self.assertEqual(stale["metrics"]["cpu_percent"], 60)
            self.verify_native_jobs(cli, device_id, auth, agent, member)

            def proof(purpose, nonce, grant=None, *, timestamp=None, signing_key=endpoint,
                      windows_session=None, mode="unattended"):
                body = dict(operator=operator["profile"]["username"], mode=mode,
                            connection_id=nonce, handshake=nonce.hex + uuid4().hex,
                            timestamp=int(time.time()) if timestamp is None else timestamp, signature="0" * 128)
                if grant is not None:
                    body["handshake"] = grant[1]
                if windows_session is not None:
                    body["windows_session"] = windows_session
                parsed = EndpointProof(**body)
                body["connection_id"] = str(nonce)
                body["signature"] = signing_key.sign(proof_bytes(
                    purpose, payload.machine_guid, parsed, token_hash(grant[0]) if grant else "",
                )).hex()
                if grant is not None:
                    body["grant"] = grant[0]
                return body

            grants = path + "/session-grants"

            def issue_grant(windows_session=None):
                nonce = uuid4()
                issue = proof("issue", nonce, windows_session=windows_session)
                response = cli.post(grants, headers=auth, json=issue)
                self.assertEqual(response.status_code, 201, response.text)
                self.assertEqual(cli.post(grants, headers=auth, json=issue).status_code, 409)
                token = response.json()["grant"], issue["handshake"]
                claims = jwt.decode(token[0], signer.public_key(), algorithms=["EdDSA"],
                                    audience="yesdesk-corporate-endpoint")
                self.assertLessEqual(claims["exp"] - claims["iat"], 30)
                return nonce, token, claims

            nonce, token, claims = issue_grant()
            # Session binding survives issuance through redemption and status checks.
            session = "1:134000000000000000:1"
            switched_nonce, switched_token, switched_claims = issue_grant(session)
            self.assertEqual(switched_claims["windows_session"], session)
            for incorrect in (None, "9:134000000000000000:1"):
                response = cli.post(grants + "/redeem", json=proof(
                    "redeem", switched_nonce, switched_token, windows_session=incorrect))
                self.assertEqual(response.status_code, 403)
            response = cli.post(grants + "/redeem", json=proof(
                "redeem", switched_nonce, switched_token, windows_session=session))
            self.assertEqual(response.status_code, 204, response.text)
            self.assertEqual(cli.post(grants + "/status", json=proof(
                "status", switched_nonce, switched_token, windows_session=session)).status_code, 204)

            console_session = "3:0:0"
            console_nonce, console_grant, console_claims = issue_grant(console_session)
            self.assertEqual(console_claims["windows_session"], console_session)
            self.assertEqual(cli.post(grants + "/identity", json=proof(
                "identity", console_nonce, console_grant, windows_session=console_session)).status_code, 200)
            self.assertEqual(cli.post(grants + "/redeem", json=proof(
                "redeem", console_nonce, console_grant, windows_session=console_session)).status_code, 204)

            unverified = cli.post(grants + "/identity", json=proof("redeem", nonce, token))
            self.assertEqual(unverified.status_code, 403)
            identity = cli.post(grants + "/identity", json=proof("identity", nonce, token))
            self.assertEqual(identity.status_code, 200, identity.text)
            self.assertEqual(identity.json(), {"login": "fixture", "display_name": "Domain fixture"})
            audit = cli.get("/v2/audit", headers=auth)
            self.assertEqual(audit.status_code, 200, audit.text)
            self.assertTrue(any(event["actor"] == "ad:fixture" and
                                event["actor_display_name"] == "Domain fixture"
                                for event in audit.json()))
            self.assertEqual(cli.post(grants + "/status", json=proof("status", nonce, token)).status_code, 403)
            now = int(time.time())
            for reason, kwargs in (
                ("proof_signature_invalid", {"signing_key": Ed25519PrivateKey.generate()}),
                ("proof_timestamp_in_future", {"timestamp": now + 6}),
                ("proof_timestamp_in_future", {"timestamp": now + 15}),
                ("proof_timestamp_in_future", {"timestamp": now + 30}),
                ("proof_timestamp_expired", {"timestamp": now - 30}),
            ):
                with self.subTest(reason=reason), self.assertLogs("uvicorn.error", "WARNING") as logs:
                    with patch("corporate_grants.time") as clock:
                        clock.time.return_value = now
                        denied = cli.post(grants + "/redeem", json=proof("redeem", nonce, token, **kwargs))
                    suffix = f" skew_seconds={kwargs['timestamp'] - now:+d}" if "timestamp" in kwargs else ""
                    self.assertEqual(denied.status_code, 403)
                    self.assertEqual(logs.output, [
                        f"WARNING:uvicorn.error:session_grant_redeem target={claims['jti']} "
                        f"outcome=endpoint_proof_denied reason={reason}{suffix}",
                    ])
            redeem = proof("redeem", nonce, token)
            self.assertEqual(cli.post(grants + "/redeem", json=redeem).status_code, 204)
            self.assertEqual(cli.post(grants + "/redeem", json=redeem).status_code, 403)

            def terminal(purpose, nonce=nonce, token=token, **kwargs):
                return cli.post(grants + "/" + purpose, json=proof(purpose, nonce, token, **kwargs))

            self.assertEqual(terminal("terminal-open").status_code, 403)
            self.assertEqual(terminal("terminal-beta-open").status_code, 403)
            member.return_value.add("windows_terminal")
            try:
                self.assertEqual(terminal("terminal-open").json(), {"sid": OPERATOR_SID, "login": "fixture@mcm.ru"})
                self.assertEqual(terminal("terminal-status").status_code, 204)
                self.assertEqual(terminal("terminal-started").status_code, 204)
                self.assertEqual(terminal("terminal-closed").status_code, 204)
                beta_open = grants + "/terminal-beta-open"
                self.assertEqual(without_beta.post(beta_open, json=proof(
                    "terminal-beta-open", nonce, token)).status_code, 403)
                identity_nonce, identity_token, _ = issue_grant()
                identity_request = proof("identity", identity_nonce, identity_token)
                disabled_identity = without_beta.post(grants + "/identity", json=identity_request)
                self.assertEqual(disabled_identity.status_code, 200, disabled_identity.text)
                self.assertNotIn("windows_terminal_beta", disabled_identity.json())
                enabled_identity = cli.post(grants + "/identity", json=identity_request)
                self.assertEqual(enabled_identity.status_code, 200, enabled_identity.text)
                self.assertTrue(enabled_identity.json()["windows_terminal_beta"])
                self.assertEqual(cli.post(beta_open, json=proof("terminal-open", nonce, token)).status_code, 403)
                self.assertEqual(terminal("terminal-beta-open").json(), {"sid": OPERATOR_SID, "login": "fixture@mcm.ru"})
                self.assertEqual(terminal("terminal-beta-status").status_code, 204)
                self.assertEqual(terminal("terminal-beta-started").status_code, 204)
                self.assertEqual(terminal("terminal-beta-failed").status_code, 204)
                self.assertEqual(terminal("terminal-beta-open", switched_nonce, switched_token).status_code, 403)

                # A consent-mode grant needs the operator's assigned device and
                # endpoint redemption after local consent. An issued grant is insufficient.
                with psycopg.connect(database_url()) as db:
                    db.execute("INSERT INTO local_device_grants VALUES (%s,%s)",
                               (operator["profile"]["username"], device_id))
                consent_nonce = uuid4()
                requested = proof("issue", consent_nonce, mode="consent")
                issued = cli.post(grants, headers=auth, json=requested)
                self.assertEqual(issued.status_code, 201, issued.text)
                consent_token = issued.json()["grant"], requested["handshake"]
                self.assertEqual(terminal("terminal-beta-open", consent_nonce, consent_token, mode="consent").status_code, 403)
                self.assertEqual(terminal("redeem", consent_nonce, consent_token, mode="consent").status_code, 204)
                self.assertEqual(terminal("terminal-open", consent_nonce, consent_token, mode="consent").status_code, 403)
                self.assertEqual(terminal("terminal-beta-open", consent_nonce, consent_token, mode="consent").status_code, 200)
                with psycopg.connect(database_url()) as db:
                    db.execute("DELETE FROM local_device_grants WHERE username=%s AND device_id=%s",
                               (operator["profile"]["username"], device_id))
                self.assertEqual(terminal("terminal-open", switched_nonce, switched_token).status_code, 403)
                self.assertEqual(terminal("terminal-open", switched_nonce, switched_token,
                                          windows_session=session).status_code, 200)
            finally:
                member.return_value.discard("windows_terminal")
            self.assertEqual(terminal("terminal-status").status_code, 403)
            self.assertEqual(terminal("terminal-beta-open").status_code, 403)
            self.assertEqual(terminal("terminal-beta-status").status_code, 403)
            self.assertEqual(terminal("terminal-beta-closed").status_code, 204)
            audit = cli.get(path + "/audit", headers=auth, params={"category": "terminal"})
            self.assertEqual(audit.status_code, 200, audit.text)
            self.assertIn(("session_grant_terminal-beta-failed", "failed"),
                          {(row["action"], row["outcome"]) for row in audit.json()})
            self.assertIn("session_grant_terminal-beta-started", {row["action"] for row in audit.json()})
            self.assertEqual(terminal("status").status_code, 204)
            self.assertEqual(terminal("status").headers["X-Yesdesk-Session-Files"], "0")
            self.assertEqual(terminal("file-upload-started-4").status_code, 403)
            member.return_value.add("windows_files")
            try:
                self.assertEqual(terminal("status").headers["X-Yesdesk-Session-Files"], "1")
                self.assertEqual(terminal("connection-started").status_code, 204)
                self.assertEqual(terminal("file-upload-started-4").status_code, 204)
                self.assertEqual(terminal("file-upload-completed-4").status_code, 204)
                self.assertEqual(terminal("connection-closed").status_code, 204)
                log = cli.get(path + "/audit", headers=auth, params={
                    "technical": "false", "category": "files", "operator": "fixture",
                    "result": "completed", "limit": 1,
                })
                self.assertEqual(log.status_code, 200, log.text)
                self.assertEqual([row["outcome"] for row in log.json()], ["completed:job=4"])
            finally:
                member.return_value.discard("windows_files")
            self.assertEqual(terminal("status").headers["X-Yesdesk-Session-Files"], "0")


            unused_nonce, unused_token, unused_claims = issue_grant()
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE corporate_session_grants SET expires_at=1 WHERE id IN (%s,%s)",
                           (claims["jti"], unused_claims["jti"]))
            # Advance the JWT and proof clocks while keeping the device lease and
            # operator session valid. Both original redemption deadlines have passed.
            later = max(claims["exp"], unused_claims["exp"]) + 60
            with patch("jwt.api_jwt.datetime") as jwt_clock, patch("corporate_grants.time") as proof_clock:
                # Simulate periodic revalidation well beyond the JWT redemption deadline.
                for seconds, offset in enumerate((0, 1, 3, 5, -1, -5, -29, 0.308)):
                    server = later + seconds * 60 + 0.8
                    jwt_clock.now.return_value = datetime.fromtimestamp(server, timezone.utc)
                    proof_clock.time.return_value = server
                    client_timestamp = int(server + offset)
                    if offset == 0.308:
                        self.assertEqual(client_timestamp, int(server) + 1)
                    status = proof("status", nonce, token, timestamp=client_timestamp)
                    with self.subTest(offset=offset):
                        self.assertEqual(cli.post(grants + "/status", json=status).status_code, 204)
                jwt_clock.now.return_value = datetime.fromtimestamp(later + 1, timezone.utc)
                proof_clock.time.return_value = later + 1
                self.assertEqual(cli.post(grants + "/status", json=proof(
                    "status", nonce, token, timestamp=now,
                )).status_code, 403)
                self.assertEqual(cli.post(grants + "/redeem", json=proof(
                    "redeem", unused_nonce, unused_token, timestamp=later + 1,
                )).status_code, 403)
            with psycopg.connect(database_url()) as db:
                self.assertEqual(db.execute("""SELECT outcome FROM audit WHERE action='session_grant_redeem'
                    ORDER BY id DESC LIMIT 1""").fetchone(), ("expired",))

            new_nonce, new_token, _ = issue_grant()
            for purpose in ("redeem", "status"):
                wrong_channel = proof(purpose, new_nonce, (token[0], new_token[1]))
                self.assertEqual(cli.post(grants + "/" + purpose, json=wrong_channel).status_code, 403)
            self.assertEqual(cli.post(grants + "/redeem", json=proof("redeem", new_nonce, new_token)).status_code, 204)
            nonce, token = new_nonce, new_token
            status = proof("status", nonce, token)
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 204)
            forged = proof("status", nonce, token, signing_key=Ed25519PrivateKey.generate())
            self.assertEqual(cli.post(grants + "/status", json=forged).status_code, 403)

            member.side_effect = managed_ad.DirectoryUnavailable("LDAPSocketReceiveError")
            with self.assertLogs("uvicorn.error", "WARNING") as logs:
                self.assertEqual(cli.post(grants + "/status", json=status).status_code, 503)
            self.assertIn("outcome=directory_unavailable", logs.output[0])
            self.assertEqual(cli.get("/v2/auth/me", headers=auth).status_code, 503)
            self.assertEqual(cli.post(grants, headers=auth, json=proof("issue", uuid4())).status_code, 503)
            member.side_effect = None
            self.assertEqual(cli.get("/v2/auth/me", headers=auth).status_code, 200)
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 204)

            session_hash = local_session_hash(operator["token"])
            with psycopg.connect(database_url()) as db:
                session_expiry, = db.execute("SELECT expires_at FROM local_sessions WHERE token_hash=%s",
                                             (session_hash,)).fetchone()
                db.execute("UPDATE local_sessions SET expires_at=now() WHERE token_hash=%s", (session_hash,))
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 403)
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE local_sessions SET expires_at=%s WHERE token_hash=%s", (session_expiry, session_hash))
                db.execute("UPDATE devices SET enabled=false WHERE id=%s", (device_id,))
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 403)
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE devices SET enabled=true WHERE id=%s", (device_id,))
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 204)
            with psycopg.connect(database_url()) as db:
                db.execute("UPDATE managed_device_leases SET valid_until=now()")
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 403)
            kerberos.return_value = ("MANAGED-PC$", payload.model_copy(update={"request_id": uuid4()}))
            self.assertEqual(cli.post(PATH, json=envelope).status_code, 200)
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 204)
            computer.return_value = (ad_id, False)
            kerberos.return_value = ("MANAGED-PC$", payload.model_copy(update={"request_id": uuid4()}))
            self.assertFalse(cli.post(PATH, json=envelope).json()["managed_access"])
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 403)
            computer.return_value = (ad_id, True)
            kerberos.return_value = ("MANAGED-PC$", payload.model_copy(update={"request_id": uuid4()}))
            self.assertTrue(cli.post(PATH, json=envelope).json()["managed_access"])
            member.return_value = {"audit"}
            self.assertEqual(cli.get("/v2/workspace", headers=auth).status_code, 403)
            self.assertEqual(cli.get("/v2/audit", headers=auth).status_code, 200)
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 403)
            self.assertEqual(cli.get("/v2/auth/me", headers=auth).json()["permissions"], ["audit"])
            member.return_value = set()
            self.assertEqual(cli.post(grants + "/status", json=status).status_code, 403)
            self.assertEqual(cli.get("/v2/auth/me", headers=auth).status_code, 401)
            member.return_value = {"workstations"}
            self.assertEqual(cli.get("/v2/auth/me", headers=auth).status_code, 401)
            self.assertEqual(cli.post("/v2/auth/refresh", headers={
                "Authorization": "Bearer " + operator["refresh_token"],
            }).status_code, 401)
            with psycopg.connect(database_url()) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM local_device_grants").fetchone(), (0,))
                self.assertEqual(db.execute("SELECT count(*) FROM corporate_access_policy").fetchone(), (0,))
