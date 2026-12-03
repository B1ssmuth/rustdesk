"""Dedicated HTTPS/mTLS listener for certificate-bound, one-time device bootstrap."""
import argparse
import csv
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import ssl
from threading import BoundedSemaphore
from uuid import UUID

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier
from pyasn1.codec.der.decoder import decode
from pyasn1.error import PyAsn1Error
from pyasn1.type import namedtype, tag, univ
from fastapi import HTTPException
import psycopg
from psycopg.rows import dict_row
from pydantic import Field

from auto_enrollment import AutoEnrollment, register as register_auto
import managed_ad

from settings import database_url


def register(db, fingerprint, machine, token_hash):
    cert = db.execute(
        """SELECT used_at FROM device_enrollment_certificates
           WHERE fingerprint=%s AND device_id=%s AND enabled AND enrollment_until>now()
           FOR UPDATE""", (fingerprint, machine),
    ).fetchone()
    if not cert:
        return False
    target = db.execute(
        "SELECT agent_hash FROM devices WHERE id=%s AND enabled AND windows_enrollment FOR UPDATE",
        (machine,),
    ).fetchone()
    if not target:
        return False
    if cert[0] is not None:
        return target[0] == token_hash
    if target[0] is not None:
        return False
    db.execute("UPDATE devices SET agent_hash=%s,enrollment_hash=NULL,enrollment_until=NULL WHERE id=%s",
               (token_hash, machine))
    db.execute("UPDATE device_enrollment_certificates SET used_at=now() WHERE fingerprint=%s",
               (fingerprint,))
    db.execute("INSERT INTO audit(actor,action,target,outcome) VALUES (%s,'certificate_enrollment',%s,'allowed')",
               (str(machine), str(machine)))
    return True


CONTEXT_ZERO = tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
NTDS_SECURITY = ObjectIdentifier("1.3.6.1.4.1.311.25.2")
NTDS_OBJECT_SID = "1.3.6.1.4.1.311.25.2.1"


class ManagedEnrollment(AutoEnrollment):
    endpoint_key: str = Field(pattern=r"^[0-9a-f]{64}$")


class DirectoryObjectName(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("type", univ.ObjectIdentifier()),
        namedtype.NamedType("sid", univ.OctetString().subtype(explicitTag=CONTEXT_ZERO)),
    )


def certificate_matches(certificate, payload):
    try:
        cert = x509.load_der_x509_certificate(certificate)
        usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in usage:
            return False
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = {name.lower().rstrip(".") for name in san.get_values_for_type(x509.DNSName)}
        if names != {payload.fqdn}:
            return False
        extension = cert.extensions.get_extension_for_oid(NTDS_SECURITY).value
        schema = univ.SequenceOf(componentType=DirectoryObjectName().subtype(implicitTag=CONTEXT_ZERO))
        entries, trailing = decode(extension.value, asn1Spec=schema)
        return (not trailing and len(entries) == 1 and str(entries[0]["type"]) == NTDS_OBJECT_SID
                and entries[0]["sid"].asOctets() == payload.computer_sid.encode("ascii"))
    except (x509.ExtensionNotFound, x509.DuplicateExtension, PyAsn1Error, ValueError):
        return False


def register_managed(db, payload, ad_id, in_scope, max_age):
    db.execute("SET LOCAL lock_timeout='3s'")
    db.execute("LOCK TABLE devices IN SHARE ROW EXCLUSIVE MODE")
    device = db.execute(
        """SELECT id,computer_sid,dns_name,yesdesk_id,agent_hash,enabled,windows_enrollment,
                  auto_enrollment_ad_id FROM devices WHERE id=%s""", (payload.machine_guid,),
    ).fetchone()
    directory = db.execute(
        """SELECT 1 FROM ad_workstations a,ad_sync_status s
           WHERE a.object_id=%s AND a.computer_sid=%s AND a.dns_name=%s AND a.account_enabled
             AND s.result='ok' AND s.successful_at>now()-make_interval(secs=>%s)""",
        (ad_id, payload.computer_sid, payload.fqdn, max_age),
    ).fetchone()
    if not directory or payload.machine_guid.int == 0:
        return False

    if device:
        if (not device["enabled"] or not device["windows_enrollment"]
                or device["computer_sid"] != payload.computer_sid
                or device["dns_name"] != payload.fqdn or device["yesdesk_id"] != payload.yesdesk_id
                or device["agent_hash"] != payload.token_hash
                or device["auto_enrollment_ad_id"] not in (None, ad_id)):
            return False
    else:
        register_auto(db, payload, "machine-certificate", max_age)

    if not in_scope:
        db.execute("DELETE FROM managed_device_leases WHERE device_id=%s", (payload.machine_guid,))
        return True
    key = bytes.fromhex(payload.endpoint_key)
    conflicts = db.execute(
        """SELECT 1 FROM corporate_transport_keys WHERE
           (device_id=%s AND public_key<>%s) OR (device_id<>%s AND public_key=%s)""",
        (payload.machine_guid, key, payload.machine_guid, key),
    ).fetchone()
    if conflicts:
        return False
    new = db.execute("SELECT 1 FROM managed_device_leases WHERE device_id=%s",
                     (payload.machine_guid,)).fetchone() is None
    row = db.execute(
        """INSERT INTO managed_device_leases (device_id,ad_id,agent_hash,public_key,valid_until)
           VALUES (%s,%s,%s,%s,clock_timestamp()+interval '2 minutes')
           ON CONFLICT (device_id) DO UPDATE SET valid_until=excluded.valid_until,agent_hash=excluded.agent_hash
           WHERE managed_device_leases.ad_id=excluded.ad_id AND managed_device_leases.public_key=excluded.public_key
           RETURNING device_id""",
        (payload.machine_guid, ad_id, payload.token_hash, key),
    ).fetchone()
    if row and new:
        db.execute(
            "INSERT INTO audit(actor,action,target,outcome) VALUES (%s,'managed_device_verified',%s,'allowed')",
            (payload.fqdn, str(payload.machine_guid)),
        )
    return bool(row)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, *_):
        # Avoid logging untrusted requests, including headers and URL components.
        pass

    def do_POST(self):
        status = 400
        in_scope = False
        try:
            if self.path not in ("/enroll", "/managed-enroll"):
                self.send_error(404)
                return
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048:
                raise ValueError()
            body = self.rfile.read(size)
            certificate = self.connection.getpeercert(binary_form=True)
            if self.path == "/managed-enroll":
                payload = ManagedEnrollment.model_validate_json(body)
                if certificate_matches(certificate, payload):
                    scope = managed_ad.computer_scope(payload.fqdn, payload.computer_sid)
                    if scope:
                        ad_id, in_scope = scope
                        max_age = int(os.getenv("YESDESK_DIRECTORY_MAX_AGE", "1800"))
                        with psycopg.connect(database_url(), connect_timeout=5, row_factory=dict_row) as db:
                            if not register_managed(db, payload, ad_id, in_scope, max_age):
                                raise HTTPException(403, "Managed identity mismatch")
                            status = 200
                    else:
                        status = 403
                else:
                    status = 403
            else:
                data = json.loads(body)
                if set(data) != {"machine_guid", "token_hash"} or not re.fullmatch("[a-f0-9]{64}", data["token_hash"]):
                    raise ValueError()
                machine = UUID(data["machine_guid"])
                fingerprint = hashlib.sha256(certificate).hexdigest()
                with psycopg.connect(database_url(), connect_timeout=5) as db:
                    status = 200 if register(db, fingerprint, machine, data["token_hash"]) else 403
                    if status == 403:
                        db.execute("INSERT INTO audit(actor,action,target,outcome) "
                                   "VALUES ('enrollment-broker','certificate_enrollment',%s,'denied')",
                                   (str(machine),))
        except HTTPException as error:
            status = error.status_code
        except (ValueError, TypeError, AttributeError):
            pass
        except (psycopg.Error, TimeoutError):
            status = 503
        result = {"registered": status == 200}
        if self.path == "/managed-enroll" and status == 200:
            result["managed_access"] = in_scope
        response = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


class Broker(ThreadingHTTPServer):
    workers = BoundedSemaphore(32)

    def process_request(self, request, address):
        if not self.workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.workers.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.workers.release()

    def get_request(self):
        socket, address = super().get_request()
        try:
            socket.settimeout(8)
            return self.tls.wrap_socket(socket, server_side=True), address
        except OSError:
            socket.close()
            raise


def load_approvals(path):
    with open(path, encoding="utf-8-sig", newline="") as source, psycopg.connect(database_url()) as db:
        for row in csv.DictReader(source):
            fingerprint = row["certificate_sha256"].lower()
            if not re.fullmatch("[a-f0-9]{64}", fingerprint):
                raise ValueError("A certificate fingerprint must be a SHA-256 digest")
            machine = UUID(row["machine_guid"])
            db.execute(
                "INSERT INTO devices(id,computer_sid,hostname,dns_name,yesdesk_id,windows_enrollment) "
                "VALUES (%s,%s,%s,%s,%s,true) ON CONFLICT(id) DO NOTHING",
                (machine, row["computer_sid"], row["hostname"], row["dns_name"], row["yesdesk_id"]),
            )
            device = db.execute(
                "SELECT 1 FROM devices WHERE id=%s AND computer_sid=%s AND yesdesk_id=%s AND enabled "
                "AND windows_enrollment AND agent_hash IS NULL", (machine, row["computer_sid"], row["yesdesk_id"]),
            ).fetchone()
            if not device:
                raise ValueError("Approved identity conflicts with an existing device")
            db.execute("INSERT INTO device_enrollment_certificates(fingerprint,device_id,enrollment_until) "
                       "VALUES (%s,%s,now()+interval '1 day')", (fingerprint, machine))
            db.execute("INSERT INTO audit(actor,action,target,outcome) "
                       "VALUES(session_user,'approve_device_certificate',%s,'allowed')", (str(machine),))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approve-csv")
    args = parser.parse_args()
    if args.approve_csv:
        load_approvals(args.approve_csv)
        return
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(os.environ["YESDESK_BROKER_CERT"], os.environ["YESDESK_BROKER_KEY"])
    tls.load_verify_locations(os.environ["YESDESK_BROKER_CLIENT_CA"])
    tls.verify_mode = ssl.CERT_REQUIRED
    if managed_ad.rollout() != "off":
        tls.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    with Broker((os.environ.get("YESDESK_BROKER_BIND", "127.0.0.1"), 18443), Handler) as server:
        server.tls = tls
        server.serve_forever()


if __name__ == "__main__":
    main()
