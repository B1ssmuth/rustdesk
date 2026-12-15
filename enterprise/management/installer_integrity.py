"""Prove Authenticode integrity independently of the local CA configuration."""

import hashlib
from collections import Counter
import re
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from asn1crypto import algos, cms, core, tsp
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa
from fastapi import HTTPException


NESTED = "1.3.6.1.4.1.311.2.4.1"
TIMESTAMPS = {"1.3.6.1.4.1.311.3.3.1", "1.2.840.113549.1.9.16.2.14"}
COUNTERSIGN = "1.2.840.113549.1.9.6"
INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"


def _invoke(args, invalid):
    try:
        result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
    except (OSError, subprocess.TimeoutExpired):
        raise HTTPException(503, "msi_signature_verifier_unavailable") from None
    if result.returncode:
        raise HTTPException(422, invalid)


def _file_digests(report):
    sections = re.split(rb"^Signature Index: [0-9]+[^\r\n]*\r?$", report, flags=re.MULTILINE)[1:]
    digests = []
    for section in sections:
        # MSI prints DigitalSignature; PE prints message digest. These are
        # values calculated by osslsigncode over the actual file format.
        current = re.search(rb"^Current (DigitalSignature|message digest)[ \t]*:[ \t]*([a-f0-9]+)",
                            section, flags=re.MULTILINE | re.IGNORECASE)
        if current is None:
            raise HTTPException(503, "msi_signature_verifier_unavailable")
        actual = re.search(rb"^Calculated " + current[1] + rb"[ \t]*:[ \t]*([a-f0-9]+)",
                           section, flags=re.MULTILINE | re.IGNORECASE)
        if actual is None:
            raise HTTPException(503, "msi_signature_verifier_unavailable")
        if current[2].lower() != actual[1].lower():
            raise HTTPException(422, "msi_signature_invalid")
        digests.append(bytes.fromhex(actual[1].decode()))
    if not digests or len(digests) > 8:
        raise HTTPException(503, "msi_signature_verifier_unavailable")
    return Counter(digests)


def _certificate(signer, certificates):
    identity = signer["sid"]
    for entry in certificates:
        if entry.name != "certificate":
            continue
        cert = entry.chosen
        if identity.name == "issuer_and_serial_number":
            if (identity.chosen["serial_number"].native == cert.serial_number
                    and identity.chosen["issuer"] == cert.issuer):
                return cert
        elif identity.name == "subject_key_identifier" and identity.chosen.native == cert.key_identifier:
            return cert
    raise HTTPException(422, "msi_signature_invalid")


def _timestamp_key(signer, certificates):
    cert = _certificate(signer, certificates)
    if "time_stamping" not in (cert.extended_key_usage_value.native if cert.extended_key_usage_value else []):
        raise HTTPException(422, "msi_timestamp_invalid")
    return cert


def _legacy_timestamp(signer, certificates, parent_signature):
    cert = _timestamp_key(signer, certificates)
    key = x509.load_der_x509_certificate(cert.dump()).public_key()
    attrs = signer["signed_attrs"]
    digest_name = signer["digest_algorithm"]["algorithm"].native
    algorithm = {
        "sha1": hashes.SHA1, "sha224": hashes.SHA224, "sha256": hashes.SHA256,
        "sha384": hashes.SHA384, "sha512": hashes.SHA512,
    }.get(digest_name)
    if algorithm is None:
        raise HTTPException(503, "msi_signature_verifier_unavailable")
    digests = [item["values"][0].native for item in attrs if item["type"].native == "message_digest"]
    signing_times = [item["values"][0].native for item in attrs if item["type"].native == "signing_time"]
    if (digests != [hashlib.new(digest_name, parent_signature).digest()] or len(signing_times) != 1
            or not cert.not_valid_before <= signing_times[0] <= cert.not_valid_after
            or any(item["type"].native == "content_type" for item in attrs)):
        raise HTTPException(422, "msi_timestamp_invalid")
    signature = signer["signature"].native
    data = attrs.untag().dump()
    family = signer["signature_algorithm"].signature_algo
    try:
        if isinstance(key, rsa.RSAPublicKey) and family == "rsassa_pkcs1v15":
            key.verify(signature, data, padding.PKCS1v15(), algorithm())
        elif isinstance(key, ec.EllipticCurvePublicKey) and family == "ecdsa":
            key.verify(signature, data, ec.ECDSA(algorithm()))
        elif isinstance(key, dsa.DSAPublicKey) and family == "dsa":
            key.verify(signature, data, algorithm())
        else:
            raise HTTPException(503, "msi_signature_verifier_unavailable")
    except InvalidSignature:
        raise HTTPException(422, "msi_timestamp_invalid") from None


def _rfc3161(token, parent_signature, workspace):
    signed = token["content"]
    if token["content_type"].native != "signed_data" or len(signed["signer_infos"]) != 1:
        raise HTTPException(422, "msi_timestamp_invalid")
    certificate = _timestamp_key(signed["signer_infos"][0], signed["certificates"])
    signature_path, output_path = workspace / "timestamp.der", workspace / "timestamp.tst"
    signature_path.write_bytes(token.dump())
    _invoke(["openssl", "cms", "-verify", "-binary", "-noverify", "-inform", "DER",
             "-in", str(signature_path), "-out", str(output_path)], "msi_timestamp_invalid")
    info = tsp.TSTInfo.load(output_path.read_bytes(), strict=True)
    imprint = info["message_imprint"]
    digest = hashlib.new(imprint["hash_algorithm"]["algorithm"].native, parent_signature).digest()
    if (digest != imprint["hashed_message"].native
            or not certificate.not_valid_before <= info["gen_time"].native <= certificate.not_valid_after):
        raise HTTPException(422, "msi_timestamp_invalid")


def verify_without_ca(path, report):
    remaining = _file_digests(report)
    with TemporaryDirectory() as directory:
        workspace = Path(directory)
        primary, signature_path = workspace / "primary.der", workspace / "signature.der"
        _invoke(["osslsigncode", "extract-signature", "-in", str(path), "-out", str(primary)],
                "msi_signature_invalid")
        if primary.stat().st_size > 1024 * 1024:
            raise HTTPException(503, "msi_signature_verifier_unavailable")
        try:
            pending = [cms.ContentInfo.load(primary.read_bytes(), strict=True)]
            while pending:
                signature = pending.pop()
                if signature["content_type"].native != "signed_data":
                    raise HTTPException(422, "msi_signature_invalid")
                signed = signature["content"]
                content = signed["encap_content_info"]
                if content["content_type"].dotted != INDIRECT_DATA or len(signed["signer_infos"]) != 1:
                    raise HTTPException(422, "msi_signature_invalid")
                indirect = core.Sequence.load(content["content"].parsed.untag().dump(), strict=True)
                digest = algos.DigestInfo.load(indirect[1].dump(), strict=True)["digest"].native
                if remaining[digest] <= 0:
                    raise HTTPException(422, "msi_signature_invalid")
                remaining[digest] -= 1
                signature_path.write_bytes(signature.dump())
                _invoke(["openssl", "smime", "-verify", "-binary", "-noverify", "-inform", "DER",
                         "-in", str(signature_path), "-out", "/dev/null"], "msi_signature_invalid")
                signer = signed["signer_infos"][0]
                parent = signer["signature"].native
                attrs = signer["unsigned_attrs"]
                if isinstance(attrs, core.Void):
                    continue
                count = 0
                for attr in attrs:
                    oid = attr["type"].dotted
                    if oid not in TIMESTAMPS and oid not in (NESTED, COUNTERSIGN):
                        continue
                    for value in attr["values"]:
                        count += 1
                        if count > 16:
                            raise HTTPException(503, "msi_signature_verifier_unavailable")
                        if oid == NESTED:
                            pending.append(cms.ContentInfo.load(value.dump(), strict=True))
                            if len(pending) > sum(remaining.values()):
                                raise HTTPException(422, "msi_signature_invalid")
                        elif oid == COUNTERSIGN:
                            _legacy_timestamp(cms.SignerInfo.load(value.dump(), strict=True),
                                              signed["certificates"], parent)
                        else:
                            _rfc3161(cms.ContentInfo.load(value.dump(), strict=True), parent, workspace)
            if any(remaining.values()):
                raise HTTPException(422, "msi_signature_invalid")
        except UnsupportedAlgorithm:
            raise HTTPException(503, "msi_signature_verifier_unavailable") from None
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            raise HTTPException(422, "msi_signature_invalid") from None
