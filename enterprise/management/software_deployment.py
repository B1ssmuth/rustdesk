"""Installer metadata, digital signature verification and immutable package bytes."""
from contextlib import ExitStack
import hashlib
import logging
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import NamedTemporaryFile
from uuid import UUID

from fastapi import HTTPException


LOG = logging.getLogger("uvicorn.error")
SYSTEM_CA = Path("/etc/ssl/certs/ca-certificates.crt")

CFB_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")


def package_hash(path):
    if path.is_symlink() or not path.is_file():
        raise HTTPException(409, "Package bytes unavailable")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(args):
    with NamedTemporaryFile() as output:
        try:
            subprocess.run(args, stdout=output, stderr=subprocess.DEVNULL, check=True,
                           timeout=45, env={**os.environ, "LC_ALL": "C.UTF-8"})
        except FileNotFoundError:
            raise HTTPException(503, "Package validation utility unavailable") from None
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise HTTPException(422, "Installer validation failed") from None
        output.seek(0)
        data = output.read(256 * 1024 + 1)
    if len(data) > 256 * 1024:
        raise HTTPException(422, "Installer metadata is too large")
    return data.decode("utf-8", errors="replace")



def msi_version(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}(?:[.][0-9]{1,5}){0,3}", value):
        return None
    parts = list(map(int, value.split(".")))
    parts = (parts + [0, 0, 0])[:3]
    return tuple(parts) if parts[0] <= 255 and parts[1] <= 255 and parts[2] <= 65535 else None

def inspect_msi(path):
    with path.open("rb") as stream:
        magic = stream.read(8)
    if magic != CFB_MAGIC:
        raise HTTPException(422, "Invalid MSI format")
    props = dict(line.split("\t", 1) for line in
                 command(["msiinfo", "export", str(path), "Property"]).splitlines()[3:]
                 if "\t" in line)
    try:
        product = UUID(props["ProductCode"])
        upgrade = UUID(props["UpgradeCode"]) if props.get("UpgradeCode") else None
        if not product.int or (upgrade is not None and not upgrade.int) or not props["ProductName"].strip():
            raise ValueError
        template = next(line.split(":", 1)[1].strip().split(";", 1)[0].lower()
                        for line in command(["msiinfo", "suminfo", str(path)]).splitlines()
                        if line.startswith("Template:"))
    except (ValueError, KeyError, StopIteration):
        raise HTTPException(422, "Missing or invalid Windows Installer metadata") from None
    architecture = {"intel": "x86", "x64": "x64", "arm64": "arm64"}.get(template)
    if msi_version(props.get("ProductVersion")) is None or architecture is None:
        raise HTTPException(422, "Invalid MSI version or architecture")
    # The package must be installable from the downloaded file alone.
    tables = command(["msiinfo", "tables", str(path)]).split()
    if "File" in tables:
        media = [line.split("\t") for line in
                 command(["msiinfo", "export", str(path), "Media"]).splitlines()[3:]]
        if not media or any(len(row) < 4 or not row[3].startswith("#") for row in media):
            raise HTTPException(422, "Package must embed its installation media")
    return {"product_code": product, "upgrade_code": upgrade, "name": props["ProductName"][:256],
            "publisher": props.get("Manufacturer", "")[:256], "version": props["ProductVersion"],
            "architecture": architecture}


def trust_bundle(stack, extra):
    if not extra:
        return str(SYSTEM_CA)
    bundle = stack.enter_context(NamedTemporaryFile(suffix=".pem"))
    for source in (SYSTEM_CA, Path(extra)):
        data = source.read_bytes()
        if b"-----BEGIN CERTIFICATE-----" not in data:
            raise OSError("Missing PEM certificate")
        bundle.write(data + b"\n")
    bundle.flush()
    return bundle.name


def verify_signature(path, kind="msi"):
    ca = os.getenv("YESDESK_SOFTWARE_SIGNING_CA")
    tsa = os.getenv("YESDESK_SOFTWARE_TSA_CA")
    if kind == "msi":
        streams = {line.strip().lstrip("\x05").lower()
                   for line in command(["msiinfo", "streams", str(path)]).splitlines()}
        has_signature_stream = bool(streams & {"digitalsignature", "msidigitalsignatureex"})
    else:
        with path.open("rb") as stream:
            stream.seek(60)
            offset = int.from_bytes(stream.read(4), "little")
            stream.seek(offset + 24)
            optional = stream.read(160)
        magic = int.from_bytes(optional[:2], "little")
        directory = {0x10b: 96, 0x20b: 112}.get(magic)
        if directory is None or len(optional) < directory + 40:
            raise HTTPException(422, "msi_signature_invalid")
        has_signature_stream = any(optional[directory + 32:directory + 40])
    with ExitStack() as stack:
        args = ["osslsigncode", "verify"]
        if has_signature_stream:
            try:
                signer_bundle = trust_bundle(stack, ca)
                timestamp_bundle = trust_bundle(stack, tsa) if tsa else signer_bundle
            except OSError:
                LOG.warning("Installer signature verification could not read its configured PEM trust bundle")
                raise HTTPException(503, "msi_signing_ca_unavailable") from None
            args += ["-CAfile", signer_bundle, "-TSA-CAfile", timestamp_bundle]
        args += ["-in", str(path)]
        output = stack.enter_context(NamedTemporaryFile())
        try:
            result = subprocess.run(args, stdout=output, stderr=subprocess.STDOUT, timeout=45,
                                    env={**os.environ, "LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            raise HTTPException(503, "msi_signature_verifier_unavailable") from None
        output.seek(0)
        raw = output.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise HTTPException(422, "msi_signature_invalid")
    absent = b"MSI file has no signature" if kind == "msi" else b"No signature found"
    if not has_signature_stream and result.returncode == 1 and absent in raw.splitlines():
        return False
    errors = raw.lower()
    invalid = (b"mismatch!!!", b"bad signature", b"signature failure", b"digest failure",
               b"corrupted", b"stream data error", b"message digest verification: failed",
               b"corrupt authenticode timestamp", b"corrupt rfc3161 timestamp")
    reasons = {
        b"unable to get local issuer certificate": "issuer_missing",
        b"unable to verify the first certificate": "issuer_missing",
        b"self-signed certificate": "self_signed",
        b"self signed certificate": "self_signed",
        b"certificate has expired": "expired",
        b"certificate is not yet valid": "not_yet_valid",
        b"unsuitable certificate purpose": "purpose",
        b"certificate verify error": "chain",
    }
    tsa_failed = (b"timestamp server signature verification: failed" in errors or
                  b"failed timestamp certificate chain retrieved" in errors)
    bad_digest = any(marker in errors for marker in invalid)
    indexes = re.findall(rb"^Signature Index: [0-9]+[^\r\n]*$", raw, re.MULTILINE)
    verified = raw.splitlines().count(b"Signature verification: ok")
    if result.returncode == 0 and indexes and len(indexes) == verified and not bad_digest and not tsa_failed:
        return True

    reason = next((value for marker, value in reasons.items() if marker in errors), None)
    if bad_digest:
        stage, detail = "integrity", "msi_signature_invalid"
    elif tsa_failed and reason:
        stage, detail = "timestamp_chain", "msi_timestamp_untrusted"
    elif tsa_failed:
        stage, detail = "timestamp_signature", "msi_timestamp_invalid"
    elif reason:
        stage, detail = "signer_chain", "msi_signature_untrusted"
    else:
        stage, detail = "signature", "msi_signature_invalid"
    LOG.warning("Installer signature rejected kind=%s stage=%s reason=%s signatures=%d verified=%d exit=%d",
                kind, stage, reason or "verification_failed", len(indexes), verified, result.returncode)
    raise HTTPException(422, detail)


def link_file(source, destination, sha256):
    try:
        os.chmod(source, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        os.link(source, destination)
    except FileExistsError:
        if package_hash(destination) != sha256:
            raise HTTPException(409, "Package filename collision") from None
    except OSError:
        raise HTTPException(503, "Package volume does not support safe publication") from None
