"""Shared software catalog and immutable package publication for GPSI."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from tempfile import NamedTemporaryFile
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Query, Request
from psycopg.errors import ForeignKeyViolation, UniqueViolation
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from starlette.concurrency import run_in_threadpool


PREFIX = "/v2/software"
MAX_PACKAGE = 512 * 1024 * 1024
CFB_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
Architecture = Literal["x86", "x64", "arm64"]
UNC = re.compile(r"\\\\[a-zA-Z0-9.-]+\\[a-zA-Z0-9_.-]+(?:\\[a-zA-Z0-9_.-]+)*")


class Category(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[Name, Field(max_length=100)]


class Product(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category_id: UUID
    name: Name
    publisher: str = Field(default="", max_length=160)
    description: str = Field(default="", max_length=4000)


def rights(db, user):
    if not user.get("managed_ad") or not user.get("ad_mfa"):
        return None, []
    permissions = user["permissions"]
    roles = []
    if "deployment" in permissions:
        roles.extend(("upload", "deploy"))
    if "package_approval" in permissions:
        roles.append("approve")
    if not roles:
        return None, []
    row = db.execute("SELECT sid FROM local_ad_identities WHERE username=%s",
                     (user["username"],)).fetchone()
    return (row["sid"], roles) if row else (None, [])


def storage():
    root = os.environ.get("YESDESK_SOFTWARE_STORAGE")
    share = os.environ.get("YESDESK_SOFTWARE_UNC", "").rstrip("\\")
    if (not root or not Path(root).is_absolute() or not UNC.fullmatch(share)
            or any(part in (".", "..") for part in share[2:].split("\\"))):
        raise HTTPException(503, "Configure the package volume and its published SMB path")
    path = Path(root)
    if not all(directory.is_dir() and not directory.is_symlink() for directory in
               (path / "private", path / "published")):
        raise HTTPException(503, "Package volume unavailable")
    return path, share


def pilot_scope_id():
    if os.getenv("YESDESK_SOFTWARE_SINGLE_APPROVER_PILOT") != "1":
        return None
    scope = os.getenv("YESDESK_SOFTWARE_PILOT_SCOPE", "")
    return scope if re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", scope) else None


def pilot_storage():
    root, production = storage()
    directory = root / "pilot"
    share = os.getenv("YESDESK_SOFTWARE_PILOT_UNC", "").rstrip("\\")
    if (not UNC.fullmatch(share)
            or any(part in (".", "..") for part in share[2:].split("\\"))
            or share[2:].casefold().split("\\")[:2] == production[2:].casefold().split("\\")[:2]
            or not directory.is_dir() or directory.is_symlink()
            or directory.samefile(root / "published")):
        raise HTTPException(503, "Configure a separate pilot-only SMB share")
    return directory, share


def package_file(root, sha256, kind, published=False):
    if not re.fullmatch(r"[a-f0-9]{64}", sha256) or kind not in {"msi", "exe"}:
        raise ValueError("Invalid package identity")
    return root / ("published" if published else "private") / f"{sha256}.{kind}"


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
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}(?:[.][0-9]{1,5}){0,2}", value):
        return None
    parts = list(map(int, value.split(".")))
    parts.extend([0] * (3 - len(parts)))
    return tuple(parts) if parts[0] <= 255 and parts[1] <= 255 and parts[2] <= 65535 else None

def inspect_package(path, kind, version, architecture):
    with path.open("rb") as stream:
        magic = stream.read(8)
    if kind == "exe":
        with path.open("rb") as stream:
            header = stream.read(64)
            if len(header) != 64 or not header.startswith(b"MZ"):
                raise HTTPException(422, "Invalid executable format")
            offset = int.from_bytes(header[60:64], "little")
            stream.seek(offset)
            if offset < 64 or stream.read(4) != b"PE\x00\x00":
                raise HTTPException(422, "Invalid executable format")
        return (None, None, None, None, False)
    if magic != CFB_MAGIC:
        raise HTTPException(422, "Invalid MSI format")
    props = dict(line.split("\t", 1) for line in
                 command(["msiinfo", "export", str(path), "Property"]).splitlines()[3:]
                 if "\t" in line)
    try:
        product, upgrade = UUID(props["ProductCode"]), UUID(props["UpgradeCode"])
        if not product.int or not upgrade.int or not props["ProductName"].strip():
            raise ValueError
        template = next(line.split(":", 1)[1].strip().split(";", 1)[0].lower()
                        for line in command(["msiinfo", "suminfo", str(path)]).splitlines()
                        if line.startswith("Template:"))
    except (ValueError, KeyError, StopIteration):
        raise HTTPException(422, "Missing or invalid Windows Installer metadata") from None
    observed_version = msi_version(props.get("ProductVersion"))
    if observed_version is None or observed_version != msi_version(version) or {
        "intel": "x86", "x64": "x64", "arm64": "arm64",
    }.get(template) != architecture:
        raise HTTPException(422, "MSI version or architecture does not match")
    # GPSI must install solely from the immutable package. Reject loose source media.
    tables = command(["msiinfo", "tables", str(path)]).split()
    if "File" in tables:
        media = [line.split("\t") for line in
                 command(["msiinfo", "export", str(path), "Media"]).splitlines()[3:]]
        if not media or any(len(row) < 4 or not row[3].startswith("#") for row in media):
            raise HTTPException(422, "Package must embed its installation media")
    verified = verify_signature(path)
    return product, upgrade, props["ProductName"][:256], props.get("Manufacturer", "")[:256], verified


def verify_signature(path):
    ca = os.getenv("YESDESK_SOFTWARE_SIGNING_CA")
    args = ["osslsigncode", "verify"]
    streams = {line.strip().lstrip("\x05").lower()
               for line in command(["msiinfo", "streams", str(path)]).splitlines()}
    has_signature_stream = bool(streams & {"digitalsignature", "msidigitalsignatureex"})
    configured_ca_missing = ca and not Path(ca).is_file()
    if configured_ca_missing and has_signature_stream:
        raise HTTPException(503, "msi_signing_ca_unavailable")
    if ca and not configured_ca_missing:
        args += ["-CAfile", ca, "-TSA-CAfile", ca]
    args += ["-in", str(path)]
    with NamedTemporaryFile() as output:
        try:
            result = subprocess.run(args, stdout=output, stderr=subprocess.STDOUT, timeout=45,
                                    env={**os.environ, "LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            raise HTTPException(503, "msi_signature_verifier_unavailable") from None
        output.seek(0)
        raw = output.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise HTTPException(422, "msi_signature_invalid")
    if not has_signature_stream and result.returncode == 1 and b"MSI file has no signature" in raw.splitlines():
        return False
    errors = raw.lower()
    invalid = (b"mismatch!!!", b"bad signature", b"signature failure", b"digest failure",
               b"corrupted", b"stream data error")
    untrusted = (b"certificate verify error", b"unable to get local issuer certificate",
                 b"self-signed certificate", b"self signed certificate", b"unable to verify the first certificate")
    # osslsigncode can return success when only one nested signature validates.
    indexes = re.findall(rb"^Signature Index: [0-9]+[^\r\n]*$", raw, re.MULTILINE)
    verified = raw.splitlines().count(b"Signature verification: ok")
    if result.returncode == 0 and indexes and len(indexes) == verified and not any(
            marker in errors for marker in invalid):
        if configured_ca_missing:
            raise HTTPException(503, "msi_signing_ca_unavailable")
        return True

    if not any(marker in errors for marker in invalid) and any(marker in errors for marker in untrusted):
        raise HTTPException(422, "msi_signature_untrusted")
    raise HTTPException(422, "msi_signature_invalid")


def require_unsigned_confirmation(verified, confirmed, audit, db, user, action, target):
    if verified is False:
        if not confirmed:
            raise HTTPException(409, "msi_unsigned_confirmation_required")
        audit(db, user["username"], action, target, "unsigned_warning_accepted")


def install_routes(app, Db, Cred, account, audit):
    User = Annotated[dict, Depends(account)]

    def require(db, user, role=None):
        sid, roles = rights(db, user)
        if not roles or (role and role not in roles):
            if role:
                audit(db, user["username"], "software_access", role, "denied")
                db.commit()
            raise HTTPException(403, "Software deployment permission required")
        return sid, roles

    @app.get(PREFIX + "/settings")
    def settings(db: Db, user: User):
        _, roles = require(db, user)
        from software_gpo import configuration

        missing = []
        root_ready = False
        share = None
        raw_share = os.environ.get("YESDESK_SOFTWARE_UNC", "").rstrip("\\")
        if not UNC.fullmatch(raw_share) or any(part in (".", "..") for part in raw_share[2:].split("\\")):
            missing.append("unc")
        try:
            root, share = storage()
            root_ready = all(os.access(root / folder, os.R_OK | os.W_OK | os.X_OK)
                             for folder in ("private", "published"))
        except HTTPException:
            pass
        if not root_ready:
            missing.append("volume")
        verifiers_ready = bool(shutil.which("msiinfo") and shutil.which("osslsigncode"))
        ca = os.getenv("YESDESK_SOFTWARE_SIGNING_CA")
        trust = "system" if not ca else "configured" if Path(ca).is_file() else "unavailable"
        if not verifiers_ready:
            missing.append("msi_verification")
        try:
            _, scopes = configuration()
        except HTTPException:
            scopes = []
        if not scopes:
            missing.append("gpo_scope")
        pilot = pilot_scope_id()
        if os.getenv("YESDESK_SOFTWARE_SINGLE_APPROVER_PILOT") == "1":
            try:
                pilot_storage()
                pilot_ready = any(scope.id == pilot and scope.pilot for scope in scopes)
            except HTTPException:
                pilot_ready = False
            if not pilot_ready:
                missing.append("pilot_scope")
        return {"permissions": roles, "volume_ready": root_ready, "unc": share,
                "verifiers_ready": verifiers_ready, "msi_trust": trust, "missing": missing,
                "policy_method": "GPMC", "single_approver_pilot": bool(pilot)}

    @app.get(PREFIX + "/catalog")
    def catalog(db: Db, user: User, q: Annotated[str, Query(max_length=160)] = "",
                category: UUID | None = None, archived: bool = False,
                sort: Literal["name", "recent"] = "name", offset: int = Query(0, ge=0)):
        sid, roles = require(db, user)
        categories = db.execute("SELECT * FROM software_categories ORDER BY lower(name)").fetchall()
        products = db.execute(
            """SELECT p.* FROM software_products p
               WHERE (%(archived)s OR p.archived_at IS NULL)
                 AND (%(category)s::uuid IS NULL OR p.category_id=%(category)s)
                 AND (%(q)s='' OR strpos(lower(concat_ws(' ',p.name,p.publisher)),lower(%(q)s))>0)
               ORDER BY CASE WHEN %(sort)s='recent' THEN p.added_at END DESC,
                        lower(p.name),p.id LIMIT 101 OFFSET %(offset)s""",
            dict(archived=archived, category=category, q=q, sort=sort, offset=offset),
        ).fetchall()
        identifiers = [product["id"] for product in products[:100]]
        packages = db.execute(
            """SELECT id,product_id,version,architecture,supported_os,original_name,kind,sha256,size_bytes,
                      msi_product_code,msi_upgrade_code,msi_name,msi_publisher,signature_verified,
                      added_at,added_by,added_sid,approved_at,approved_by,pilot_approved_at,pilot_scope
               FROM software_packages WHERE product_id=ANY(%s) ORDER BY added_at DESC,id""",
            (identifiers,),
        ).fetchall() if identifiers else []
        own_pilot = "deploy" in roles and pilot_scope_id() is not None
        for row in packages:
            own = row.pop("added_sid") == sid
            row["approval_mode"] = (
                ("pilot" if own and own_pilot else "independent" if not own else "unavailable")
                if "approve" in roles and row["kind"] == "msi" and row["approved_at"] is None
                else "unavailable"
            )
        return {"categories": categories, "products": products[:100], "packages": packages,
                "more": len(products) > 100}

    @app.put(PREFIX + "/categories/{category}")
    def save_category(category: UUID, payload: Category, db: Db, user: User):
        require(db, user, "upload")
        try:
            db.execute("INSERT INTO software_categories VALUES (%s,%s) ON CONFLICT(id) DO UPDATE SET name=excluded.name",
                       (category, payload.name))
        except UniqueViolation:
            raise HTTPException(409, "Category name already exists") from None
        audit(db, user["username"], "software_category_save", category, "saved")
        return {"id": category}

    @app.put(PREFIX + "/products/{product}")
    def save_product(product: UUID, payload: Product, db: Db, user: User):
        require(db, user, "upload")
        try:
            db.execute(
                """INSERT INTO software_products (id,category_id,name,publisher,description,added_by)
                   VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT(id) DO UPDATE SET
                   category_id=excluded.category_id,name=excluded.name,publisher=excluded.publisher,
                   description=excluded.description""",
                (product, payload.category_id, payload.name, payload.publisher, payload.description, user["login"]),
            )
        except (UniqueViolation, ForeignKeyViolation):
            raise HTTPException(409, "Product name or category unavailable") from None
        audit(db, user["username"], "software_product_save", product, "saved")
        return {"id": product}

    @app.post(PREFIX + "/products/{product}/archive")
    def archive_product(product: UUID, db: Db, user: User):
        require(db, user, "upload")
        if not db.execute("UPDATE software_products SET archived_at=COALESCE(archived_at,clock_timestamp()) "
                          "WHERE id=%s RETURNING id", (product,)).fetchone():
            raise HTTPException(404, "Product unavailable")
        audit(db, user["username"], "software_product_archive", product, "archived")
        return {"id": product}

    @app.post(PREFIX + "/products/{product}/packages", status_code=201)
    async def upload_package(product: UUID, request: Request, db: Db, user: User, cred: Cred,
                             filename: Annotated[str, Query(min_length=5, max_length=255)],
                             version: Annotated[str, Query(pattern=r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,62}$")],
                             architecture: Architecture,
                             supported_os: Annotated[str, Query(max_length=256)] = "",
                             accept_unsigned: bool = False):
        await run_in_threadpool(require, db, user, "upload")
        kind = filename.rpartition(".")[2].lower()
        if kind not in {"msi", "exe"} or re.search(r"[/\\\x00-\x1f]", filename):
            raise HTTPException(422, "Choose an MSI or EXE file")
        if request.headers.get("content-type") != "application/octet-stream":
            raise HTTPException(415, "Expected application/octet-stream")
        length = request.headers.get("content-length")
        if length and (not length.isdecimal() or int(length) > MAX_PACKAGE):
            raise HTTPException(413, "Package exceeds upload limit")
        root, _ = storage()
        digest = hashlib.sha256()
        size = 0
        with NamedTemporaryFile(dir=root / "private", suffix=f".{kind}") as scratch:
            async for data in request.stream():
                size += len(data)
                if size > MAX_PACKAGE:
                    raise HTTPException(413, "Package exceeds upload limit")
                digest.update(data)
                await run_in_threadpool(scratch.write, data)
            await run_in_threadpool(scratch.flush)
            metadata = await run_in_threadpool(inspect_package, Path(scratch.name), kind, version, architecture)
            # The request may have streamed for minutes. Check the same session
            # again before making the package visible.
            user = await run_in_threadpool(account, db, cred)
            sid, _ = await run_in_threadpool(require, db, user, "upload")
            if kind == "msi":
                await run_in_threadpool(require_unsigned_confirmation, metadata[-1], accept_unsigned,
                                        audit, db, user, "software_package_upload", product)
            return await run_in_threadpool(
                register_package, db, audit, user, sid, root, Path(scratch.name), digest.hexdigest(),
                product, version, architecture, supported_os, filename, kind, size, metadata,
            )

    @app.post(PREFIX + "/packages/{package}/approve")
    def approve_package(package: UUID, db: Db, user: User, accept_unsigned: bool = False):
        sid, roles = require(db, user, "approve")
        row = db.execute(
            """SELECT k.* FROM software_packages k JOIN software_products p ON p.id=k.product_id
               WHERE k.id=%s AND p.archived_at IS NULL FOR UPDATE OF k,p""", (package,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Package unavailable")
        pilot = pilot_scope_id() if sid == row["added_sid"] and "deploy" in roles else None
        if row["kind"] != "msi" or (sid == row["added_sid"] and not pilot):
            raise HTTPException(409, "An independent approver and an MSI are required")
        root, share = storage()
        original = package_file(root, row["sha256"], "msi")
        published = package_file(root, row["sha256"], "msi", published=True)
        if package_hash(original) != row["sha256"]:
            raise HTTPException(409, "Package digest changed")
        if pilot and row["approved_at"] is None:
            from software_gpo import configuration
            _, scopes = configuration()
            if not any(scope.pilot and scope.id == pilot for scope in scopes):
                raise HTTPException(503, "Configure the dedicated GPSI pilot scope")
            pilot_root, pilot_share = pilot_storage()
            pilot_package = pilot_root / published.name
            verified = verify_signature(original)
            if verified != row["signature_verified"]:
                raise HTTPException(409, "msi_signature_changed")
            require_unsigned_confirmation(verified, accept_unsigned, audit, db, user,
                                          "software_package_approve", package)
            link_file(original, pilot_package, row["sha256"])
            db.execute(
                "UPDATE software_packages SET pilot_approved_at=clock_timestamp(),pilot_scope=%s WHERE id=%s",
                (pilot, package),
            )
            audit(db, user["username"], "software_package_approve", package, "pilot_self_approved" if verified else "pilot_unsigned_self_approved")
            return {"unc": pilot_share + "\\" + pilot_package.name, "id": package, "pilot": True}
        if row["approved_at"] is None:
            verified = verify_signature(original)
            if verified != row["signature_verified"]:
                raise HTTPException(409, "msi_signature_changed")
            require_unsigned_confirmation(verified, accept_unsigned, audit, db, user,
                                          "software_package_approve", package)
            link_file(original, published, row["sha256"])
            db.execute("UPDATE software_packages SET approved_at=clock_timestamp(),approved_by=%s WHERE id=%s",
                       (user["login"], package))
            audit(db, user["username"], "software_package_approve", package, "approved" if verified else "unsigned_approved")
        elif package_hash(published) != row["sha256"]:
            raise HTTPException(409, "Published package digest changed")
        return {"unc": share + "\\" + published.name, "id": package}

    return require


def link_file(source, destination, sha256):
    try:
        os.chmod(source, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        os.link(source, destination)
    except FileExistsError:
        if package_hash(destination) != sha256:
            raise HTTPException(409, "Package filename collision") from None
    except OSError:
        raise HTTPException(503, "Package volume does not support safe publication") from None


def register_package(db, audit, user, sid, root, scratch, sha256, product, version, architecture,
                     supported_os, filename, kind, size, metadata):
    if not db.execute("SELECT id FROM software_products WHERE id=%s AND archived_at IS NULL FOR UPDATE",
                      (product,)).fetchone():
        raise HTTPException(404, "Active product unavailable")
    product_code, upgrade_code, msi_name, msi_publisher, verified = metadata
    if upgrade_code is not None:
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 451))", (str(upgrade_code),))
        if db.execute(
            """SELECT 1 FROM software_packages WHERE
                 (product_id=%s AND architecture=%s AND msi_upgrade_code<>%s)
                 OR (product_id<>%s AND (msi_product_code=%s OR msi_upgrade_code=%s)) LIMIT 1""",
            (product, architecture, upgrade_code, product, product_code, upgrade_code),
        ).fetchone():
            raise HTTPException(409, "MSI family differs from its catalog product")
    package = uuid4()
    try:
        db.execute(
            """INSERT INTO software_packages
               (id,product_id,version,architecture,supported_os,original_name,kind,sha256,size_bytes,
                msi_product_code,msi_upgrade_code,msi_name,msi_publisher,signature_verified,added_by,added_sid)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (package, product, version, architecture, supported_os, filename, kind, sha256, size,
             product_code, upgrade_code, msi_name, msi_publisher, verified, user["login"], sid),
        )
    except UniqueViolation:
        raise HTTPException(409, "Duplicate file or version") from None
    link_file(scratch, package_file(root, sha256, kind), sha256)
    audit(db, user["username"], "software_package_upload", package, "verified" if verified else "unsigned" if kind == "msi" else "requires_msi")
    return {"id": package, "sha256": sha256, "status": "pending" if kind == "msi" else "requires_msi",
            "signature": "verified" if verified else "unsigned" if kind == "msi" else "not_applicable"}
