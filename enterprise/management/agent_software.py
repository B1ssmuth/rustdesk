"""Content-addressed package uploads for one-time workstation software jobs."""

import hashlib
import json
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import HTTPException, Query, Request
import pefile
from psycopg.types.json import Jsonb
from starlette.concurrency import run_in_threadpool
from starlette.responses import FileResponse

import managed_ad
from software_deployment import inspect_msi, link_file, msi_version, verify_signature

PREFIX = "/v2/software/agent"
LIMIT = 512 * 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")


def directory():
    root = Path(os.getenv("YESDESK_SOFTWARE_STORAGE", ""))
    private = root / "private"
    if not root.is_absolute() or not private.is_dir() or private.is_symlink():
        raise HTTPException(503, "software_storage_unavailable")
    return private


def blob(sha256, kind):
    if not DIGEST.fullmatch(sha256) or kind not in {"msi", "exe"}:
        raise ValueError("Invalid installer identity")
    return directory() / f"{sha256}.{kind}"


def exe_recipe(path, sha256):
    # No command line is accepted via upload, package metadata or the job protocol.
    # A local, read-only release manifest pins the exact official files tested with /S.
    config = os.getenv("YESDESK_SOFTWARE_EXE_RELEASES")
    try:
        architecture = json.loads(Path(config).read_text())[sha256] if config else None
    except (OSError, ValueError, KeyError, TypeError):
        architecture = None
    if architecture not in ("x86", "x64", "arm64"):
        raise HTTPException(422, "software_exe_unsupported")
    try:
        with pefile.PE(str(path), fast_load=True) as image:
            wrapper = {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64"}.get(image.FILE_HEADER.Machine)
            if wrapper not in {"x86", architecture} or image.is_dll():
                raise ValueError
            # 7-Zip also uses an x86 setup wrapper for x64. The exact release
            # digest pins the payload architecture independently of that wrapper.
            image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
            records = {
                (table.entries[b"ProductName"], table.entries[b"CompanyName"], table.entries[b"ProductVersion"],
                 table.entries[b"InternalName"])
                for group in image.FileInfo for resource in group if resource.Key == b"StringFileInfo"
                for table in resource.StringTable
            }
            (name, publisher, version, internal), = records
            version = version.decode("ascii")
            if (name, publisher, internal) != (b"7-Zip", b"Igor Pavlov", b"7zipInstall") or not re.fullmatch(
                    r"[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}", version):
                raise ValueError
    except (pefile.PEFormatError, ValueError, KeyError, AttributeError) as error:
        raise HTTPException(422, "software_exe_unsupported") from error
    return {"recipe": "7zip", "name": name.decode(), "publisher": publisher.decode(),
            "version": version, "architecture": architecture}


def inspect(path, kind, sha256):
    metadata = inspect_msi(path) if kind == "msi" else exe_recipe(path, sha256)
    signature = verify_signature(path, kind)
    status = "verified" if signature is True else "unsigned" if signature is False else signature
    return json.loads(json.dumps(metadata, default=str)), status


def lookup(db, package):
    row = db.execute("SELECT * FROM agent_software_packages WHERE id=%s", (package,)).fetchone()
    if not row:
        raise HTTPException(404, "software_package_unavailable")
    return row


def ticket(package):
    metadata = package["metadata"]
    return {"sha256": package["sha256"], "kind": package["kind"], "size_bytes": package["size_bytes"],
            **{key: metadata[key] for key in ("architecture", "version", "name", "publisher",
                                            "product_code", "upgrade_code", "recipe") if key in metadata}}


def download(software):
    path = blob(software["sha256"], software["kind"])
    if path.is_symlink() or not path.is_file() or path.stat().st_size != software["size_bytes"]:
        raise HTTPException(409, "software_package_unavailable")
    return FileResponse(path, media_type="application/octet-stream", headers={"Cache-Control": "no-store"})


def install_routes(app, Db, Cred, account, audit):
    def authorize(db, cred):
        user = account(db, cred)
        if "deployment" not in managed_ad.session_permissions(user):
            raise HTTPException(403, "Software deployment permission required")
        return user

    @app.get(PREFIX + "/devices")
    def devices(db: Db, cred: Cred, q: Annotated[str, Query(max_length=100)] = "",
                offset: Annotated[int, Query(ge=0, le=10000)] = 0):
        authorize(db, cred)
        rows = db.execute(
            """SELECT d.id,d.hostname FROM devices d
               JOIN native_windows_agents n ON n.device_id=d.id AND n.agent_hash=d.agent_hash
               WHERE d.enabled AND d.windows_enrollment AND n.protocol>=3
                 AND NOT EXISTS (SELECT FROM managed_rds_hosts WHERE device_id=d.id)
                 AND NOT EXISTS (SELECT FROM ad_workstations a WHERE a.dns_name=d.dns_name AND a.device_class<>'workstation')
                 AND n.seen_at>clock_timestamp()-interval '25 seconds'
                 AND strpos(lower(d.hostname),lower(%s))>0
               ORDER BY lower(d.hostname),d.id LIMIT 101 OFFSET %s""", (q, offset),
        ).fetchall()
        return {"rows": rows[:100], "more": len(rows) > 100}

    @app.post(PREFIX + "/devices/{device_id}/refresh", status_code=202)
    def refresh(device_id: UUID, db: Db, cred: Cred):
        user = authorize(db, cred)
        row = db.execute(
            "SELECT id FROM devices WHERE id=%s AND enabled AND agent_hash IS NOT NULL AND windows_enrollment "
            "AND NOT EXISTS (SELECT FROM managed_rds_hosts WHERE device_id=devices.id) "
            "AND NOT EXISTS (SELECT FROM ad_workstations a WHERE a.dns_name=devices.dns_name AND a.device_class<>'workstation')",
            (device_id,),
        ).fetchone()
        if not row:
            raise HTTPException(409, "Native agent unavailable")
        requested = db.execute(
            """INSERT INTO software_inventory_refresh(device_id) VALUES (%s)
               ON CONFLICT(device_id) DO UPDATE SET requested_at=excluded.requested_at
               WHERE software_inventory_refresh.requested_at < clock_timestamp()-interval '1 minute'
               RETURNING requested_at""", (device_id,),
        ).fetchone()
        if requested:
            audit(db, user["username"], "software_inventory_refresh", device_id, "queued")
        return {"queued": True}

    @app.get(PREFIX + "/packages")
    def packages(db: Db, cred: Cred, offset: Annotated[int, Query(ge=0, le=10000)] = 0):
        authorize(db, cred)
        rows = db.execute(
            "SELECT * FROM agent_software_packages ORDER BY created_at DESC,id LIMIT 101 OFFSET %s", (offset,),
        ).fetchall()
        return {"rows": rows[:100], "more": len(rows) > 100}

    @app.post(PREFIX + "/packages", status_code=201)
    async def upload(request: Request, db: Db, cred: Cred,
                     filename: Annotated[str, Query(min_length=5, max_length=255)],
                     accept_unsigned: bool = False,
                     accept_signature: Literal["signer_untrusted", "tsa_untrusted", "signer_and_tsa_untrusted"] | None = None):
        await run_in_threadpool(authorize, db, cred)
        kind = filename.rpartition(".")[2].lower()
        if kind not in {"msi", "exe"} or re.search(r"[/\\\x00-\x1f]", filename):
            raise HTTPException(422, "software_file_type")
        if request.headers.get("content-type") != "application/octet-stream":
            raise HTTPException(415, "Expected application/octet-stream")
        length = request.headers.get("content-length")
        if length and (not length.isdecimal() or int(length) > LIMIT):
            raise HTTPException(413, "software_upload_limit")

        digest = hashlib.sha256()
        size = 0
        with NamedTemporaryFile(dir=directory(), suffix=f".{kind}") as scratch:
            async for data in request.stream():
                size += len(data)
                if size > LIMIT:
                    raise HTTPException(413, "software_upload_limit")
                digest.update(data)
                await run_in_threadpool(scratch.write, data)
            if size == 0 or length and size != int(length):
                raise HTTPException(422, "software_upload_incomplete")
            await run_in_threadpool(scratch.flush)
            sha256 = digest.hexdigest()
            metadata, signature = await run_in_threadpool(inspect, Path(scratch.name), kind, sha256)
            user = await run_in_threadpool(authorize, db, cred)
            if await request.is_disconnected():
                raise HTTPException(400, "software_upload_incomplete")
            if signature == "unsigned" and not accept_unsigned:
                raise HTTPException(409, "msi_unsigned_confirmation_required")

            if signature not in ("verified", "unsigned") and accept_signature != signature:
                raise HTTPException(409, f"msi_{signature}_confirmation_required")

            def register():
                # Reuse the immutable digest-named bytes of old packages without importing approvals.
                link_file(Path(scratch.name), blob(sha256, kind), sha256)
                row = db.execute(
                    """INSERT INTO agent_software_packages
                       (id,sha256,size_bytes,filename,kind,metadata,signature,uploaded_by)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                       ON CONFLICT(sha256) DO UPDATE SET signature=excluded.signature RETURNING *""",
                    (uuid4(), sha256, size, filename, kind, Jsonb(metadata), signature, user["username"]),
                ).fetchone()
                audit(db, user["username"], "software_package_upload", row["id"],
                      "verified" if signature == "verified" else f"{signature}_warning_accepted")
                return row

            return await run_in_threadpool(register)


def observed_install(product, programs):
    def equal_version(left, right):
        if product["kind"] == "msi":
            version = msi_version(left)
            return version is not None and version == msi_version(right)
        def numeric(value):
            if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", value):
                return None
            return tuple((list(map(int, value.split("."))) + [0] * 4)[:4])
        version = numeric(left)
        return version is not None and version == numeric(right)

    return any(equal_version(item.version, product["version"]) and
               (str(item.product_code) == product["product_code"] if product["kind"] == "msi" else
                re.fullmatch(r"7-Zip(?: [\d.]+)?(?: \((?:x64|x86|arm64)(?: edition)?\))?", item.name, re.IGNORECASE)
                and (item.publisher or "").casefold() == "igor pavlov") for item in programs)


def decorate_device_programs(db, programs):
    codes = {entry.get("product_code") for entry in programs if entry.get("product_code")}
    if not codes:
        return
    matches = db.execute(
        """SELECT metadata FROM agent_software_packages WHERE kind='msi'
           AND (metadata->>'product_code'=ANY(%s) OR metadata->>'upgrade_code' IN (
                SELECT metadata->>'upgrade_code' FROM agent_software_packages
                WHERE kind='msi' AND metadata->>'product_code'=ANY(%s)))""", (list(codes), list(codes)),
    ).fetchall()
    related = {}
    upgrades = {}
    for row in matches:
        item = row["metadata"]
        family = item.get("upgrade_code") or item["product_code"]
        related[item["product_code"]] = family
        version = msi_version(item["version"])
        key = (family, item["architecture"])
        previous = upgrades.get(key)
        if version and (previous is None or version > previous[0]):
            upgrades[key] = (version, item["version"])
    for entry in programs:
        upgrade = related.get(entry.get("product_code"))
        if upgrade is None:
            continue
        entry["in_catalog"] = True
        architecture = {"32": "x86", "64": "x64"}.get(entry.get("registry_view"))
        latest = upgrades.get((upgrade, architecture))
        current = msi_version(entry.get("version"))
        if current and latest and current < latest[0]:
            entry["catalog_update"] = latest[1]
