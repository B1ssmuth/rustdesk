"""Private, short-lived byte staging for one managed workstation job."""
import asyncio
import hashlib
import os
import tempfile
import time
from uuid import UUID

from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool
from starlette.responses import StreamingResponse

import agent_software

LIMIT = 64 * 1024 * 1024
LIFETIME = 180

MAX_LIMIT = 4 * 1024**3


def limit():
    value = os.getenv("YESDESK_WORKSTATION_TRANSFER_MAX_MIB", "64")
    if not value.isascii() or not value.isdecimal() or len(value) > 4:
        raise HTTPException(503, "file_transfer_policy_invalid")
    configured = int(value) * 1024**2
    if not 1024**2 <= configured <= MAX_LIMIT:
        raise HTTPException(503, "file_transfer_policy_invalid")
    return configured


def directory():
    root = agent_software.directory().parent / "workstation-transfers"
    try:
        root.mkdir(mode=0o700, exist_ok=True)
        if root.is_symlink() or not root.is_dir() or root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077:
            raise OSError()
    except OSError:
        raise HTTPException(503, "file_storage_unavailable") from None
    return root


def maintain(root):
    # Serializing stage writes via a DB advisory lock bounds both completed
    # artifacts and concurrent staging across Management workers.
    now = time.time()
    total = 0
    for item in root.iterdir():
        if item.suffix not in {".part", ".blob"}:
            continue
        try:
            stats = item.stat(follow_symlinks=False)
            if now - stats.st_mtime >= LIFETIME:
                item.unlink(missing_ok=True)
            else:
                total += stats.st_size
        except FileNotFoundError:
            pass
    if total > 3 * limit():
        raise HTTPException(429, "file_storage_busy")


_last_cleanup = 0


def cleanup(db):
    global _last_cleanup
    now = time.monotonic()
    if now - _last_cleanup < 30:
        return
    _last_cleanup = now
    try:
        private = agent_software.directory()
        if not (private.parent / "workstation-transfers").is_dir():
            return
        if db.execute("SELECT pg_try_advisory_xact_lock(458064) AS locked").fetchone()["locked"]:
            maintain(directory())
    except (OSError, HTTPException):
        # Transfers remain inaccessible after the job expires.
        pass


def size_header(request, maximum):
    length = request.headers.get("content-length", "")
    if not length.isascii() or not length.isdecimal() or len(length) > 10:
        raise HTTPException(411, "file_length_required")
    size = int(length)
    if size > maximum:
        raise HTTPException(413, "file_too_large")
    return size


async def stage(request, job_id: UUID, size: int, db, verify):
    root = directory()
    if not db.execute("SELECT pg_try_advisory_xact_lock(458064) AS locked").fetchone()["locked"]:
        raise HTTPException(429, "file_storage_busy")
    maintain(root)
    target = root / f"{job_id}.blob"
    if target.exists():
        raise HTTPException(409, "file_already_staged")
    digest = hashlib.sha256()
    received = 0
    with tempfile.NamedTemporaryFile(dir=root, suffix=".part", delete=False) as output:
        try:
            try:
                async with asyncio.timeout(80):
                    async for chunk in request.stream():
                        received += len(chunk)
                        if received > size:
                            raise HTTPException(413, "file_too_large")
                        digest.update(chunk)
                        await run_in_threadpool(output.write, chunk)
            except TimeoutError:
                raise HTTPException(408, "file_transfer_timeout") from None
            if received != size:
                raise HTTPException(422, "file_length_mismatch")
            await run_in_threadpool(output.flush)
            await run_in_threadpool(verify)
            os.replace(output.name, target)
        finally:
            if os.path.exists(output.name):
                os.unlink(output.name)
    return digest.hexdigest()


def stream(job_id: UUID, size: int, digest: str):
    target = directory() / f"{job_id}.blob"
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise HTTPException(409, "file_transfer_unavailable") from None
    source = os.fdopen(fd, "rb")
    if os.fstat(fd).st_size != size:
        source.close()
        raise HTTPException(409, "file_transfer_unavailable")

    def chunks():
        with source:
            while chunk := source.read(128 * 1024):
                yield chunk

    # Consume the slot before beginning the response. The opened inode stays
    # available to this response only, including after unlink.
    target.unlink(missing_ok=True)
    return StreamingResponse(chunks(), media_type="application/octet-stream", headers={
        "Content-Length": str(size), "X-Yesdesk-File-SHA256": digest, "Cache-Control": "no-store",
    })
