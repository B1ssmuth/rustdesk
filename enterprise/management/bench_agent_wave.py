"""One poll per synthetic workstation through ASGI and disposable PostgreSQL.

Run as a standalone dev tool. No external API or DSN is accepted. Timings
include application work, opening a connection, SQL and transaction commit.
"""
import asyncio
import os
import secrets
import statistics
import tempfile
import time
from pathlib import Path
from uuid import uuid4

import httpx
import pgserver
import psycopg

from app import create_app, digest
from migrate import migrate
from native_contract import AGENT_PREFIX


def seed(db, start, end):
    agents = []
    with db.cursor() as cur:
        with cur.copy("""COPY devices (id,computer_sid,hostname,dns_name,yesdesk_id,
                                       agent_hash,windows_enrollment) FROM STDIN""") as copy:
            for i in range(start, end):
                device, token = uuid4(), secrets.token_urlsafe(32)
                name = f"fixture{i}"
                copy.write_row((device, f"S-1-5-21-1-2-3-{1001+i}", name, name + ".mcm.ru",
                                name, digest(token), True))
                agents.append((device, token))
    db.execute("""INSERT INTO ad_workstations(object_id,dns_name,hostname,ou_path,computer_sid,account_enabled)
                  SELECT id,dns_name,hostname,ARRAY['Workstations'],computer_sid,true FROM devices
                  ON CONFLICT DO NOTHING""")
    db.execute("""INSERT INTO managed_device_leases(device_id,ad_id,agent_hash,public_key,valid_until)
                  SELECT id,id,agent_hash,decode(agent_hash,'hex'),now()+interval '1 hour' FROM devices
                  ON CONFLICT DO NOTHING""")
    db.commit()
    return agents


async def wave(client, agents):
    limit = asyncio.Semaphore(16)
    durations = []

    async def poll(device, token):
        async with limit:
            started = time.perf_counter()
            response = await client.post(
                AGENT_PREFIX.format(device_id=device) + "/poll",
                headers={"Authorization": f"Bearer {token}", "X-Yesdesk-Native-Protocol": "2",
                         "X-Yesdesk-Agent-Software": "1", "X-Yesdesk-Agent-Files": "4",
                         "X-Yesdesk-Operator-Admin": "1", "X-Yesdesk-Maintenance": "3",
                         "X-Yesdesk-Session-Lock": "1"},
                json={"nonce": secrets.token_hex(24)},
            )
            if response.status_code != 200 or response.json() != {"job": None}:
                raise RuntimeError(f"Unexpected poll response, HTTP {response.status_code}")
            durations.append((time.perf_counter() - started) * 1000)

    start = time.perf_counter()
    await asyncio.gather(*(poll(*agent) for agent in agents))
    elapsed = time.perf_counter() - start
    p95 = sorted(durations)[len(durations) * 95 // 100 - 1]
    print(f"{len(agents)} polls, {elapsed:.2f} s, {len(agents)/elapsed:.1f} req/s, "
          f"p50/p95 {statistics.median(durations):.1f}/{p95:.1f} ms", flush=True)


async def run(uri):
    migrate()
    api = create_app(None, None, None, {}, enrolled_agents=True)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api), base_url="https://fixture.invalid",
                                trust_env=False) as client:
        with psycopg.connect(uri) as db:
            agents = []
            for count in (500, 1000, 2000):
                agents.extend(seed(db, len(agents), count))
                await wave(client, agents)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        server = pgserver.get_server(root / "pgdata", cleanup_mode="delete")
        try:
            uri = server.get_uri("postgres")
            (root / "dsn").write_text(uri, encoding="utf-8")
            (root / "private").mkdir()
            os.environ["YESDESK_DATABASE_URL_FILE"] = str(root / "dsn")
            os.environ["YESDESK_SOFTWARE_STORAGE"] = directory
            asyncio.run(run(uri))
        finally:
            server.cleanup()
