"""Measure the SQL part of empty-queue polling in a temporary local cluster only."""
import ast
import statistics
import tempfile
import time
from pathlib import Path

import pgserver
import psycopg


def run(db, root):
    tree = ast.parse((root / "native_windows.py").read_text(encoding="utf-8"))
    queries = []
    for name in ("expire", "poll"):
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)
        for node in ast.walk(fn):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                sql = node.value.strip()
                if sql.startswith(("UPDATE native_windows_jobs\n", "DELETE FROM native_windows_jobs",
                                   "SELECT * FROM native_windows_jobs WHERE device_id=%s AND state='queued'")) and sql.count("%s") == 1:
                    queries.append(sql)
    assert len(queries) == 3, queries
    db.execute("CREATE TABLE devices(id uuid PRIMARY KEY)")
    for migration in ("023", "025", "027"):
        for statement in next(root.glob(migration + "_*.sql")).read_text(encoding="utf-8").split(";"):
            if "native_windows_jobs" in statement or "native_windows_agents" in statement:
                db.execute(statement)
    for count in (500, 1000, 2000):
        db.execute("TRUNCATE devices CASCADE")
        db.execute("INSERT INTO devices SELECT md5(i::text)::uuid FROM generate_series(1,%s) i", (count,))
        db.execute("""INSERT INTO native_windows_jobs
                       (id,device_id,agent_hash,username,operator_sid,session_hash,operation,arguments,state,expires_at)
                       SELECT gen_random_uuid(),id,'fixture','op','sid','session',
                         CASE WHEN i<=5 THEN 'software_install' ELSE 'process_list' END,
                         '{}','completed',now()-i*interval '1 hour' FROM devices CROSS JOIN generate_series(1,20) i""")
        db.execute("ANALYZE native_windows_jobs")
        ids = db.execute("SELECT id FROM devices LIMIT 70").fetchall()
        for indexed in (False, True):
            if indexed:
                db.execute((root / "032_native_job_device_expiry.sql").read_text(encoding="utf-8"))
            times = []
            for args in ids:
                start = time.perf_counter()
                for sql in queries:
                    db.execute(sql, args)
                times.append(1000 * (time.perf_counter() - start))
            times = sorted(times[10:])
            print(count, indexed, "p50/p95 ms", round(statistics.median(times), 3), round(times[56], 3), flush=True)
            if indexed:
                db.execute("DROP INDEX native_windows_jobs_device_expiry")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        server = pgserver.get_server(Path(folder) / "data", cleanup_mode="delete")
        try:
            with psycopg.connect(server.get_uri("postgres")) as db:
                run(db, Path(__file__).resolve().parent)
        finally:
            server.cleanup()
