"""PostgreSQL backup-and-restore drill.

Dumps the live database (pg_dump custom format, one consistent snapshot), restores it into a NEW scratch database on
the same server, and proves the restore is usable:

  1. every table in the source exists in the restore, and no table has more rows than the source
     (the source may have grown since the snapshot; the restore may never invent rows);
  2. every encrypted secret (credentials.ciphertext) decrypts with the master key, which is what a restore is
     useless without;
  3. the application's own schema initialisation runs cleanly against the restored copy.

The source is only read. The scratch database is dropped at the end unless --keep is given.

    python deploy/restore_drill.py --pg-bin /usr/lib/postgresql/16/bin
      (reads CATAPHRACT_DATABASE_URL and CATAPHRACT_MASTER_KEY from the environment)

Run it from a checkout of this repository (it initialises the app from ./backend) on any host with the PostgreSQL 16
client tools and the Python requirements that can reach the database.
Exit code 0 means the drill passed.
"""
from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import psycopg
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from psycopg import sql


def with_db(url: str, dbname: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "/" + dbname, p.query, p.fragment))


def redact(url: str) -> str:
    p = urlsplit(url)
    host = p.hostname or ""
    return f"{p.scheme}://{p.username or ''}:***@{host}{':' + str(p.port) if p.port else ''}{p.path}"


def tool(pg_bin: str, name: str) -> str:
    exe = name + (".exe" if os.name == "nt" else "")
    path = Path(pg_bin) / exe if pg_bin else shutil.which(name)
    if not path or not Path(path).exists():
        sys.exit(f"{name} not found (use --pg-bin)")
    return str(path)


def counts(url: str) -> dict:
    with psycopg.connect(url) as c:
        tables = [r[0] for r in c.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'")]
        return {t: c.execute(sql.SQL("SELECT COUNT(*) FROM {}").format(sql.Identifier(t))).fetchone()[0] for t in tables}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", default=os.environ.get("CATAPHRACT_DATABASE_URL"), help="defaults to CATAPHRACT_DATABASE_URL")
    ap.add_argument("--pg-bin", default=os.environ.get("PGBIN", ""), help="directory holding pg_dump and pg_restore")
    ap.add_argument("--keep", action="store_true", help="keep the scratch database and the dump file")
    ap.add_argument("--from-dump", metavar="PATH", help="restore this existing dump (e.g. one from the backup volume, checked "
                    "against its .sha256 file) instead of taking a new one; the source is then only used to reach the server")
    a = ap.parse_args()
    if not a.source or not a.source.startswith("postgres"):
        sys.exit("A PostgreSQL --source URL (or CATAPHRACT_DATABASE_URL) is required")
    key = os.environ.get("CATAPHRACT_MASTER_KEY")
    if not key:
        sys.exit("CATAPHRACT_MASTER_KEY is required: a restore without it cannot decrypt any stored secret")
    # During a key rotation, data may still be under CATAPHRACT_MASTER_KEY_PREVIOUS keys (see backend/app/rotate_keys.py).
    previous = [k.strip() for k in os.environ.get("CATAPHRACT_MASTER_KEY_PREVIOUS", "").split(",") if k.strip()]
    fernet = MultiFernet([Fernet(key.encode())] + [Fernet(k.encode()) for k in previous])

    scratch = "restore_drill_" + secrets.token_hex(4)
    scratch_url = with_db(a.source, scratch)
    admin_url = with_db(a.source, "postgres")
    work = Path(tempfile.mkdtemp(prefix="cataphract-drill-"))
    dump = work / "drill.dump"
    print(f"source:  {redact(a.source)}\nscratch: {scratch}")
    ok, t0 = True, time.time()
    try:
        if a.from_dump:
            dump = Path(a.from_dump)
            if not dump.is_file():
                sys.exit(f"{dump} not found")
            side = dump.with_name(dump.name + ".sha256")
            if side.exists():
                import hashlib
                want = side.read_text().split()[0]
                got = hashlib.sha256(dump.read_bytes()).hexdigest()
                if want != got:
                    ok = False
                    print("FAIL     the dump does not match its .sha256 checksum")
                    raise SystemExit(1)
                print("dump:    checksum matches")
            print(f"dump:    {dump.name}, {dump.stat().st_size / 1e6:.1f} MB (existing backup)")
        else:
            subprocess.run([tool(a.pg_bin, "pg_dump"), "-Fc", "--no-owner", "-f", str(dump), "-d", a.source], check=True)
            t_dump = time.time() - t0
            print(f"dump:    {dump.stat().st_size / 1e6:.1f} MB in {t_dump:.1f}s")

        with psycopg.connect(admin_url, autocommit=True) as c:
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(scratch)))
        t1 = time.time()
        subprocess.run([tool(a.pg_bin, "pg_restore"), "--no-owner", "--exit-on-error", "-d", scratch_url, str(dump)], check=True)
        t_restore = time.time() - t1
        print(f"restore: {t_restore:.1f}s")

        src, dst = counts(a.source), counts(scratch_url)
        missing = sorted(set(src) - set(dst))
        invented = {t: (src[t], dst[t]) for t in dst if t in src and dst[t] > src[t]}
        grown = {t: src[t] - dst[t] for t in dst if t in src and src[t] > dst[t]}
        print(f"tables:  {len(dst)} restored, {sum(dst.values())} rows")
        if a.from_dump:
            missing, invented, grown = [], {}, {}  # an older backup legitimately differs from the live database
        if missing:
            ok = False
            print(f"FAIL     tables missing from the restore: {', '.join(missing)}")
        if invented:
            ok = False
            print(f"FAIL     restore has more rows than the source: {invented}")
        if grown:
            print(f"note     source gained rows after the snapshot (expected on a live system): {grown}")

        good = bad = 0
        with psycopg.connect(scratch_url) as c:
            if "credentials" in dst:
                for (ct,) in c.execute("SELECT ciphertext FROM credentials"):
                    try:
                        fernet.decrypt(bytes(ct) if not isinstance(ct, str) else ct.encode())
                        good += 1
                    except InvalidToken:
                        bad += 1
        print(f"secrets: {good} decrypt, {bad} do not")
        if bad:
            ok = False
            print("FAIL     some secrets do not decrypt with this master key")

        env = dict(os.environ, CATAPHRACT_DATABASE_URL=scratch_url, CATAPHRACT_DATA_DIR=str(work / "data"))
        backend = Path(__file__).resolve().parent.parent / "backend"
        r = subprocess.run([sys.executable, "-c", "from app import store; store.init(); "
                            "print(store.q('SELECT COUNT(*) AS n FROM orgs', one=True)['n'])"],
                           cwd=backend, env=env, capture_output=True, text=True)
        if r.returncode:
            ok = False
            print("FAIL     the application could not initialise against the restore:\n" + r.stderr[-2000:])
        else:
            print(f"app:     schema init ok, {r.stdout.strip()} organization(s) readable")
        print(f"total:   {time.time() - t0:.1f}s  ->  {'PASS' if ok else 'FAIL'}")
    finally:
        if a.keep:
            print(f"kept:    database {scratch}, dump {dump}")
        else:
            with psycopg.connect(admin_url, autocommit=True) as c:
                c.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(scratch)))
            shutil.rmtree(work, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
