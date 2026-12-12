"""
MediGuard AI - audit-log tampering experiments (A1-A6) for the paper.

Works ONLY on copies of secure_logs.db and audit_anchor.json (the real files are
never changed). Uses its own verifier (same rules as app.py): the SHA-256 hash
chain AND the HMAC-signed anchor that stores the newest entry outside the DB.

Run from the project folder (needs at least 10 rows in secure_logs.db):
    python tools/audit_tamper_test.py
Results: evaluation_results/audit_tamper_results.txt

  A0  Untouched copy                               -> expected: VALID
  A1  Change one stored temperature                 -> expected: DETECTED (chain)
  A2  Delete a row in the middle                    -> expected: DETECTED (chain)
  A3  Delete the newest rows (tail truncation)      -> expected: DETECTED (anchor)
  A4  Replace the DB with an older copy             -> expected: DETECTED (anchor)
  A5  Change a row AND recompute all hashes         -> expected: DETECTED (anchor)
  A6  Roll back the DB AND the anchor file together -> expected: NOT detected
      (limitation: the anchor must be stored where the attacker cannot write)
"""
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import sys
import tempfile

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

SRC = sys.argv[1] if len(sys.argv) > 1 else "secure_logs.db"
ANCHOR_SRC = sys.argv[2] if len(sys.argv) > 2 else os.getenv("MEDIGUARD_AUDIT_ANCHOR_PATH", "audit_anchor.json")
OUT_DIR = "evaluation_results"
FIELDS = ["timestamp", "device_name", "temperature", "humidity", "ml_prediction",
          "anomaly_status", "risk_score", "risk_level", "attack_status"]


def anchor_key():
    explicit = os.getenv("MEDIGUARD_AUDIT_KEY")
    if explicit:
        return explicit.encode("utf-8")
    secret = os.getenv("MEDIGUARD_HMAC_SECRET")
    if not secret:
        return None
    return hmac.new(secret.encode("utf-8"), b"mediguard-audit-anchor", hashlib.sha256).digest()


KEY = anchor_key()


def mac(last_id, last_hash, count):
    return hmac.new(KEY, f"{last_id}|{last_hash}|{count}".encode("utf-8"), hashlib.sha256).hexdigest()


def h(row, prev):
    raw = "|".join(str(row[f]) for f in FIELDS) + "|" + str(prev)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def rows_of(db):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM secure_logs ORDER BY id")]
    conn.close()
    return rows


def verify(db, anchor_file):
    """Return (result, reason). result is 'VALID' or 'DETECTED'."""
    rows = rows_of(db)
    prev = "GENESIS"
    for r in rows:
        if r["previous_hash"] != prev or h(r, r["previous_hash"]) != r["current_hash"]:
            return "DETECTED", f"chain broken at row id {r['id']}"
        prev = r["current_hash"]
    try:
        a = json.load(open(anchor_file))
    except (OSError, ValueError):
        return "DETECTED", "anchor missing"
    if KEY is not None and not hmac.compare_digest(a.get("mac", ""), mac(a["last_id"], a["last_hash"], a["count"])):
        return "DETECTED", "anchor signature invalid"
    last_id = rows[-1]["id"] if rows else 0
    last_hash = rows[-1]["current_hash"] if rows else "GENESIS"
    if (a["last_id"], a["last_hash"], a["count"]) != (last_id, last_hash, len(rows)):
        return "DETECTED", f"end of log does not match anchor (anchor id {a['last_id']}, log id {last_id})"
    return "VALID", "chain and anchor match"


def run(db, sql, params=()):
    conn = sqlite3.connect(db)
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def anchor_for(db, path):
    """Write a correctly signed anchor for the current state of db (used to build the 'older copy')."""
    rows = rows_of(db)
    last_id, last_hash = (rows[-1]["id"], rows[-1]["current_hash"]) if rows else (0, "GENESIS")
    data = {"last_id": last_id, "last_hash": last_hash, "count": len(rows)}
    data["mac"] = mac(last_id, last_hash, len(rows)) if KEY else ""
    json.dump(data, open(path, "w"))


def main():
    for f in (SRC, ANCHOR_SRC):
        if not os.path.exists(f):
            raise SystemExit(f"{f} not found. Run from the project folder after the server has logged readings.")
    if KEY is None:
        print("WARNING: MEDIGUARD_HMAC_SECRET not found in .env; anchor signatures are not checked.\n")
    tmp = tempfile.mkdtemp(prefix="mg_tamper_")
    base, base_anchor = os.path.join(tmp, "base.db"), os.path.join(tmp, "base_anchor.json")
    shutil.copy(SRC, base)
    shutil.copy(ANCHOR_SRC, base_anchor)
    rows = rows_of(base)
    n = len(rows)
    if n < 10:
        raise SystemExit(f"Only {n} rows in {SRC}; let the system log at least 10 readings first.")
    res, why = verify(base, base_anchor)
    if res != "VALID":
        raise SystemExit(f"The original log is not valid ({why}). Start a clean log first.")
    mid = rows[n // 2]["id"]
    lines = [f"Source: {SRC} + {ANCHOR_SRC}   rows: {n}   middle row id: {mid}", ""]

    # an "older copy": the log 3 rows ago, with the anchor that was valid at that time
    old_db, old_anchor = os.path.join(tmp, "old.db"), os.path.join(tmp, "old_anchor.json")
    shutil.copy(base, old_db)
    run(old_db, "DELETE FROM secure_logs WHERE id > ?", (rows[n - 4]["id"],))
    anchor_for(old_db, old_anchor)

    def case(name, desc, expected, prepare):
        db, an = os.path.join(tmp, name + ".db"), os.path.join(tmp, name + "_anchor.json")
        shutil.copy(base, db)
        shutil.copy(base_anchor, an)
        prepare(db, an)
        res, why = verify(db, an)
        ok = "as expected" if res == expected else "UNEXPECTED"
        lines.append(f"{name}  {desc:46s} -> {res:8s} ({why})  [{ok}]")

    def recompute(db, an):
        run(db, "UPDATE secure_logs SET temperature = temperature + 10 WHERE id = ?", (mid,))
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        prev = "GENESIS"
        for r in [dict(x) for x in conn.execute("SELECT * FROM secure_logs ORDER BY id")]:
            cur = h(r, prev)
            conn.execute("UPDATE secure_logs SET previous_hash=?, current_hash=? WHERE id=?", (prev, cur, r["id"]))
            prev = cur
        conn.commit()
        conn.close()

    case("A0", "untouched copy", "VALID", lambda db, an: None)
    case("A1", "change one temperature (+10 C)", "DETECTED",
         lambda db, an: run(db, "UPDATE secure_logs SET temperature = temperature + 10 WHERE id = ?", (mid,)))
    case("A2", "delete one middle row", "DETECTED",
         lambda db, an: run(db, "DELETE FROM secure_logs WHERE id = ?", (mid,)))
    case("A3", "delete newest 3 rows (tail truncation)", "DETECTED",
         lambda db, an: run(db, "DELETE FROM secure_logs WHERE id > ?", (rows[n - 4]["id"],)))
    case("A4", "restore an older copy of the DB", "DETECTED",
         lambda db, an: shutil.copy(old_db, db))
    case("A5", "change a row + recompute whole chain", "DETECTED", recompute)
    case("A6", "restore older DB AND older anchor together", "VALID",
         lambda db, an: (shutil.copy(old_db, db), shutil.copy(old_anchor, an)))
    lines.append("")
    lines.append("A6 is reported as VALID = the attack is NOT detected (expected limitation: keep the")
    lines.append("anchor on a separate machine or write-once storage the attacker cannot roll back).")

    os.makedirs(OUT_DIR, exist_ok=True)
    out = os.path.join(OUT_DIR, "audit_tamper_results.txt")
    with open(out, "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"\nSaved to {out}. The real files were not changed.")
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
