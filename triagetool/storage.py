"""Local SQLite store for scan history and analyst TP/FP feedback."""

from __future__ import annotations

import datetime
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import RuntimeConfig

# NIST-aligned Incident Response Playbook Templates for MSSP/SOC Cases
IR_PLAYBOOK_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "phishing_bec": {
        "label": "Phishing / BEC Compromise",
        "tasks": [
            ("containment", "Revoke active OAuth/M365 sessions & force password reset for targeted user(s)"),
            ("containment", "Purge malicious email across all tenant mailboxes (M365 Content Search / GW)"),
            ("containment", "Block sender domain, relay IPs, and phishing URLs at SEG & proxy"),
            ("eradication", "Audit inbox forwarding rules, delegates, and suspicious OAuth app grants"),
            ("eradication", "Check sign-in logs for impossible travel or adversary-in-the-middle (AiTM) tokens"),
            ("recovery", "Verify MFA enrollment (FIDO2/App) and re-enable user mailbox with monitoring"),
            ("lessons_learned", "Document root cause, SEG/DMARC gaps, and deliver client advisory brief"),
        ],
    },
    "malware_endpoint": {
        "label": "Malware / Endpoint Compromise",
        "tasks": [
            ("containment", "Network-isolate affected endpoint(s) via EDR while preserving live memory/evidence"),
            ("containment", "Block observed C2 domains, IPs, and file SHA-256 hashes across EDR & firewall"),
            ("eradication", "Hunt fleet-wide via KQL/Splunk/YARA for matching hash, filename, and C2 beacons"),
            ("eradication", "Remove persistence mechanisms (Run keys, scheduled tasks, services, cron jobs)"),
            ("recovery", "Reimage compromised host(s) or restore from verified clean backup"),
            ("recovery", "Rotate local admin & cached domain credentials exposed on affected host(s)"),
            ("lessons_learned", "Deploy new YARA/Sigma rules and record EDR/detection gaps in PIR"),
        ],
    },
    "ransomware_c2": {
        "label": "Ransomware / Active C2",
        "tasks": [
            ("containment", "Activate Incident Commander & isolate affected VLAN/subnets and hosts immediately"),
            ("containment", "Disable compromised privileged/domain accounts and KRBTGT reset planning if AD impacted"),
            ("containment", "Verify immutable/offline backup integrity before any recovery actions"),
            ("eradication", "Identify initial access vector (VPN/RDP/phish) and close exposed entry points"),
            ("eradication", "Sweep domain controllers, hypervisors, and file servers for dormant beacons/webshells"),
            ("recovery", "Rebuild critical servers in clean staging VLAN and restore validated backups"),
            ("lessons_learned", "Complete formal Post-Incident Review, regulatory/insurance timeline, and hardening plan"),
        ],
    },
    "generic": {
        "label": "Generic Security Incident (NIST 800-61)",
        "tasks": [
            ("containment", "Confirm scope & blast radius (identify all affected hosts, users, and accounts)"),
            ("containment", "Apply short-term containment (isolate host / disable account / block IOCs)"),
            ("eradication", "Eliminate malicious artifacts, persistence, and attacker access paths"),
            ("recovery", "Restore affected systems to normal operation and monitor for re-infection"),
            ("lessons_learned", "Complete Root Cause Analysis, control gap summary, and client handoff brief"),
        ],
    },
}


def _iso_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_ts(val: Optional[str]) -> Optional[float]:
    s = str(val or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _fmt_duration(seconds: Optional[float]) -> str:
    if seconds is None or seconds < 0:
        return "—"
    sec = int(seconds)
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    if hours > 0:
        return f"{hours}h {mins}m"
    if mins > 0:
        return f"{mins}m"
    return f"{sec}s"


def _compute_case_metrics(case: Dict[str, Any]) -> Dict[str, Any]:
    pz = _parse_iso_ts(case.get("patient_zero_at"))
    det = _parse_iso_ts(case.get("detected_at"))
    con = _parse_iso_ts(case.get("contained_at"))
    cls = _parse_iso_ts(case.get("closed_at"))

    dwell = (det - pz) if (pz is not None and det is not None and det >= pz) else None
    mttc = (con - det) if (det is not None and con is not None and con >= det) else None
    res_t = (cls - det) if (det is not None and cls is not None and cls >= det) else None

    assets = case.get("assets") or []
    contained_states = {"isolated", "creds_reset", "remediated"}
    assets_contained = sum(1 for a in assets if str(a.get("containment_status") or "").lower() in contained_states)

    tasks = case.get("tasks") or []
    tasks_done = sum(1 for t in tasks if int(t.get("completed") or 0) == 1)
    pb_pct = int(round((tasks_done / len(tasks)) * 100)) if tasks else 0

    return {
        "dwell_seconds": int(dwell) if dwell is not None else None,
        "mttc_seconds": int(mttc) if mttc is not None else None,
        "resolution_seconds": int(res_t) if res_t is not None else None,
        "dwell_label": _fmt_duration(dwell),
        "mttc_label": _fmt_duration(mttc),
        "resolution_label": _fmt_duration(res_t),
        "assets_total": len(assets),
        "assets_contained": assets_contained,
        "tasks_total": len(tasks),
        "tasks_completed": tasks_done,
        "playbook_pct": pb_pct,
    }

# Benign XML/namespace/infrastructure domains ignored during cross-scan correlation
CORRELATION_NOISE_DOMAINS = {
    "w3.org",
    "www.w3.org",
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "purl.org",
    "ns.adobe.com",
    "xml.org",
    "googleapis.com",
    "fonts.googleapis.com",
    "gstatic.com",
    "localhost",
}


class HistoryStore:
    """Thread-safe SQLite WAL persistence for triage history, IOC index, clients, and analyst labels."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path or RuntimeConfig().cache_path
        self._enabled = True
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts INTEGER NOT NULL,
                        artifact_id TEXT NOT NULL,
                        display_name TEXT NOT NULL,
                        artifact_type TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        scoring_mode TEXT NOT NULL,
                        risk_score REAL NOT NULL,
                        confidence REAL NOT NULL,
                        verdict TEXT NOT NULL,
                        report_json TEXT NOT NULL,
                        client_id INTEGER,
                        client_name TEXT DEFAULT ''
                    )
                    """
                )
                cols = {r[1] for r in conn.execute("PRAGMA table_info(scan_history)").fetchall()}
                if "client_id" not in cols:
                    conn.execute("ALTER TABLE scan_history ADD COLUMN client_id INTEGER")
                if "client_name" not in cols:
                    conn.execute("ALTER TABLE scan_history ADD COLUMN client_name TEXT DEFAULT ''")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_iocs (
                        history_id INTEGER NOT NULL,
                        ioc_type TEXT NOT NULL,
                        ioc_value TEXT NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_scan_iocs_val ON scan_iocs(ioc_value)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_scan_iocs_hid ON scan_iocs(history_id)")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS client_profiles (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT UNIQUE NOT NULL,
                        domains_json TEXT DEFAULT '[]',
                        vip_names_json TEXT DEFAULT '[]',
                        allowlist_json TEXT DEFAULT '[]',
                        strict_offline INTEGER DEFAULT 0
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS analyst_feedback (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts INTEGER NOT NULL,
                        history_id INTEGER,
                        artifact_id TEXT NOT NULL,
                        label TEXT NOT NULL,
                        note TEXT DEFAULT ''
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incident_cases (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        title TEXT NOT NULL,
                        client_id INTEGER,
                        client_name TEXT DEFAULT '',
                        status TEXT DEFAULT 'OPEN',
                        severity TEXT DEFAULT 'MEDIUM',
                        notes TEXT DEFAULT '',
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL,
                        lead_analyst TEXT DEFAULT '',
                        initial_access_vector TEXT DEFAULT '',
                        patient_zero_at TEXT DEFAULT '',
                        detected_at TEXT DEFAULT '',
                        contained_at TEXT DEFAULT '',
                        closed_at TEXT DEFAULT '',
                        root_cause TEXT DEFAULT '',
                        control_gaps TEXT DEFAULT '',
                        lessons_learned TEXT DEFAULT '',
                        correlation_key TEXT DEFAULT ''
                    )
                    """
                )
                case_cols = {r[1] for r in conn.execute("PRAGMA table_info(incident_cases)").fetchall()}
                for col_name in (
                    "lead_analyst", "initial_access_vector", "patient_zero_at",
                    "detected_at", "contained_at", "closed_at",
                    "root_cause", "control_gaps", "lessons_learned",
                    "correlation_key",
                ):
                    if col_name not in case_cols:
                        conn.execute(f"ALTER TABLE incident_cases ADD COLUMN {col_name} TEXT DEFAULT ''")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_cases_corr ON incident_cases(correlation_key)")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS case_assets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_id INTEGER NOT NULL,
                        asset_type TEXT NOT NULL DEFAULT 'host',
                        identifier TEXT NOT NULL,
                        criticality TEXT NOT NULL DEFAULT 'standard',
                        privilege TEXT NOT NULL DEFAULT 'standard',
                        containment_status TEXT NOT NULL DEFAULT 'uncontained',
                        notes TEXT DEFAULT '',
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_case_assets_cid ON case_assets(case_id)")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS case_timeline (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_id INTEGER NOT NULL,
                        event_time TEXT NOT NULL,
                        phase TEXT NOT NULL DEFAULT 'note',
                        actor TEXT NOT NULL DEFAULT 'analyst',
                        title TEXT NOT NULL,
                        details TEXT DEFAULT ''
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_case_timeline_cid ON case_timeline(case_id)")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS case_tasks (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_id INTEGER NOT NULL,
                        phase TEXT NOT NULL DEFAULT 'containment',
                        title TEXT NOT NULL,
                        owner TEXT DEFAULT '',
                        completed INTEGER NOT NULL DEFAULT 0,
                        completed_at TEXT DEFAULT ''
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_case_tasks_cid ON case_tasks(case_id)")
                # Prevent duplicate playbook tasks under concurrent clicks/requests
                try:
                    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_case_tasks_uniq ON case_tasks(case_id, title)")
                except sqlite3.IntegrityError:
                    pass
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS case_scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_id INTEGER NOT NULL,
                        history_id INTEGER NOT NULL,
                        added_at INTEGER NOT NULL,
                        UNIQUE(case_id, history_id)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS case_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_id INTEGER NOT NULL,
                        source TEXT NOT NULL DEFAULT 'wazuh',
                        fingerprint TEXT NOT NULL,
                        occurrences INTEGER NOT NULL DEFAULT 1,
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        agent_name TEXT DEFAULT '',
                        agent_id TEXT DEFAULT '',
                        agent_ip TEXT DEFAULT '',
                        rule_id TEXT DEFAULT '',
                        rule_level INTEGER DEFAULT 0,
                        rule_description TEXT DEFAULT '',
                        rule_groups_json TEXT DEFAULT '[]',
                        mitre_json TEXT DEFAULT '{}',
                        username TEXT DEFAULT '',
                        srcuser TEXT DEFAULT '',
                        dstuser TEXT DEFAULT '',
                        srcip TEXT DEFAULT '',
                        dstip TEXT DEFAULT '',
                        command_line TEXT DEFAULT '',
                        file_path TEXT DEFAULT '',
                        sha256 TEXT DEFAULT '',
                        md5 TEXT DEFAULT '',
                        rootcheck_title TEXT DEFAULT '',
                        full_log TEXT DEFAULT '',
                        parsed_json TEXT DEFAULT '{}',
                        raw_json TEXT NOT NULL DEFAULT '{}',
                        timeline_id INTEGER,
                        UNIQUE(case_id, fingerprint)
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_case_events_cid ON case_events(case_id)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_case_events_fp ON case_events(case_id, fingerprint)")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_fingerprints (
                        history_id INTEGER PRIMARY KEY,
                        sha256 TEXT NOT NULL,
                        imphash TEXT DEFAULT '',
                        minhash_json TEXT DEFAULT '[]',
                        verdict TEXT DEFAULT '',
                        display_name TEXT DEFAULT '',
                        artifact_type TEXT DEFAULT '',
                        client_name TEXT DEFAULT ''
                    )
                    """
                )
        except (OSError, sqlite3.Error):
            self._enabled = False

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5.0)
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _extract_indexable_iocs(self, result_dict: Dict[str, Any]) -> List[tuple[str, str]]:
        from .enrichment import collect_iocs

        iocs = collect_iocs(result_dict)
        pairs: List[tuple[str, str]] = []
        seen = set()
        for k in ("sha256", "md5", "urls", "domains", "ips", "senders"):
            for raw in iocs.get(k) or []:
                val = str(raw).strip().lower()
                if not val or len(val) < 4:
                    continue
                if k == "domains" and val in CORRELATION_NOISE_DOMAINS:
                    continue
                if k == "urls" and any(f"://{d}" in val for d in CORRELATION_NOISE_DOMAINS):
                    continue
                if (k, val) not in seen:
                    seen.add((k, val))
                    pairs.append((k, val))
        return pairs

    def record_scan(
        self,
        result_dict: Dict[str, Any],
        *,
        mode: str = "triage",
        scoring_mode: str = "noisy_or",
        client_id: Optional[int] = None,
        client_name: str = "",
    ) -> Optional[int]:
        if not self._enabled:
            return None
        try:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO scan_history
                        (ts, artifact_id, display_name, artifact_type, mode, scoring_mode, risk_score, confidence, verdict, report_json, client_id, client_name)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int(time.time()),
                        str(result_dict.get("artifact_id", "")),
                        str(result_dict.get("display_name", "")),
                        str(result_dict.get("artifact_type", "unknown")),
                        mode,
                        scoring_mode,
                        float(result_dict.get("risk_score", 0.0)),
                        float(result_dict.get("confidence", 0.0)),
                        str(result_dict.get("verdict", "SUSPICIOUS")),
                        json.dumps(result_dict),
                        client_id,
                        client_name or "",
                    ),
                )
                hid = int(cur.lastrowid) if cur.lastrowid is not None else None
                if hid is not None:
                    ioc_pairs = self._extract_indexable_iocs(result_dict)
                    if ioc_pairs:
                        conn.executemany(
                            "INSERT INTO scan_iocs (history_id, ioc_type, ioc_value) VALUES (?, ?, ?)",
                            [(hid, k, v) for k, v in ioc_pairs],
                        )
                    self._upsert_fingerprint(conn, hid, result_dict, client_name or "")
                return hid
        except sqlite3.Error:
            return None

    def update_scan(
        self,
        history_id: int,
        result_dict: Dict[str, Any],
        *,
        mode: str,
        scoring_mode: str,
    ) -> bool:
        """Update an existing scan_history row in place (e.g. after detonation) so no duplicate entry is created."""
        if not self._enabled:
            return False
        try:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE scan_history
                    SET mode = ?, scoring_mode = ?, risk_score = ?, confidence = ?, verdict = ?, report_json = ?
                    WHERE id = ?
                    """,
                    (
                        mode,
                        scoring_mode,
                        float(result_dict.get("risk_score", 0.0)),
                        float(result_dict.get("confidence", 0.0)),
                        str(result_dict.get("verdict", "SUSPICIOUS")),
                        json.dumps(result_dict),
                        int(history_id),
                    ),
                )
                if cur.rowcount <= 0:
                    return False
                conn.execute("DELETE FROM scan_iocs WHERE history_id = ?", (int(history_id),))
                ioc_pairs = self._extract_indexable_iocs(result_dict)
                if ioc_pairs:
                    conn.executemany(
                        "INSERT INTO scan_iocs (history_id, ioc_type, ioc_value) VALUES (?, ?, ?)",
                        [(int(history_id), k, v) for k, v in ioc_pairs],
                    )
                self._upsert_fingerprint(conn, int(history_id), result_dict, str((result_dict.get("metadata") or {}).get("client_name") or ""))
                return True
        except sqlite3.Error:
            return False

    def list_history(
        self,
        limit: int = 50,
        client_id: Optional[int] = None,
        query: str = "",
        verdict: str = "",
    ) -> List[Dict[str, Any]]:
        if not self._enabled:
            return []
        try:
            where = []
            params: List[Any] = []
            if client_id is not None:
                where.append("h.client_id = ?")
                params.append(int(client_id))
            if verdict and verdict.strip():
                where.append("h.verdict = ?")
                params.append(verdict.strip().upper())
            if query and query.strip():
                q = f"%{query.strip().lower()}%"
                where.append("(LOWER(h.display_name) LIKE ? OR LOWER(h.artifact_id) LIKE ? OR LOWER(h.client_name) LIKE ?)")
                params.extend([q, q, q])
            where_sql = ("WHERE " + " AND ".join(where)) if where else ""
            params.append(max(1, min(200, int(limit))))
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    f"""
                    SELECT h.id, h.ts, h.artifact_id, h.display_name, h.artifact_type,
                           h.mode, h.scoring_mode, h.risk_score, h.confidence, h.verdict,
                           h.client_id, h.client_name,
                           (SELECT f.label FROM analyst_feedback f WHERE f.artifact_id = h.artifact_id ORDER BY f.id DESC LIMIT 1) AS feedback_label
                    FROM scan_history h
                    {where_sql}
                    ORDER BY h.id DESC
                    LIMIT ?
                    """,
                    params,
                ).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.Error:
            return []

    def get_client_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        if not self._enabled or not name.strip():
            return None
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT id, name, domains_json, vip_names_json, allowlist_json, strict_offline FROM client_profiles WHERE LOWER(name) = LOWER(?)",
                    (name.strip(),),
                ).fetchone()
            return self._row_to_client(row) if row else None
        except sqlite3.Error:
            return None

    def upsert_client(
        self,
        name: str,
        *,
        domains: Optional[List[str]] = None,
        vip_names: Optional[List[str]] = None,
        allowlist: Optional[List[str]] = None,
        strict_offline: bool = False,
    ) -> Optional[Dict[str, Any]]:
        if not self._enabled or not name.strip():
            return None
        clean_name = name.strip()[:100]
        doms = [d.strip().lower() for d in (domains or []) if d.strip()]
        vips = [v.strip() for v in (vip_names or []) if v.strip()]
        al = [a.strip().lower() for a in (allowlist or []) if a.strip()]
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO client_profiles (name, domains_json, vip_names_json, allowlist_json, strict_offline)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(name) DO UPDATE SET
                        domains_json=excluded.domains_json,
                        vip_names_json=excluded.vip_names_json,
                        allowlist_json=excluded.allowlist_json,
                        strict_offline=excluded.strict_offline
                    """,
                    (clean_name, json.dumps(doms), json.dumps(vips), json.dumps(al), 1 if strict_offline else 0),
                )
                row = conn.execute(
                    "SELECT id, name, domains_json, vip_names_json, allowlist_json, strict_offline FROM client_profiles WHERE name = ?",
                    (clean_name,),
                ).fetchone()
            return self._row_to_client(row) if row else None
        except sqlite3.Error:
            return None

    def _row_to_client(self, row: Any) -> Dict[str, Any]:
        return {
            "id": int(row[0]),
            "name": row[1],
            "domains": json.loads(row[2] or "[]"),
            "vip_names": json.loads(row[3] or "[]"),
            "allowlist": json.loads(row[4] or "[]"),
            "strict_offline": bool(row[5]),
        }

    def list_clients(self) -> List[Dict[str, Any]]:
        if not self._enabled:
            return []
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT id, name, domains_json, vip_names_json, allowlist_json, strict_offline FROM client_profiles ORDER BY name ASC"
                ).fetchall()
            return [self._row_to_client(r) for r in rows]
        except sqlite3.Error:
            return []

    def get_client(self, client_id: int) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT id, name, domains_json, vip_names_json, allowlist_json, strict_offline FROM client_profiles WHERE id = ?",
                    (int(client_id),),
                ).fetchone()
            return self._row_to_client(row) if row else None
        except sqlite3.Error:
            return None

    def delete_client(self, client_id: int) -> bool:
        if not self._enabled:
            return False
        try:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM client_profiles WHERE id = ?", (int(client_id),))
            return cur.rowcount > 0
        except sqlite3.Error:
            return False

    def clear_history(self, client_id: Optional[int] = None) -> int:
        """Delete scan history (and its indexed IOCs/feedback). Scoped to client_id if provided."""
        if not self._enabled:
            return 0
        try:
            with self._connect() as conn:
                if client_id is not None:
                    hids = [r[0] for r in conn.execute("SELECT id FROM scan_history WHERE client_id = ?", (int(client_id),)).fetchall()]
                    if not hids:
                        return 0
                    ph = ",".join("?" for _ in hids)
                    conn.execute(f"DELETE FROM scan_iocs WHERE history_id IN ({ph})", hids)
                    conn.execute(f"DELETE FROM analyst_feedback WHERE history_id IN ({ph})", hids)
                    conn.execute(f"DELETE FROM case_scans WHERE history_id IN ({ph})", hids)
                    conn.execute(f"DELETE FROM scan_fingerprints WHERE history_id IN ({ph})", hids)
                    cur = conn.execute("DELETE FROM scan_history WHERE client_id = ?", (int(client_id),))
                    return int(cur.rowcount)
                conn.execute("DELETE FROM scan_iocs")
                conn.execute("DELETE FROM analyst_feedback")
                conn.execute("DELETE FROM case_scans")
                conn.execute("DELETE FROM scan_fingerprints")
                cur = conn.execute("DELETE FROM scan_history")
                return int(cur.rowcount)
        except sqlite3.Error:
            return 0

    def get_report(self, history_id: int) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT report_json FROM scan_history WHERE id = ?", (int(history_id),)).fetchone()
            return json.loads(row[0]) if row else None
        except (sqlite3.Error, json.JSONDecodeError):
            return None

    def add_feedback(
        self,
        artifact_id: str,
        label: str,
        note: str = "",
        history_id: Optional[int] = None,
    ) -> Optional[int]:
        if not self._enabled:
            return None
        norm = label.strip().lower()
        if norm not in {"true_positive", "false_positive", "uncertain"}:
            raise ValueError("label must be true_positive, false_positive, or uncertain")
        try:
            with self._connect() as conn:
                cur = conn.execute(
                    "INSERT INTO analyst_feedback (ts, history_id, artifact_id, label, note) VALUES (?, ?, ?, ?, ?)",
                    (int(time.time()), history_id, artifact_id, norm, note[:500]),
                )
                return int(cur.lastrowid) if cur.lastrowid is not None else None
        except sqlite3.Error:
            return None

    def list_feedback(self, limit: int = 200) -> List[Dict[str, Any]]:
        if not self._enabled:
            return []
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT id, ts, history_id, artifact_id, label, note FROM analyst_feedback ORDER BY id DESC LIMIT ?",
                    (max(1, min(1000, int(limit))),),
                ).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.Error:
            return []

    def find_correlations(
        self,
        result_dict: Dict[str, Any],
        *,
        exclude_history_id: Optional[int] = None,
        current_client_id: Optional[int] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Exact indexed IOC lookup across past scans (zero substring false positives)."""
        if not self._enabled:
            return []
        pairs = self._extract_indexable_iocs(result_dict)
        vals = sorted({v for _k, v in pairs})
        if not vals:
            return []

        placeholders = ",".join("?" for _ in vals)
        matches: List[Dict[str, Any]] = []
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    f"""
                    SELECT h.id, h.ts, h.artifact_id, h.display_name, h.artifact_type,
                           h.risk_score, h.verdict, h.client_id, h.client_name,
                           GROUP_CONCAT(DISTINCT i.ioc_value) AS shared_csv
                    FROM scan_iocs i
                    JOIN scan_history h ON h.id = i.history_id
                    WHERE i.ioc_value IN ({placeholders})
                    GROUP BY h.id
                    ORDER BY h.id DESC
                    LIMIT ?
                    """,
                    [*vals, max(1, int(limit) + 2)],
                ).fetchall()
            for r in rows:
                if exclude_history_id is not None and r["id"] == exclude_history_id:
                    continue
                other_cid = r["client_id"]
                cross_client = bool(
                    current_client_id is not None
                    and other_cid is not None
                    and int(other_cid) != int(current_client_id)
                )
                shared = [s for s in (r["shared_csv"] or "").split(",") if s][:5]
                matches.append({
                    "history_id": r["id"],
                    "ts": r["ts"],
                    "display_name": r["display_name"],
                    "artifact_type": r["artifact_type"],
                    "risk_score": round(float(r["risk_score"]), 2),
                    "verdict": r["verdict"],
                    "client_name": r["client_name"] or "Default",
                    "cross_client": cross_client,
                    "shared_indicators": shared,
                })
                if len(matches) >= limit:
                    break
        except sqlite3.Error:
            return []
        return matches

    def feedback_calibration_rows(self) -> List[Dict[str, Any]]:
        """Join analyst_feedback with scan_history for empirical calibration (`eval --from-feedback` / `--tune`)."""
        if not self._enabled:
            return []
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT f.label, f.note, h.display_name, h.artifact_type, h.risk_score, h.confidence, h.verdict, h.client_name, h.report_json
                    FROM analyst_feedback f
                    JOIN scan_history h ON (f.history_id = h.id OR (f.history_id IS NULL AND f.artifact_id = h.artifact_id))
                    ORDER BY f.id DESC
                    LIMIT 500
                    """
                ).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.Error:
            return []

    # ---- Incident Cases ----
    def find_open_case_by_correlation_key(
        self,
        correlation_key: str,
        *,
        client_id: Optional[int] = None,
    ) -> Optional[int]:
        """Find the most recent OPEN/INVESTIGATING Case matching an exact correlation key."""
        key = str(correlation_key or "").strip()
        if not self._enabled or not key:
            return None
        try:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT id FROM incident_cases
                    WHERE correlation_key = ?
                      AND status IN ('OPEN', 'INVESTIGATING')
                      AND client_id IS ?
                    ORDER BY updated_at DESC, id DESC
                    LIMIT 1
                    """,
                    (key, int(client_id) if client_id is not None else None),
                ).fetchone()
            return int(row[0]) if row else None
        except sqlite3.Error:
            return None

    def create_case(
        self,
        title: str,
        *,
        client_id: Optional[int] = None,
        client_name: str = "",
        severity: str = "MEDIUM",
        status: str = "OPEN",
        notes: str = "",
        history_ids: Optional[List[int]] = None,
        lead_analyst: str = "",
        template: str = "",
        correlation_key: str = "",
    ) -> Dict[str, Any]:
        if not self._enabled:
            return {"id": 0, "title": title}
        now = int(time.time())
        iso = _iso_now()
        sev = severity.upper() if severity.upper() in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} else "MEDIUM"
        st = status.upper() if status.upper() in {"OPEN", "INVESTIGATING", "CONTAINED", "CLOSED"} else "OPEN"
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incident_cases
                    (title, client_id, client_name, status, severity, notes, created_at, updated_at, lead_analyst, detected_at, correlation_key)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (title.strip(), client_id, client_name or "", st, sev, notes or "", now, now, (lead_analyst or "").strip(), iso, (correlation_key or "").strip()),
            )
            cid = int(cur.lastrowid)
            conn.execute(
                "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                (cid, iso, "detection", "system", f"Case #{cid} Opened ({sev})", f"Incident case created for {client_name or 'Default'}."),
            )
            for hid in (history_ids or []):
                conn.execute(
                    "INSERT OR IGNORE INTO case_scans (case_id, history_id, added_at) VALUES (?, ?, ?)",
                    (cid, int(hid), now),
                )
        if template and template in IR_PLAYBOOK_TEMPLATES:
            self.apply_case_playbook_template(cid, template)
        return self.get_case(cid) or {"id": cid, "title": title.strip()}

    def list_cases(self, client_id: Optional[int] = None) -> List[Dict[str, Any]]:
        if not self._enabled:
            return []
        try:
            where = "WHERE c.client_id = ?" if client_id is not None else ""
            params = [int(client_id)] if client_id is not None else []
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    f"""
                    SELECT c.*,
                           COUNT(DISTINCT cs.history_id) AS scan_count,
                           COALESCE(MAX(h.risk_score), 0.0) AS max_risk,
                           (SELECT COUNT(*) FROM case_events ce WHERE ce.case_id = c.id) AS event_count,
                           (SELECT COALESCE(SUM(ce.occurrences), 0) FROM case_events ce WHERE ce.case_id = c.id) AS event_occurrences
                    FROM incident_cases c
                    LEFT JOIN case_scans cs ON cs.case_id = c.id
                    LEFT JOIN scan_history h ON h.id = cs.history_id
                    {where}
                    GROUP BY c.id
                    ORDER BY c.updated_at DESC, c.id DESC
                    LIMIT 100
                    """,
                    params,
                ).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.Error:
            return []

    def get_case(self, case_id: int) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT * FROM incident_cases WHERE id = ?", (int(case_id),)).fetchone()
                if not row:
                    return None
                case = dict(row)
                scans = conn.execute(
                    """
                    SELECT h.id AS history_id, h.ts, h.artifact_id, h.display_name, h.artifact_type,
                           h.risk_score, h.confidence, h.verdict, h.client_name, h.report_json, cs.added_at
                    FROM case_scans cs
                    JOIN scan_history h ON h.id = cs.history_id
                    WHERE cs.case_id = ?
                    ORDER BY h.ts ASC, h.id ASC
                    """,
                    (int(case_id),),
                ).fetchall()
                case["scans"] = []
                for s in scans:
                    d = dict(s)
                    try:
                        d["report"] = json.loads(d.pop("report_json") or "{}")
                    except json.JSONDecodeError:
                        d["report"] = {}
                    case["scans"].append(d)
                case["scan_count"] = len(case["scans"])
                case["assets"] = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM case_assets WHERE case_id = ? ORDER BY id ASC",
                        (int(case_id),),
                    ).fetchall()
                ]
                case["timeline"] = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM case_timeline WHERE case_id = ? ORDER BY event_time ASC, id ASC",
                        (int(case_id),),
                    ).fetchall()
                ]
                case["tasks"] = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM case_tasks WHERE case_id = ? ORDER BY id ASC",
                        (int(case_id),),
                    ).fetchall()
                ]
                raw_events = conn.execute(
                    "SELECT * FROM case_events WHERE case_id = ? ORDER BY last_seen DESC, id DESC",
                    (int(case_id),),
                ).fetchall()
                case["events"] = [self._hydrate_case_event(dict(r)) for r in raw_events]
                case["event_count"] = len(case["events"])
                case["event_occurrences"] = sum(int(e.get("occurrences") or 1) for e in case["events"])
                case["metrics"] = _compute_case_metrics(case)
                return case
        except sqlite3.Error:
            return None

    def update_case(
        self,
        case_id: int,
        *,
        title: Optional[str] = None,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        notes: Optional[str] = None,
        lead_analyst: Optional[str] = None,
        initial_access_vector: Optional[str] = None,
        patient_zero_at: Optional[str] = None,
        detected_at: Optional[str] = None,
        contained_at: Optional[str] = None,
        closed_at: Optional[str] = None,
        root_cause: Optional[str] = None,
        control_gaps: Optional[str] = None,
        lessons_learned: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        existing = self.get_case(case_id)
        if not existing:
            return None
        iso = _iso_now()
        sets = ["updated_at = ?"]
        params: List[Any] = [int(time.time())]
        if title is not None and title.strip():
            sets.append("title = ?")
            params.append(title.strip())
        new_status = status.upper() if (status is not None and status.upper() in {"OPEN", "INVESTIGATING", "CONTAINED", "CLOSED"}) else None
        if new_status:
            sets.append("status = ?")
            params.append(new_status)
            if new_status == "CONTAINED" and not (contained_at or existing.get("contained_at")):
                contained_at = iso
            if new_status == "CLOSED" and not (closed_at or existing.get("closed_at")):
                closed_at = iso
        if severity is not None and severity.upper() in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            sets.append("severity = ?")
            params.append(severity.upper())
        for col, val in (
            ("notes", notes),
            ("lead_analyst", lead_analyst),
            ("initial_access_vector", initial_access_vector),
            ("patient_zero_at", patient_zero_at),
            ("detected_at", detected_at),
            ("contained_at", contained_at),
            ("closed_at", closed_at),
            ("root_cause", root_cause),
            ("control_gaps", control_gaps),
            ("lessons_learned", lessons_learned),
        ):
            if val is not None:
                sets.append(f"{col} = ?")
                params.append(str(val))
        params.append(int(case_id))
        with self._connect() as conn:
            conn.execute(f"UPDATE incident_cases SET {', '.join(sets)} WHERE id = ?", params)
            if new_status and new_status != existing.get("status"):
                phase = "containment" if new_status == "CONTAINED" else ("recovery" if new_status == "CLOSED" else "note")
                conn.execute(
                    "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                    (int(case_id), iso, phase, "system", f"Case Status → {new_status}", f"Changed from {existing.get('status')} to {new_status}."),
                )
        return self.get_case(case_id)

    def add_scan_to_case(self, case_id: int, history_id: int) -> bool:
        if not self._enabled:
            return False
        now = int(time.time())
        try:
            with self._connect() as conn:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO case_scans (case_id, history_id, added_at) VALUES (?, ?, ?)",
                    (int(case_id), int(history_id), now),
                )
                conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (now, int(case_id)))
                if cur.rowcount > 0:
                    row = conn.execute("SELECT display_name, verdict, risk_score FROM scan_history WHERE id = ?", (int(history_id),)).fetchone()
                    if row:
                        conn.execute(
                            "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                            (int(case_id), _iso_now(), "detection", "system", f"Linked Artifact: {row[0]}", f"Verdict {row[1]} (score {row[2]})."),
                        )
            return True
        except sqlite3.Error:
            return False

    # ---- Case Blast Radius (Assets & Identities) ----
    def add_case_asset(
        self,
        case_id: int,
        identifier: str,
        *,
        asset_type: str = "host",
        criticality: str = "standard",
        privilege: str = "standard",
        containment_status: str = "uncontained",
        notes: str = "",
    ) -> Optional[Dict[str, Any]]:
        if not self._enabled or not identifier.strip():
            return None
        atype = asset_type.lower() if asset_type.lower() in {"host", "user", "mailbox", "ip", "account"} else "host"
        crit = criticality.lower() if criticality.lower() in {"crown_jewel", "high", "standard"} else "standard"
        priv = privilege.lower() if privilege.lower() in {"admin", "vip", "standard"} else "standard"
        cstatus = containment_status.lower() if containment_status.lower() in {"uncontained", "isolated", "creds_reset", "remediated"} else "uncontained"
        iso = _iso_now()
        with self._connect() as conn:
            if not conn.execute("SELECT 1 FROM incident_cases WHERE id = ?", (int(case_id),)).fetchone():
                return None
            conn.execute(
                """
                INSERT INTO case_assets (case_id, asset_type, identifier, criticality, privilege, containment_status, notes, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (int(case_id), atype, identifier.strip()[:160], crit, priv, cstatus, (notes or "")[:400], iso),
            )
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
            conn.execute(
                "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                (int(case_id), iso, "detection", "analyst", f"Blast Radius Added: {atype} {identifier.strip()[:80]}", f"Criticality={crit}, Privilege={priv}, Status={cstatus}"),
            )
        return self.get_case(case_id)

    def update_case_asset(
        self,
        case_id: int,
        asset_id: int,
        *,
        containment_status: Optional[str] = None,
        criticality: Optional[str] = None,
        privilege: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        iso = _iso_now()
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM case_assets WHERE id = ? AND case_id = ?", (int(asset_id), int(case_id))).fetchone()
            if not row:
                return None
            sets = ["updated_at = ?"]
            params: List[Any] = [iso]
            new_st = None
            if containment_status and containment_status.lower() in {"uncontained", "isolated", "creds_reset", "remediated"}:
                new_st = containment_status.lower()
                sets.append("containment_status = ?")
                params.append(new_st)
            if criticality and criticality.lower() in {"crown_jewel", "high", "standard"}:
                sets.append("criticality = ?")
                params.append(criticality.lower())
            if privilege and privilege.lower() in {"admin", "vip", "standard"}:
                sets.append("privilege = ?")
                params.append(privilege.lower())
            if notes is not None:
                sets.append("notes = ?")
                params.append(str(notes)[:400])
            params.extend([int(asset_id), int(case_id)])
            conn.execute(f"UPDATE case_assets SET {', '.join(sets)} WHERE id = ? AND case_id = ?", params)
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
            if new_st and new_st != row["containment_status"]:
                conn.execute(
                    "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                    (int(case_id), iso, "containment", "analyst", f"Asset {row['identifier']} → {new_st.upper()}", f"{row['asset_type']} status updated from {row['containment_status']} to {new_st}."),
                )
        return self.get_case(case_id)

    def delete_case_asset(self, case_id: int, asset_id: int) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        with self._connect() as conn:
            conn.execute("DELETE FROM case_assets WHERE id = ? AND case_id = ?", (int(asset_id), int(case_id)))
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
        return self.get_case(case_id)

    def auto_detect_case_assets(self, case_id: int) -> tuple[Optional[Dict[str, Any]], int]:
        """Extract candidate affected mailboxes/users/IPs from linked scans into case_assets (deduplicated)."""
        case = self.get_case(case_id)
        if not case:
            return None, 0
        existing_keys = {(a["asset_type"].lower(), a["identifier"].lower()) for a in (case.get("assets") or [])}
        candidates: List[tuple[str, str, str, str, str]] = []
        client_prof = self.get_client(int(case["client_id"])) if case.get("client_id") else None
        vip_names = [v.lower() for v in ((client_prof or {}).get("vip_names") or [])]

        def _walk(node: Dict[str, Any], src_name: str) -> None:
            import re

            meta = node.get("metadata") or {}
            em = dict(meta.get("email_headers") or meta.get("headers") or {})
            for top_k in ("to", "cc", "delivered_to"):
                if meta.get(top_k) and not em.get(top_k):
                    em[top_k] = meta.get(top_k)
            for hdr_k, atype, note_lbl in (
                ("to", "mailbox", "Email recipient"),
                ("cc", "mailbox", "CC recipient"),
                ("delivered_to", "mailbox", "Delivered-To mailbox"),
            ):
                val = str(em.get(hdr_k) or "").strip()
                if "@" in val:
                    for part in val.split(","):
                        addr = part.strip().strip("<>").split()[-1].strip("<>").lower()
                        if "@" in addr:
                            is_vip = any(v in part.lower() or v.replace(" ", ".") in addr for v in vip_names)
                            candidates.append((atype, addr, "high" if is_vip else "standard", "vip" if is_vip else "standard", f"{note_lbl} in {src_name}"))

            # Internal RFC1918 host IPs from Received headers, IOCs, or binary strings
            priv_ip_re = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
            ip_sources: List[str] = []
            for ip in (em.get("internal_ips") or []):
                ip_sources.append(str(ip))
            iocs = meta.get("iocs") or {}
            for ip in (iocs.get("ips") or [])[:12]:
                ip_sources.append(str(ip))
            f_cats = ((meta.get("forensics") or {}).get("categorized_strings") or {}).get("categories") or {}
            for s in (f_cats.get("urls_and_ips") or [])[:20]:
                ip_sources.extend(priv_ip_re.findall(str(s)))
            for ip in ip_sources:
                s = ip.strip()
                if priv_ip_re.fullmatch(s):
                    candidates.append(("host", s, "standard", "standard", f"Internal IP observed in {src_name}"))

            # User accounts referenced in Windows/Linux home paths (e.g. C:\Users\jdoe\...)
            for fp in (f_cats.get("file_paths") or [])[:20]:
                m_usr = re.search(r"(?:[A-Z]:\\Users\\|/home/)([A-Za-z0-9._-]{2,40})", str(fp), re.IGNORECASE)
                if m_usr and m_usr.group(1).lower() not in {"public", "default", "all", "administrator", "root"}:
                    candidates.append(("user", m_usr.group(1), "standard", "standard", f"User path observed in {src_name}"))

            for ch in (node.get("children") or []):
                _walk(ch, src_name)

        for sc in (case.get("scans") or []):
            rep = sc.get("report") or {}
            if rep:
                _walk(rep, str(sc.get("display_name") or "scan"))

        added = 0
        iso = _iso_now()
        with self._connect() as conn:
            for atype, ident, crit, priv, note in candidates:
                key = (atype.lower(), ident.lower())
                if key in existing_keys:
                    continue
                existing_keys.add(key)
                conn.execute(
                    """
                    INSERT INTO case_assets (case_id, asset_type, identifier, criticality, privilege, containment_status, notes, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'uncontained', ?, ?)
                    """,
                    (int(case_id), atype, ident[:160], crit, priv, note[:400], iso),
                )
                added += 1
            if added:
                conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
                conn.execute(
                    "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                    (int(case_id), iso, "detection", "system", f"Auto-Detected {added} Blast Radius Asset(s)", "Extracted candidate mailboxes/hosts from linked scans."),
                )
        return self.get_case(case_id), added

    # ---- Case Timeline ----
    def add_case_timeline_event(
        self,
        case_id: int,
        title: str,
        *,
        phase: str = "note",
        details: str = "",
        event_time: Optional[str] = None,
        actor: str = "analyst",
    ) -> Optional[Dict[str, Any]]:
        if not self._enabled or not title.strip():
            return None
        ph = phase.lower() if phase.lower() in {"initial_access", "detection", "containment", "eradication", "recovery", "note"} else "note"
        ts_str = (event_time or "").strip() or _iso_now()
        with self._connect() as conn:
            if not conn.execute("SELECT 1 FROM incident_cases WHERE id = ?", (int(case_id),)).fetchone():
                return None
            conn.execute(
                "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                (int(case_id), ts_str, ph, actor or "analyst", title.strip()[:180], (details or "")[:600]),
            )
            if ph == "initial_access":
                conn.execute(
                    "UPDATE incident_cases SET patient_zero_at = CASE WHEN patient_zero_at = '' THEN ? ELSE patient_zero_at END, updated_at = ? WHERE id = ?",
                    (ts_str, int(time.time()), int(case_id)),
                )
            else:
                conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
        return self.get_case(case_id)

    def delete_case_timeline_event(self, case_id: int, event_id: int) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        with self._connect() as conn:
            conn.execute("DELETE FROM case_timeline WHERE id = ? AND case_id = ?", (int(event_id), int(case_id)))
        return self.get_case(case_id)

    # ---- Case Interactive Playbook Tasks ----
    def apply_case_playbook_template(self, case_id: int, template_key: str) -> Optional[Dict[str, Any]]:
        if not self._enabled or template_key not in IR_PLAYBOOK_TEMPLATES:
            return None
        tpl = IR_PLAYBOOK_TEMPLATES[template_key]
        iso = _iso_now()
        with self._connect() as conn:
            if not conn.execute("SELECT 1 FROM incident_cases WHERE id = ?", (int(case_id),)).fetchone():
                return None
            # Replace previously loaded tasks atomically (no appending)
            conn.execute("DELETE FROM case_tasks WHERE case_id = ?", (int(case_id),))
            for phase, title in tpl["tasks"]:
                conn.execute(
                    "INSERT OR IGNORE INTO case_tasks (case_id, phase, title, owner, completed, completed_at) VALUES (?, ?, ?, '', 0, '')",
                    (int(case_id), phase, title),
                )
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
            conn.execute(
                "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                (int(case_id), iso, "note", "system", f"Loaded Playbook: {tpl['label']}", f"Replaced playbook with {len(tpl['tasks'])} NIST-aligned task(s)."),
            )
        return self.get_case(case_id)

    def add_case_task(self, case_id: int, title: str, *, phase: str = "containment", owner: str = "") -> Optional[Dict[str, Any]]:
        if not self._enabled or not title.strip():
            return None
        ph = phase.lower() if phase.lower() in {"containment", "eradication", "recovery", "lessons_learned"} else "containment"
        with self._connect() as conn:
            if not conn.execute("SELECT 1 FROM incident_cases WHERE id = ?", (int(case_id),)).fetchone():
                return None
            conn.execute(
                "INSERT INTO case_tasks (case_id, phase, title, owner, completed, completed_at) VALUES (?, ?, ?, ?, 0, '')",
                (int(case_id), ph, title.strip()[:220], (owner or "").strip()[:80]),
            )
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
        return self.get_case(case_id)

    def toggle_case_task(self, case_id: int, task_id: int, completed: bool, *, owner: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        iso = _iso_now()
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM case_tasks WHERE id = ? AND case_id = ?", (int(task_id), int(case_id))).fetchone()
            if not row:
                return None
            comp_int = 1 if completed else 0
            comp_at = iso if completed else ""
            if owner is not None:
                conn.execute(
                    "UPDATE case_tasks SET completed = ?, completed_at = ?, owner = ? WHERE id = ? AND case_id = ?",
                    (comp_int, comp_at, str(owner)[:80], int(task_id), int(case_id)),
                )
            else:
                conn.execute(
                    "UPDATE case_tasks SET completed = ?, completed_at = ? WHERE id = ? AND case_id = ?",
                    (comp_int, comp_at, int(task_id), int(case_id)),
                )
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
            if comp_int == 1 and int(row["completed"]) == 0:
                conn.execute(
                    "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                    (int(case_id), iso, row["phase"] if row["phase"] != "lessons_learned" else "note", "analyst", f"Completed Task: {row['title'][:100]}", f"Phase: {row['phase']}"),
                )
        return self.get_case(case_id)

    def delete_case_task(self, case_id: int, task_id: int) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        with self._connect() as conn:
            conn.execute("DELETE FROM case_tasks WHERE id = ? AND case_id = ?", (int(task_id), int(case_id)))
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
        return self.get_case(case_id)

    def remove_scan_from_case(self, case_id: int, history_id: int) -> bool:
        if not self._enabled:
            return False
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM case_scans WHERE case_id = ? AND history_id = ?", (int(case_id), int(history_id)))
                conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
            return True
        except sqlite3.Error:
            return False

    def _upsert_fingerprint(self, conn: sqlite3.Connection, history_id: int, result_dict: Dict[str, Any], client_name: str) -> None:
        meta = result_dict.get("metadata") or {}
        sha256 = str(meta.get("sha256") or "")
        forensics = meta.get("forensics") or {}
        minhash = forensics.get("minhash") or []
        imphash = str((meta.get("binary_profile") or {}).get("imphash") or "")
        if not sha256 or (not minhash and not imphash):
            return
        conn.execute(
            """
            INSERT OR REPLACE INTO scan_fingerprints
                (history_id, sha256, imphash, minhash_json, verdict, display_name, artifact_type, client_name)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(history_id),
                sha256,
                imphash,
                json.dumps(minhash),
                str(result_dict.get("verdict") or ""),
                str(result_dict.get("display_name") or ""),
                str(result_dict.get("artifact_type") or ""),
                client_name,
            ),
        )

    def find_similar_samples(
        self,
        minhash: List[int],
        *,
        exclude_sha256: str = "",
        imphash: str = "",
        min_similarity: float = 0.55,
        limit: int = 5,
    ) -> List[Dict[str, Any]]:
        """Compare a MinHash/imphash offline against recent stored scans to detect malware variants."""
        if not self._enabled or (not minhash and not imphash):
            return []
        from .analyzers.forensics import minhash_similarity

        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT sf.*,
                           (SELECT f.label FROM analyst_feedback f WHERE f.history_id = sf.history_id ORDER BY f.id DESC LIMIT 1) AS feedback_label
                    FROM scan_fingerprints sf
                    ORDER BY sf.history_id DESC
                    LIMIT 300
                    """
                ).fetchall()
        except sqlite3.Error:
            return []

        matches: List[Dict[str, Any]] = []
        seen_sha: set[str] = {exclude_sha256} if exclude_sha256 else set()
        for r in rows:
            sha = str(r["sha256"] or "")
            if sha in seen_sha:
                continue
            sim = 0.0
            match_type = "minhash"
            if imphash and r["imphash"] and str(r["imphash"]).lower() == imphash.lower():
                sim = 0.95
                match_type = "imphash"
            elif minhash:
                try:
                    other_sig = json.loads(r["minhash_json"] or "[]")
                except json.JSONDecodeError:
                    other_sig = []
                sim = minhash_similarity(minhash, other_sig)
            if sim >= min_similarity:
                seen_sha.add(sha)
                matches.append({
                    "history_id": r["history_id"],
                    "display_name": r["display_name"],
                    "artifact_type": r["artifact_type"],
                    "verdict": r["verdict"],
                    "client_name": r["client_name"] or "Default",
                    "feedback_label": r["feedback_label"],
                    "similarity": round(sim, 3),
                    "match_type": match_type,
                })
        matches.sort(key=lambda m: m["similarity"], reverse=True)
        return matches[:limit]

    def _hydrate_case_event(self, row: Dict[str, Any]) -> Dict[str, Any]:
        ev = dict(row)
        try:
            ev["rule_groups"] = json.loads(ev.pop("rule_groups_json") or "[]")
        except json.JSONDecodeError:
            ev["rule_groups"] = []
        try:
            ev["mitre"] = json.loads(ev.pop("mitre_json") or "{}")
        except json.JSONDecodeError:
            ev["mitre"] = {}
        try:
            ev["parsed"] = json.loads(ev.pop("parsed_json") or "{}")
        except json.JSONDecodeError:
            ev["parsed"] = {}
        raw_str = str(ev.get("raw_json") or "{}")
        ev["raw_size_bytes"] = len(raw_str.encode("utf-8", errors="ignore"))
        ev["raw_url"] = f"/api/cases/{ev.get('case_id')}/events/{ev.get('id')}/raw"
        return ev

    def find_case_event_by_fingerprint(self, case_id: int, fingerprint: str) -> Optional[Dict[str, Any]]:
        if not self._enabled or not fingerprint:
            return None
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute(
                    "SELECT * FROM case_events WHERE case_id = ? AND fingerprint = ?",
                    (int(case_id), fingerprint),
                ).fetchone()
            return self._hydrate_case_event(dict(row)) if row else None
        except sqlite3.Error:
            return None

    def get_case_event(self, case_id: int, event_id: int) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute(
                    "SELECT * FROM case_events WHERE case_id = ? AND id = ?",
                    (int(case_id), int(event_id)),
                ).fetchone()
            return self._hydrate_case_event(dict(row)) if row else None
        except sqlite3.Error:
            return None

    def delete_case_event(self, case_id: int, event_id: int) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        with self._connect() as conn:
            conn.execute("DELETE FROM case_events WHERE id = ? AND case_id = ?", (int(event_id), int(case_id)))
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (int(time.time()), int(case_id)))
        return self.get_case(case_id)

    def upsert_case_event(
        self,
        case_id: int,
        *,
        fingerprint: str,
        parsed: Dict[str, Any],
        raw_alert: Dict[str, Any],
        source: str = "wazuh",
        timeline_title: str = "",
        timeline_details: str = "",
    ) -> tuple[Optional[Dict[str, Any]], bool]:
        """Insert a structured SIEM telemetry event or increment occurrences if already present in this Case."""
        if not self._enabled or not fingerprint:
            return None, False
        now_ts = int(time.time())
        ev_time = str(parsed.get("timestamp") or "").strip() or _iso_now()
        raw_str = json.dumps(raw_alert, ensure_ascii=False)[:262144]
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            if not conn.execute("SELECT 1 FROM incident_cases WHERE id = ?", (int(case_id),)).fetchone():
                return None, False
            existing = conn.execute(
                "SELECT * FROM case_events WHERE case_id = ? AND fingerprint = ?",
                (int(case_id), fingerprint),
            ).fetchone()
            if existing:
                new_occ = int(existing["occurrences"] or 1) + 1
                conn.execute(
                    """
                    UPDATE case_events
                    SET occurrences = ?, last_seen = ?, raw_json = ?
                    WHERE id = ?
                    """,
                    (new_occ, ev_time, raw_str, int(existing["id"])),
                )
                tl_id = existing["timeline_id"]
                if tl_id and timeline_title:
                    base_title = timeline_title[:160]
                    conn.execute(
                        "UPDATE case_timeline SET title = ?, event_time = ? WHERE id = ? AND case_id = ?",
                        (f"{base_title} (×{new_occ})", ev_time, int(tl_id), int(case_id)),
                    )
                conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (now_ts, int(case_id)))
                row = conn.execute("SELECT * FROM case_events WHERE id = ?", (int(existing["id"]),)).fetchone()
                return (self._hydrate_case_event(dict(row)) if row else None), True

            tl_id = None
            if timeline_title:
                cur_tl = conn.execute(
                    "INSERT INTO case_timeline (case_id, event_time, phase, actor, title, details) VALUES (?, ?, ?, ?, ?, ?)",
                    (int(case_id), ev_time, "detection", source, timeline_title[:180], timeline_details[:600]),
                )
                tl_id = int(cur_tl.lastrowid) if cur_tl.lastrowid is not None else None

            cur = conn.execute(
                """
                INSERT INTO case_events (
                    case_id, source, fingerprint, occurrences, first_seen, last_seen,
                    agent_name, agent_id, agent_ip,
                    rule_id, rule_level, rule_description, rule_groups_json, mitre_json,
                    username, srcuser, dstuser, srcip, dstip,
                    command_line, file_path, sha256, md5, rootcheck_title, full_log,
                    parsed_json, raw_json, timeline_id
                )
                VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(case_id),
                    source,
                    fingerprint,
                    ev_time,
                    ev_time,
                    str(parsed.get("agent_name") or ""),
                    str(parsed.get("agent_id") or ""),
                    str(parsed.get("agent_ip") or ""),
                    str(parsed.get("rule_id") or ""),
                    int(parsed.get("rule_level") or 0),
                    str(parsed.get("rule_description") or ""),
                    json.dumps(parsed.get("rule_groups") or []),
                    json.dumps(parsed.get("rule_mitre") or {}),
                    str(parsed.get("username") or ""),
                    str(parsed.get("srcuser") or ""),
                    str(parsed.get("dstuser") or ""),
                    str(parsed.get("srcip") or ""),
                    str(parsed.get("dstip") or ""),
                    str(parsed.get("command_line") or ""),
                    str(parsed.get("file_path") or ""),
                    str(parsed.get("sha256") or ""),
                    str(parsed.get("md5") or ""),
                    str(parsed.get("rootcheck_title") or ""),
                    str(parsed.get("full_log") or ""),
                    json.dumps(parsed),
                    raw_str,
                    tl_id,
                ),
            )
            conn.execute("UPDATE incident_cases SET updated_at = ? WHERE id = ?", (now_ts, int(case_id)))
            row = conn.execute("SELECT * FROM case_events WHERE id = ?", (int(cur.lastrowid),)).fetchone()
            return (self._hydrate_case_event(dict(row)) if row else None), False

    def delete_case(self, case_id: int) -> bool:
        if not self._enabled:
            return False
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM case_scans WHERE case_id = ?", (int(case_id),))
                conn.execute("DELETE FROM case_assets WHERE case_id = ?", (int(case_id),))
                conn.execute("DELETE FROM case_timeline WHERE case_id = ?", (int(case_id),))
                conn.execute("DELETE FROM case_tasks WHERE case_id = ?", (int(case_id),))
                conn.execute("DELETE FROM case_events WHERE case_id = ?", (int(case_id),))
                cur = conn.execute("DELETE FROM incident_cases WHERE id = ?", (int(case_id),))
            return cur.rowcount > 0
        except sqlite3.Error:
            return False
