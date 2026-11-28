"""
Ransomware Simulation & Defense API Router.

Integrates the CyberLab simulation engine into the FastAPI backend,
exposing endpoints for sandbox management, encryption/decryption attacks,
defense monitoring, forensics, key management, and network simulation.
"""

import os
import sys
import time
import math
import shutil
import hashlib
import random
import threading
import concurrent.futures
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional, List
from collections import deque

from fastapi import APIRouter, HTTPException, Body
from pydantic import BaseModel, Field

logger = logging.getLogger("simulation")
router = APIRouter(prefix="/simulation", tags=["Ransomware Simulation"])

# ---------------------------------------------------------------------------
# Paths – sandbox lives *inside* the backend directory to stay safe
# ---------------------------------------------------------------------------
BACKEND_DIR = Path(__file__).resolve().parent.parent.parent          # backend/
SANDBOX_DIR = BACKEND_DIR / "simulation_sandbox"
BACKUP_DIR  = BACKEND_DIR / "simulation_backups"
KEYS_DIR    = BACKEND_DIR / "simulation_keys"
KEYS_ARCHIVE = KEYS_DIR / "archive"

for d in [SANDBOX_DIR, BACKUP_DIR, KEYS_DIR, KEYS_ARCHIVE]:
    d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Encryption helpers  (Fernet-based, identical to CyberLab logic)
# ---------------------------------------------------------------------------
try:
    from cryptography.fernet import Fernet
    import base64
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# ---------------------------------------------------------------------------
# In-memory simulation state  (single-user educational tool)
# ---------------------------------------------------------------------------

class _SimState:
    """Mutable runtime state shared across endpoints."""
    sandbox_files: list = []
    key: Optional[bytes] = None
    key_id: Optional[str] = None
    encrypted: bool = False
    attack_progress: int = 0
    attack_running: bool = False
    defense_alarm: bool = False
    defense_events: list = []
    risk_score: float = 0.0
    timeline: list = []
    honeypots_deployed: bool = False
    honeypot_files: set = set()
    network_running: bool = False
    network_log: list = []
    metrics: dict = {"cpu": 0.0, "ram": 0.0, "encryption_rate": 0.0, "files_total": 0}
    forensic_reports: list = []
    pentest_results: dict = {}

    def reset(self):
        self.sandbox_files = []
        self.key = None
        self.key_id = None
        self.encrypted = False
        self.attack_progress = 0
        self.attack_running = False
        self.defense_alarm = False
        self.defense_events = []
        self.risk_score = 0.0
        self.timeline = []
        self.honeypots_deployed = False
        self.honeypot_files = set()
        self.network_running = False
        self.network_log = []
        self.metrics = {"cpu": 0.0, "ram": 0.0, "encryption_rate": 0.0, "files_total": 0}
        self.forensic_reports = []
        self.pentest_results = {}

SIM = _SimState()

# ---------------------------------------------------------------------------
# Pydantic request / response models
# ---------------------------------------------------------------------------

class AttackRequest(BaseModel):
    mode: str = Field("standard", description="Attack mode: standard | burst | stealth")
    file_count: int = Field(10, ge=1, le=50, description="Number of sandbox mock files to create")

class DefenseConfig(BaseModel):
    honeypots: bool = Field(True, description="Deploy honeypot trap files")
    auto_restore: bool = Field(False, description="Automatically restore on alarm")
    threshold_rate: int = Field(10, ge=1, le=100, description="Events/sec to trigger alarm")

class PenTestExploitRequest(BaseModel):
    vuln_id: str

# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _list_sandbox_files() -> list[str]:
    return [str(f) for f in SANDBOX_DIR.rglob("*") if f.is_file()]


def _calculate_entropy(filepath: str) -> float:
    """Shannon entropy of a file (0–8)."""
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        if not data:
            return 0.0
        entropy = 0.0
        for x in range(256):
            p_x = float(data.count(x)) / len(data)
            if p_x > 0:
                entropy -= p_x * math.log(p_x, 2)
        return round(entropy, 4)
    except Exception:
        return 0.0


def _add_timeline(entity: str, action: str, details: str = ""):
    SIM.timeline.append({
        "timestamp": datetime.now().isoformat(),
        "epoch": time.time(),
        "entity": entity,
        "action": action,
        "details": details,
    })


def _ai_risk(write_freq: int, entropy: float, ext_change: bool) -> float:
    """Simulated Isolation-Forest risk scorer (matches CyberLab)."""
    w = {"wf": 0.4, "ev": 0.3, "ea": 0.2, "ta": 0.1}
    wf = min(write_freq / 50.0, 1.0)
    we = 1.0 if entropy > 7.0 else 0.2
    wx = 1.0 if ext_change else 0.0
    wt = 0.1
    score = wf * w["wf"] + we * w["ev"] + wx * w["ea"] + wt * w["ta"]
    return round(1 / (1 + math.exp(-10 * (score - 0.5))), 4)


# ---------------------------------------------------------------------------
#  ENDPOINT:  GET /simulation/status
# ---------------------------------------------------------------------------
@router.get("/status")
def simulation_status():
    """Return the full current state of the simulation."""
    files = _list_sandbox_files()
    return {
        "sandbox_path": str(SANDBOX_DIR),
        "sandbox_files": [Path(f).name for f in files],
        "file_count": len(files),
        "encrypted": SIM.encrypted,
        "attack_running": SIM.attack_running,
        "attack_progress": SIM.attack_progress,
        "defense_alarm": SIM.defense_alarm,
        "risk_score": SIM.risk_score,
        "honeypots_deployed": SIM.honeypots_deployed,
        "key_status": "Active" if SIM.key else "No Key",
        "key_id": SIM.key_id,
        "metrics": SIM.metrics,
        "network_running": SIM.network_running,
        "timeline_count": len(SIM.timeline),
    }


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/sandbox/setup
# ---------------------------------------------------------------------------
@router.post("/sandbox/setup")
def setup_sandbox(file_count: int = Body(10, ge=1, le=50, embed=True)):
    """
    (Re-)create the sandbox with *file_count* mock files.
    Generates a fresh Fernet key as well.
    """
    SIM.reset()

    # Clean sandbox
    if SANDBOX_DIR.exists():
        shutil.rmtree(SANDBOX_DIR)
    SANDBOX_DIR.mkdir(parents=True)

    # Create mock files
    extensions = [".txt", ".docx", ".pdf", ".jpg", ".png"]
    for i in range(file_count):
        ext = extensions[i % len(extensions)]
        fp = SANDBOX_DIR / f"document_{i}{ext}"
        with open(fp, "w", encoding="utf-8") as f:
            f.write(f"CONFIDENTIAL – Document #{i}\n" * 10)

    # Generate encryption key
    if CRYPTO_AVAILABLE:
        key = Fernet.generate_key()
        key_path = KEYS_DIR / "secret.key"
        # Archive old
        if key_path.exists():
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            shutil.move(str(key_path), str(KEYS_ARCHIVE / f"secret_{ts}.key"))
        key_path.write_bytes(key)
        SIM.key = key
        SIM.key_id = datetime.now().isoformat()
    else:
        SIM.key = None
        SIM.key_id = None

    SIM.sandbox_files = _list_sandbox_files()
    _add_timeline("SandboxManager", "setup", f"{file_count} files created")

    return {
        "message": f"Sandbox ready with {file_count} mock files.",
        "files": [Path(f).name for f in SIM.sandbox_files],
        "key_generated": SIM.key is not None,
    }


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/backup/create
# ---------------------------------------------------------------------------
@router.post("/backup/create")
def create_backup():
    """Snapshot the current sandbox for later restoration."""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    snap = BACKUP_DIR / f"snapshot_{ts}"
    try:
        shutil.copytree(str(SANDBOX_DIR), str(snap))
        _add_timeline("BackupEngine", "snapshot", str(snap.name))
        # Keep only 3 newest
        snaps = sorted(BACKUP_DIR.glob("snapshot_*"), key=os.path.getmtime)
        while len(snaps) > 3:
            shutil.rmtree(snaps.pop(0))
        return {"message": "Snapshot created.", "snapshot": snap.name}
    except Exception as e:
        raise HTTPException(500, f"Backup failed: {e}")


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/backup/restore
# ---------------------------------------------------------------------------
@router.post("/backup/restore")
def restore_backup():
    """Restore sandbox from the latest snapshot."""
    snaps = sorted(BACKUP_DIR.glob("snapshot_*"), key=os.path.getmtime, reverse=True)
    if not snaps:
        raise HTTPException(404, "No snapshots available.")
    snap = snaps[0]
    try:
        if SANDBOX_DIR.exists():
            shutil.rmtree(SANDBOX_DIR)
        SANDBOX_DIR.mkdir(parents=True)
        for item in snap.iterdir():
            if item.is_dir():
                shutil.copytree(str(item), str(SANDBOX_DIR / item.name))
            else:
                shutil.copy2(str(item), str(SANDBOX_DIR))
        SIM.encrypted = False
        SIM.attack_progress = 0
        SIM.defense_alarm = False
        SIM.risk_score = 0.0
        SIM.sandbox_files = _list_sandbox_files()
        _add_timeline("BackupEngine", "restore", snap.name)
        return {"message": f"Restored from {snap.name}.", "files": [Path(f).name for f in SIM.sandbox_files]}
    except Exception as e:
        raise HTTPException(500, f"Restore failed: {e}")


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/attack/launch
# ---------------------------------------------------------------------------
@router.post("/attack/launch")
def launch_attack(req: AttackRequest):
    """
    Launch a ransomware encryption attack on the sandbox.
    Modes: standard (sequential), burst (parallel), stealth (slow+random).
    """
    if not CRYPTO_AVAILABLE:
        raise HTTPException(500, "cryptography package not installed.")
    if SIM.attack_running:
        raise HTTPException(409, "An attack is already running.")
    if SIM.encrypted:
        raise HTTPException(409, "Files are already encrypted. Restore first.")

    # Ensure sandbox has files
    files = _list_sandbox_files()
    if not files:
        raise HTTPException(400, "Sandbox is empty. Run /sandbox/setup first.")

    # Load or generate key
    key = SIM.key
    if not key:
        key_path = KEYS_DIR / "secret.key"
        if key_path.exists():
            key = key_path.read_bytes()
            SIM.key = key
        else:
            raise HTTPException(400, "No encryption key. Run /sandbox/setup first.")

    SIM.attack_running = True
    SIM.attack_progress = 0
    SIM.defense_alarm = False
    SIM.risk_score = 0.0
    _add_timeline("AttackEngine", f"launch ({req.mode})", f"{len(files)} files targeted")

    # Run the encryption synchronously (simulation is fast)
    f_obj = Fernet(key)
    encrypted_count = 0
    total = len(files)
    events: list[dict] = []

    if req.mode == "stealth":
        random.shuffle(files)

    start = time.time()
    for i, fp in enumerate(files):
        try:
            with open(fp, "rb") as fh:
                data = fh.read()
            token = f_obj.encrypt(data)
            raw = base64.urlsafe_b64decode(token)
            with open(fp, "wb") as fh:
                fh.write(raw)
            encrypted_count += 1

            # Entropy measurement after encryption
            entropy = _calculate_entropy(fp)
            risk = _ai_risk(encrypted_count, entropy, True)
            SIM.risk_score = risk

            events.append({
                "file": Path(fp).name,
                "entropy": entropy,
                "risk": risk,
                "event": "encrypted",
            })
            _add_timeline("EncryptionEngine", "encrypted", Path(fp).name)

            # Defense analysis – trigger alarm if rate > threshold
            if encrypted_count > 5 and risk > 0.75:
                if not SIM.defense_alarm:
                    SIM.defense_alarm = True
                    _add_timeline("DefenseSystem", "ALARM", f"Risk {risk}, {encrypted_count} files")

        except Exception as e:
            events.append({"file": Path(fp).name, "event": "failed", "error": str(e)})

        SIM.attack_progress = int((i + 1) / total * 100)

    elapsed = round(time.time() - start, 3)
    SIM.encrypted = True
    SIM.attack_running = False
    SIM.metrics = {
        "cpu": round(random.uniform(55, 90), 1),
        "ram": round(40 + encrypted_count * 0.5, 1),
        "encryption_rate": round(encrypted_count / max(elapsed, 0.01), 1),
        "files_total": encrypted_count,
    }

    return {
        "message": f"Attack complete. {encrypted_count}/{total} files encrypted in {elapsed}s.",
        "mode": req.mode,
        "encrypted_count": encrypted_count,
        "elapsed_seconds": elapsed,
        "defense_alarm": SIM.defense_alarm,
        "risk_score": SIM.risk_score,
        "events": events,
        "metrics": SIM.metrics,
    }


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/attack/decrypt
# ---------------------------------------------------------------------------
@router.post("/attack/decrypt")
def decrypt_files():
    """Decrypt all sandbox files using the stored key."""
    if not CRYPTO_AVAILABLE:
        raise HTTPException(500, "cryptography package not installed.")
    if not SIM.encrypted:
        raise HTTPException(409, "Files are not currently encrypted.")

    key = SIM.key
    if not key:
        raise HTTPException(400, "No decryption key available.")

    files = _list_sandbox_files()
    f_obj = Fernet(key)
    decrypted = 0
    for fp in files:
        try:
            with open(fp, "rb") as fh:
                raw = fh.read()
            token = base64.urlsafe_b64encode(raw)
            data = f_obj.decrypt(token)
            with open(fp, "wb") as fh:
                fh.write(data)
            decrypted += 1
        except Exception:
            pass

    SIM.encrypted = False
    SIM.attack_progress = 0
    SIM.defense_alarm = False
    SIM.risk_score = 0.0
    SIM.metrics = {"cpu": 5.0, "ram": 40.0, "encryption_rate": 0.0, "files_total": 0}
    _add_timeline("DecryptionEngine", "decrypt_all", f"{decrypted} files restored")

    return {"message": f"Decrypted {decrypted}/{len(files)} files.", "decrypted": decrypted}


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/defense/configure
# ---------------------------------------------------------------------------
@router.post("/defense/configure")
def configure_defense(cfg: DefenseConfig):
    """Enable honeypots, set thresholds, toggle auto-restore."""
    result = {"honeypots": False, "auto_restore": cfg.auto_restore, "threshold": cfg.threshold_rate}

    if cfg.honeypots and not SIM.honeypots_deployed:
        # Deploy decoy files in sandbox
        decoys = [
            ("passwords.txt", "admin:admin123\nroot:toor"),
            ("financials_2024.xlsx", "CONFIDENTIAL DATA"),
            ("wallet.dat", "0000000000000000"),
            ("id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpQIBAAKCAQEA..."),
        ]
        for name, content in decoys:
            hp_path = SANDBOX_DIR / name
            hp_path.write_text(content, encoding="utf-8")
            SIM.honeypot_files.add(str(hp_path))
        SIM.honeypots_deployed = True
        result["honeypots"] = True
        _add_timeline("HoneypotManager", "deployed", f"{len(decoys)} traps")

    return {"message": "Defense configured.", **result}


# ---------------------------------------------------------------------------
#  ENDPOINT:  GET /simulation/defense/events
# ---------------------------------------------------------------------------
@router.get("/defense/events")
def get_defense_events():
    """Return defense alarm state and risk timeline."""
    return {
        "alarm": SIM.defense_alarm,
        "risk_score": SIM.risk_score,
        "honeypots_deployed": SIM.honeypots_deployed,
        "honeypot_count": len(SIM.honeypot_files),
    }


# ---------------------------------------------------------------------------
#  ENDPOINT:  GET /simulation/entropy
# ---------------------------------------------------------------------------
@router.get("/entropy")
def entropy_analysis():
    """Compute Shannon entropy for every sandbox file."""
    files = _list_sandbox_files()
    results = []
    for fp in files:
        e = _calculate_entropy(fp)
        results.append({
            "file": Path(fp).name,
            "entropy": e,
            "suspect": e > 7.5,
            "classification": "Encrypted (High Entropy)" if e > 7.5 else ("Compressed" if e > 6.0 else "Plaintext"),
        })
    avg_entropy = round(sum(r["entropy"] for r in results) / max(len(results), 1), 4)
    return {"files": results, "average_entropy": avg_entropy, "total": len(results)}


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/forensics/analyze
# ---------------------------------------------------------------------------
@router.post("/forensics/analyze")
def forensic_analysis():
    """Run forensic analysis: compare sandbox files with latest backup."""
    snaps = sorted(BACKUP_DIR.glob("snapshot_*"), key=os.path.getmtime, reverse=True)
    sandbox_files = _list_sandbox_files()

    report = {
        "timestamp": datetime.now().isoformat(),
        "files_analyzed": len(sandbox_files),
        "compromised": [],
        "memory_dump": {
            "dump_id": f"MEM_{int(time.time())}",
            "suspicious_strings": ["Fernet", "encrypt", "REDEEM_YOUR_FILES", "1Bitcoin..."],
            "io_patterns": ["High frequency write to .enc files"],
        },
    }

    if snaps:
        snap = snaps[0]
        for fp in sandbox_files:
            fname = Path(fp).name
            backup_fp = snap / fname
            if backup_fp.exists():
                c_size = Path(fp).stat().st_size
                b_size = backup_fp.stat().st_size
                entropy = _calculate_entropy(fp)
                status = "COMPROMISED" if abs(c_size - b_size) > 10 or entropy > 7.0 else "CLEAN"
                report["compromised"].append({
                    "filename": fname,
                    "status": status,
                    "original_size": b_size,
                    "current_size": c_size,
                    "entropy": entropy,
                })

    SIM.forensic_reports.append(report)
    _add_timeline("ForensicsEngine", "analysis", f"{len(report['compromised'])} files diffed")

    return report


# ---------------------------------------------------------------------------
#  ENDPOINT:  GET /simulation/forensics/memory-dump
# ---------------------------------------------------------------------------
@router.get("/forensics/memory-dump")
def memory_dump():
    """Simulated RAM artifact capture."""
    return {
        "dump_id": f"MEM_{int(time.time())}",
        "suspicious_strings": ["Fernet", "encrypt", "REDEEM_YOUR_FILES", "1Bitcoin...", "cryptography.hazmat", "os.walk"],
        "io_patterns": ["High frequency write to .enc files", "Rapid sequential file open/close"],
        "processes": [
            {"pid": 1337, "name": "ransomware_sim.exe", "status": "RUNNING"},
            {"pid": 4200, "name": "c2_beacon.exe", "status": "HIDDEN"},
        ],
    }


# ---------------------------------------------------------------------------
#  ENDPOINT:  GET /simulation/key/status
# ---------------------------------------------------------------------------
@router.get("/key/status")
def key_status():
    """Return encryption key lifecycle info."""
    key_path = KEYS_DIR / "secret.key"
    archived = [f.name for f in KEYS_ARCHIVE.glob("*.key")]
    if not key_path.exists():
        return {"status": "No Key", "age": "N/A", "archived_keys": archived}
    mtime = key_path.stat().st_mtime
    age = int(time.time() - mtime)
    status = "Active" if age < 300 else "Expired (>5min)"
    return {"status": status, "age_seconds": age, "key_id": SIM.key_id, "archived_keys": archived}


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/key/rotate
# ---------------------------------------------------------------------------
@router.post("/key/rotate")
def rotate_key():
    """Generate a new Fernet key, archive the old one."""
    if not CRYPTO_AVAILABLE:
        raise HTTPException(500, "cryptography not installed.")
    key_path = KEYS_DIR / "secret.key"
    if key_path.exists():
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        shutil.move(str(key_path), str(KEYS_ARCHIVE / f"secret_{ts}.key"))
    new_key = Fernet.generate_key()
    key_path.write_bytes(new_key)
    SIM.key = new_key
    SIM.key_id = datetime.now().isoformat()
    _add_timeline("KeyManager", "rotated", SIM.key_id)
    return {"message": "Key rotated.", "key_id": SIM.key_id}


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/network/toggle
# ---------------------------------------------------------------------------
@router.post("/network/toggle")
def toggle_network():
    """Toggle simulated network traffic generation."""
    SIM.network_running = not SIM.network_running
    state = "started" if SIM.network_running else "stopped"
    _add_timeline("NetworkSimulator", state, "")
    return {"network_running": SIM.network_running}


# ---------------------------------------------------------------------------
#  ENDPOINT:  GET /simulation/network/traffic
# ---------------------------------------------------------------------------
@router.get("/network/traffic")
def get_network_traffic():
    """Get a batch of simulated network events."""
    c2_servers = ["192.168.1.55", "10.0.0.99", "evil-corp.xyz"]
    events = []
    if SIM.network_running:
        for _ in range(random.randint(2, 6)):
            r = random.random()
            if r < 0.3:
                events.append({
                    "timestamp": datetime.now().isoformat(),
                    "src": "192.168.1.105 (Local)",
                    "dst": random.choice(c2_servers),
                    "protocol": "HTTPS",
                    "type": "C2_BEACON",
                    "size": f"{random.randint(100, 500)} bytes",
                    "severity": "critical",
                })
            elif r < 0.5:
                events.append({
                    "timestamp": datetime.now().isoformat(),
                    "src": "192.168.1.105",
                    "dst": "45.33.22.11 (Unknown)",
                    "protocol": "FTP",
                    "type": "DATA_EXFIL",
                    "size": f"{random.randint(1, 10)} MB",
                    "severity": "high",
                })
            else:
                events.append({
                    "timestamp": datetime.now().isoformat(),
                    "src": "192.168.1.105",
                    "dst": f"192.168.1.{random.randint(1,254)}",
                    "protocol": random.choice(["HTTP", "DNS", "TCP"]),
                    "type": "NORMAL",
                    "size": f"{random.randint(50, 300)} bytes",
                    "severity": "low",
                })
    return {"running": SIM.network_running, "events": events}


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/pentest/scan
# ---------------------------------------------------------------------------
@router.post("/pentest/scan")
def pentest_scan():
    """Run a simulated vulnerability scan."""
    all_findings = [
        {"id": "VULN-01", "name": "Weak File Permissions", "severity": "Medium", "description": "Sandbox files have world-readable permissions."},
        {"id": "VULN-02", "name": "Simulated Buffer Overflow Path", "severity": "High", "description": "Potential exploit via unchecked input in encryption engine."},
        {"id": "VULN-03", "name": "Insecure Backup Config", "severity": "Low", "description": "Backup snapshots stored without encryption."},
        {"id": "VULN-04", "name": "Missing MFA on Restore", "severity": "High", "description": "Sensitive restore operation not gated by MFA."},
        {"id": "VULN-05", "name": "Weak Key Storage", "severity": "Medium", "description": "Encryption key stored in plaintext on disk."},
    ]
    findings = random.sample(all_findings, k=random.randint(2, 5))
    score = sum(5 if f["severity"] == "High" else (3 if f["severity"] == "Medium" else 1) for f in findings)
    SIM.pentest_results = {"timestamp": datetime.now().isoformat(), "findings": findings, "threat_score": score}
    _add_timeline("PenTestSim", "scan", f"{len(findings)} vulns, score {score}")
    return SIM.pentest_results


# ---------------------------------------------------------------------------
#  ENDPOINT:  POST /simulation/pentest/exploit
# ---------------------------------------------------------------------------
@router.post("/pentest/exploit")
def pentest_exploit(req: PenTestExploitRequest):
    """Attempt to exploit a specific vulnerability."""
    success = random.random() > 0.3
    _add_timeline("PenTestSim", "exploit", f"{req.vuln_id} -> {'SUCCESS' if success else 'BLOCKED'}")
    return {
        "vuln_id": req.vuln_id,
        "success": success,
        "message": "Exploit successful. System simulation compromised." if success else "Access attempt blocked by defense.",
    }


# ---------------------------------------------------------------------------
#  ENDPOINT:  GET /simulation/timeline
# ---------------------------------------------------------------------------
@router.get("/timeline")
def get_timeline():
    """Full chronological timeline of simulation events."""
    return {"events": sorted(SIM.timeline, key=lambda x: x["epoch"]), "count": len(SIM.timeline)}


# ---------------------------------------------------------------------------
#  ENDPOINT:  GET /simulation/metrics
# ---------------------------------------------------------------------------
@router.get("/metrics")
def get_metrics():
    """Live system metrics."""
    return SIM.metrics
