# analyzer.py  -- replacement (paste over existing analyzer.py)
import hashlib, os, time, shutil, requests, psutil, json
from datetime import datetime

def log_event(cfg, message):
    os.makedirs(cfg.get("logs_path","logs"), exist_ok=True)
    path = os.path.join(cfg.get("logs_path","logs"), "behavior.log")
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"[{datetime.now().isoformat()}] {message}\n")

def vt_lookup(file_hash, api_key):
    if not api_key or api_key == "YOUR_VT_API_KEY_HERE":
        return {"known": False, "malicious_count": 0, "detail": None}
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key}
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 200:
            data = r.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            return {"known": True, "malicious_count": malicious, "detail": data}
        elif r.status_code == 404:
            return {"known": False, "malicious_count": 0, "detail": None}
        else:
            return {"known": False, "malicious_count": 0, "detail": None}
    except Exception as e:
        return {"known": False, "malicious_count": 0, "detail": str(e)}

def compute_hashes(file_path):
    """Return (md5, sha256, size_bytes) or (None,None,0) on error."""
    try:
        md5 = hashlib.md5()
        sha256 = hashlib.sha256()
        size = 0
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(8192)
                if not chunk:
                    break
                size += len(chunk)
                md5.update(chunk)
                sha256.update(chunk)
        return md5.hexdigest(), sha256.hexdigest(), size
    except Exception as e:
        return None, None, 0

def wait_for_file_ready(path, timeout=6):
    """Retry opening file until it is readable or timeout (handles .tmp in downloads)."""
    start = time.time()
    while True:
        try:
            with open(path, "rb"):
                return True
        except Exception:
            if time.time() - start > timeout:
                return False
            time.sleep(0.5)

def snapshot_files(paths_to_watch=None):
    """Return a set of absolute file paths (and directories) to compare later."""
    s = set()
    # If no paths provided, snapshot root drives may be too big; prefer watching Downloads path.
    if not paths_to_watch:
        return s
    for p in paths_to_watch:
        for root, dirs, files in os.walk(p):
            for name in files:
                s.add(os.path.join(root, name))
            for name in dirs:
                s.add(os.path.join(root, name))
    return s

def simple_behavior_monitor(file_path, cfg):
    """Monitors file execution and returns a dict: new_procs (list of (pid, name, cmdline)),
       new_files (list), new_conns (list). This function uses snapshots and optional auto-open."""
    watch_paths = [os.path.dirname(file_path)]
    before_procs = {p.pid: p.info for p in psutil.process_iter(['name','cmdline'])}
    before_files = snapshot_files(watch_paths)

    # Optionally open/execute the file to observe behavior (dangerous if untrusted)
    try:
        if cfg.get("auto_open_for_monitoring"):
            if os.name == "nt":
                os.startfile(file_path)
            else:
                if os.access(file_path, os.X_OK):
                    os.system(f'"{file_path}" &')
        # wait
        time.sleep(cfg.get("monitor_run_seconds", 6))
    except Exception as e:
        log_event(cfg, f"Error during monitored run: {e}")

    # After snapshots
    after_procs = {p.pid: p.info for p in psutil.process_iter(['name','cmdline'])}
    after_files = snapshot_files(watch_paths)

    new_pids = set(after_procs.keys()) - set(before_procs.keys())
    new_procs = []
    for pid in new_pids:
        info = after_procs.get(pid, {})
        new_procs.append({"pid": pid, "name": info.get('name'), "cmdline": info.get('cmdline')})

    created_paths = sorted(list(after_files - before_files))

    # Basic network check: find new connections (local->remote) after run
    try:
        conns = psutil.net_connections(kind='inet')
        # simple: list remote addresses with status ESTABLISHED
        new_conns = []
        for c in conns:
            if c.raddr:
                new_conns.append({"pid": c.pid, "laddr": c.laddr, "raddr": c.raddr, "status": c.status})
    except Exception:
        new_conns = []

    return {"new_procs": new_procs, "created_paths": created_paths, "new_conns": new_conns}

def quarantine(file_path, cfg):
    qdir = cfg.get("quarantine_path", "quarantine")
    os.makedirs(qdir, exist_ok=True)
    basename = os.path.basename(file_path)
    dest = os.path.join(qdir, basename)
    try:
        shutil.move(file_path, dest)
        msg = f"Quarantined: moved {file_path} -> {dest}"
        print(msg)
        log_event(cfg, msg)
        return dest
    except Exception as e:
        log_event(cfg, f"Quarantine failed: {e}")
        return None

def score_report(vt_count, created_paths, new_procs, new_conns, file_ext):
    """Simple scoring rules — combine many signals."""
    score = 0
    # VirusTotal weight
    score += min(80, vt_count * 6)     # each detection adds ~6 points up to a cap
    # Created files/folders weight
    if created_paths:
        score += 20
    # New processes weight
    score += min(40, len(new_procs) * 20)
    # Network connections weight
    if new_conns:
        score += 15
    # Suspicious extension
    if file_ext.lower() in ('.exe', '.bat', '.cmd', '.vbs', '.js', '.ps1'):
        score += 15
    return min(100, score)

def analyze_file(file_path, cfg):
    report = {
        "file_path": file_path,
        "timestamp": datetime.now().isoformat(),
        "file_hash_md5": None,
        "file_hash_sha256": None,
        "size": 0,
        "vt_known": False,
        "vt_malicious_count": 0,
        "vt_detail": None,
        "behavior_new_procs": [],
        "behavior_created_paths": [],
        "behavior_new_conns": [],
        "risk_score": 0,
        "action": "none",
        "quarantine_path": None,
        "error": None
    }

    log_event(cfg, f"Detected file: {file_path}")

    # Wait for the file to be ready to read (avoid partial downloads)
    ok = wait_for_file_ready(file_path, timeout=8)
    if not ok:
        report['error'] = "File not readable after multiple retries."
        log_event(cfg, report['error'])
        return report

    md5, sha256, size = compute_hashes(file_path)
    report['file_hash_md5'] = md5
    report['file_hash_sha256'] = sha256
    report['size'] = size

    if md5:
        vt = vt_lookup(md5, cfg.get('vt_api_key'))
    else:
        vt = {"known": False, "malicious_count": 0, "detail": None}

    report['vt_known'] = vt.get('known', False)
    report['vt_malicious_count'] = vt.get('malicious_count', 0)
    report['vt_detail'] = vt.get('detail')

    # Behavior monitoring
    behavior = simple_behavior_monitor(file_path, cfg)
    report['behavior_new_procs'] = behavior.get('new_procs', [])
    report['behavior_created_paths'] = behavior.get('created_paths', [])
    report['behavior_new_conns'] = behavior.get('new_conns', [])

    # Determine file extension
    _, ext = os.path.splitext(file_path)

    # Score
    score = score_report(report['vt_malicious_count'],
                         report['behavior_created_paths'],
                         report['behavior_new_procs'],
                         report['behavior_new_conns'],
                         ext)
    report['risk_score'] = score

    # Actioning rules
    if report['vt_known'] and report['vt_malicious_count'] > 0:
        report['action'] = 'quarantine'
        report['quarantine_path'] = quarantine(file_path, cfg)
        log_event(cfg, f"VirusTotal flagged: {report['vt_malicious_count']}")
        # attempt email
        from report import send_email
        send_email(cfg, f"FileGuard Alert: malware detected", f"File: {file_path}\nVT detections: {report['vt_malicious_count']}\nQuarantined: {report['quarantine_path']}")
        return report

    if report['risk_score'] >= 50:
        report['action'] = 'quarantine'
        report['quarantine_path'] = quarantine(file_path, cfg)
        log_event(cfg, f"High risk behavior, quarantined: {report['quarantine_path']}")
        from report import send_email
        send_email(cfg, f"FileGuard Alert: suspicious behavior", f"File: {file_path}\nNew procs: {report['behavior_new_procs']}\nCreated files: {report['behavior_created_paths']}\nQuarantined: {report['quarantine_path']}")
    else:
        report['action'] = 'none'
        log_event(cfg, f"File considered low risk. Score: {report['risk_score']}")

    return report