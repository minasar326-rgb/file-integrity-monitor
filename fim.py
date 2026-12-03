#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FIM - File Integrity Monitor
مراقب سلامة الملفات | SHA-256 baselines, detects added/modified/deleted files,
keeps a full history log, alerts on change, and renders a clean HTML report.

Zero dependencies - Python 3.8+ standard library only.
Works on Kali Linux, any Linux, Windows and macOS.
"""
import argparse
import datetime
import fnmatch
import hashlib
import json
import os
import sys
import threading
import time

for _s in (sys.stdout, sys.stderr):  # Windows consoles: never crash on Arabic/emoji
    try:
        _s.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    except Exception:
        pass

VERSION = "1.2.0"
STATE_DIR = ".fim"
BASELINE = "baseline.json"
BASELINE_SUM = "baseline.sha256"
HISTORY = "history.jsonl"
CHUNK = 1024 * 1024
DIFF_CAPTURE_MAX = 48 * 1024    # store content of small sensitive text files
DIFF_RENDER_MAX = 256 * 1024    # diff modified text files up to this size
BURST_THRESHOLD = 25            # this many changes in one check = mass-change alert

CHANGE_AR = {"added": "ملف جديد", "modified": "ملف معدّل", "deleted": "ملف محذوف",
             "perm": "صلاحيات تغيّرت"}
CHANGE_EN = {"added": "added", "modified": "modified", "deleted": "deleted",
             "perm": "permissions changed"}

RISK_ORDER = ["critical", "high", "medium", "low"]
RISK_AR = {"critical": "حرج", "high": "عالٍ", "medium": "متوسط", "low": "منخفض"}
RISK_EN = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}

CAT_AR = {"secret": "ملف أسرار", "binary": "تنفيذي", "script": "سكربت",
          "config": "إعدادات", "startup": "بدء تشغيل", "web": "ويب",
          "doc": "مستند", "media": "وسائط", "other": "أخرى"}
CAT_EN = {"secret": "secret", "binary": "binary", "script": "script",
          "config": "config", "startup": "startup", "web": "web",
          "doc": "document", "media": "media", "other": "other"}

SECRET_NAMES = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".env",
                "shadow", "htpasswd", ".pgpass", ".netrc", "authorized_keys")
SECRET_EXTS = (".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore", ".jks")
BINARY_EXTS = (".exe", ".dll", ".so", ".bin", ".com", ".msi", ".elf", ".appimage")
SCRIPT_EXTS = (".sh", ".bash", ".py", ".pl", ".rb", ".php", ".js", ".ps1",
               ".bat", ".cmd", ".vbs", ".jar")
CONFIG_EXTS = (".conf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".xml",
               ".toml", ".properties", ".htaccess")
WEB_EXTS = (".html", ".htm", ".css", ".jsp", ".asp", ".aspx")
DOC_EXTS = (".txt", ".md", ".pdf", ".doc", ".docx", ".csv", ".log")
MEDIA_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".mp4", ".mp3", ".wav", ".zip",
              ".tar", ".gz", ".7z", ".rar")
STARTUP_HINTS = ("crontab", "cron.d", "cron.daily", "cron.hourly", "systemd/system",
                 ".config/autostart", "rc.local", ".bashrc", ".bash_profile",
                 ".profile", ".zshrc", ".ssh/authorized_keys")
TEXT_CAPTURE_CATS = ("script", "config", "secret", "startup", "web")


def classify_path(rel):
    """Return the category of a watched path."""
    low = rel.replace(os.sep, "/").lower()
    base = os.path.basename(low)
    ext = os.path.splitext(base)[1]
    if base in SECRET_NAMES or ext in SECRET_EXTS:
        return "secret"
    if any(h in low for h in STARTUP_HINTS):
        return "startup"
    if ext in BINARY_EXTS:
        return "binary"
    if ext in SCRIPT_EXTS:
        return "script"
    if ext in CONFIG_EXTS:
        return "config"
    if ext in WEB_EXTS:
        return "web"
    if ext in DOC_EXTS:
        return "doc"
    if ext in MEDIA_EXTS:
        return "media"
    return "other"


def risk_for_change(kind, rel, mode=None, old_mode=None):
    """(risk, note_ar, note_en) for one change."""
    cat = classify_path(rel)
    if mode is not None and old_mode is not None and (mode & 0o6000) != (old_mode & 0o6000):
        if mode & 0o6000:
            return ("critical",
                    "صلاحية setuid/setgid أُضيفت — تصعيد صلاحيات محتمل",
                    "setuid/setgid bit added - possible privilege escalation")
    if kind == "perm":
        if mode is not None and (mode & 0o111) and not (old_mode & 0o111):
            return ("high", "الملف أصبح قابلًا للتنفيذ", "file became executable")
        return ("medium", "تغيّرت صلاحيات الملف", "file permissions changed")
    if cat == "secret":
        if rel.replace(os.sep, "/").lower().endswith(".ssh/authorized_keys") and kind in ("added", "modified"):
            return ("critical",
                    "مفتاح SSH مصرّح به أُضيف أو عُدّل — باب خلفي محتمل",
                    "authorized SSH key added or changed - possible backdoor")
        return ("high" if kind != "deleted" else "medium",
                "ملف أسرار (مفاتيح/كلمات مرور) تغيّر",
                "secret file (keys/passwords) changed")
    if cat == "startup":
        return ("high",
                "ملف بدء تشغيل/جدولة تغيّر — آلية persistence كلاسيكية",
                "startup/cron file changed - classic persistence mechanism")
    if cat == "binary":
        return ("high" if kind == "added" else "medium",
                "ملف تنفيذي %s" % ("جديد" if kind == "added" else "تغيّر"),
                "binary %s" % ("added" if kind == "added" else "changed"))
    if cat == "script":
        return ("high" if kind == "modified" else "medium",
                "سكربت قابل للتنفيذ %s" % ("عُدّل" if kind == "modified" else "جديد"),
                "executable script %s" % ("modified" if kind == "modified" else "added"))
    if cat == "config":
        return ("medium", "ملف إعدادات تغيّر", "configuration file changed")
    return ("low", "", "")


def is_probably_text(raw):
    if b"\x00" in raw[:2048]:
        return False
    try:
        raw[:4096].decode("utf-8")
        return True
    except (UnicodeDecodeError, ValueError):
        return False


def unified_diff(old_text, new_text, path, max_lines=200):
    import difflib
    out = list(difflib.unified_diff(
        old_text.splitlines(), new_text.splitlines(),
        fromfile="baseline/" + path, tofile="current/" + path, lineterm=""))
    if len(out) > max_lines:
        out = out[:max_lines] + ["... (%d more lines)" % (len(out) - max_lines)]
    return "\n".join(out)


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def state_path(root):
    return os.path.join(root, STATE_DIR)


def load_excludes(root):
    """Read .fimignore from the watched root (fnmatch patterns, one per line)."""
    pats = []
    p = os.path.join(root, ".fimignore")
    if os.path.isfile(p):
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    pats.append(line)
    return pats


def excluded(rel, pats):
    rel = rel.replace(os.sep, "/")
    for p in pats:
        if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(os.path.basename(rel), p):
            return True
    return False


def snapshot(root, progress=None):
    """Walk root and return {relpath: {sha256,size,mtime}} plus warnings."""
    root = os.path.abspath(root)
    pats = load_excludes(root)
    files = {}
    warnings_out = []
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        # never descend into the state dir
        if STATE_DIR in dirnames:
            dirnames.remove(STATE_DIR)
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            if excluded(rel, pats):
                continue
            if os.path.islink(full):
                continue
            try:
                st = os.stat(full)
                digest = sha256_file(full)
            except (OSError, IOError) as e:
                warnings_out.append({"path": rel, "error": str(e)})
                continue
            rec = {"sha256": digest, "size": st.st_size, "mtime": st.st_mtime,
                   "mode": st.st_mode & 0o7777}
            # capture content of small sensitive text files so later checks can show real diffs
            cat = classify_path(rel)
            if cat in TEXT_CAPTURE_CATS and st.st_size <= DIFF_CAPTURE_MAX:
                try:
                    with open(full, "rb") as f:
                        raw = f.read(DIFF_CAPTURE_MAX + 1)
                    if len(raw) <= DIFF_CAPTURE_MAX and is_probably_text(raw):
                        rec["content"] = raw.decode("utf-8", "replace")
                except (OSError, IOError):
                    pass
            files[rel] = rec
            count += 1
            if progress and count % 200 == 0:
                progress(count)
    return files, warnings_out


def analyze_changes(baseline_files, current_files, root):
    """Deep change analysis: classified lists, permission changes, per-file risk,
    unified diffs for text files, and mass-change (burst) detection."""
    added, modified, deleted = [], [], []
    for rel, cur in current_files.items():
        base = baseline_files.get(rel)
        if base is None:
            added.append(rel)
        elif base["sha256"] != cur["sha256"]:
            modified.append(rel)
    for rel in baseline_files:
        if rel not in current_files:
            deleted.append(rel)
    added.sort(); modified.sort(); deleted.sort()

    perm = []
    for rel in current_files:
        base = baseline_files.get(rel)
        if base and base["sha256"] == current_files[rel]["sha256"]:
            om, nm = base.get("mode"), current_files[rel].get("mode")
            if om is not None and nm is not None and om != nm:
                perm.append({"path": rel, "old_mode": om, "new_mode": nm})

    details = {}
    for kind, paths in (("added", added), ("modified", modified), ("deleted", deleted)):
        for rel in paths:
            risk, nar, nen = risk_for_change(kind, rel)
            d = {"kind": kind, "cat": classify_path(rel), "risk": risk,
                 "note_ar": nar, "note_en": nen}
            if kind in ("modified", "added"):
                om = (baseline_files.get(rel) or {}).get("mode")
                nm = current_files[rel].get("mode")
                if kind == "modified" and om is not None and nm is not None and om != nm:
                    d["mode_change"] = "%o -> %o" % (om, nm)
                    prisk, pnar, pnen = risk_for_change("perm", rel, nm, om)
                    if RISK_ORDER.index(prisk) < RISK_ORDER.index(risk):
                        risk, d["risk"] = prisk, prisk
                        d["note_ar"] = (nar + " | " + pnar).strip(" |")
                        d["note_en"] = (nen + " | " + pnen).strip(" |")
                if kind == "added" and nm is not None and nm & 0o6000:
                    d["risk"] = "critical"
                    d["note_ar"] = "ملف جديد بصلاحية setuid/setgid — خطير جدًا"
                    d["note_en"] = "new file with setuid/setgid bit - very dangerous"
            if kind == "modified":
                base_c = baseline_files[rel].get("content")
                cur_full = os.path.join(root, rel)
                cur = current_files[rel]
                if base_c is not None and cur.get("size", 0) <= DIFF_RENDER_MAX:
                    try:
                        with open(cur_full, "rb") as f:
                            raw = f.read(DIFF_RENDER_MAX + 1)
                        if is_probably_text(raw):
                            d["diff"] = unified_diff(base_c, raw.decode("utf-8", "replace"), rel)
                    except (OSError, IOError):
                        pass
            details[rel] = d
    for p in perm:
        risk, nar, nen = risk_for_change("perm", p["path"], p["new_mode"], p["old_mode"])
        details[p["path"]] = {"kind": "perm", "cat": classify_path(p["path"]),
                              "risk": risk, "note_ar": nar, "note_en": nen,
                              "mode_change": "%o -> %o" % (p["old_mode"], p["new_mode"])}

    total = len(added) + len(modified) + len(deleted) + len(perm)
    burst = total >= BURST_THRESHOLD
    return added, modified, deleted, perm, details, burst


def load_baseline(root):
    """Return (baseline_dict, tampered_bool). Tamper-evidence: the baseline file's
    own SHA-256 is kept in a sidecar and verified on every load."""
    p = os.path.join(state_path(root), BASELINE)
    if not os.path.isfile(p):
        return None, False
    with open(p, "rb") as f:
        raw = f.read()
    tampered = False
    sp = os.path.join(state_path(root), BASELINE_SUM)
    if os.path.isfile(sp):
        try:
            with open(sp, "r", encoding="utf-8") as f:
                expected = f.read().strip().split()[0]
            tampered = (hashlib.sha256(raw).hexdigest() != expected)
        except (OSError, IndexError):
            tampered = False
    return json.loads(raw.decode("utf-8")), tampered


def save_baseline(root, files):
    os.makedirs(state_path(root), exist_ok=True)
    data = {"version": VERSION, "created_at": now_iso(), "root": os.path.abspath(root),
            "file_count": len(files), "files": files}
    tmp = os.path.join(state_path(root), BASELINE + ".tmp")
    payload = json.dumps(data, ensure_ascii=False, indent=1).encode("utf-8")
    with open(tmp, "wb") as f:
        f.write(payload)
    os.replace(tmp, os.path.join(state_path(root), BASELINE))
    with open(os.path.join(state_path(root), BASELINE_SUM), "w", encoding="utf-8") as f:
        f.write(hashlib.sha256(payload).hexdigest() + "\n")
    return data


def append_history(root, event):
    os.makedirs(state_path(root), exist_ok=True)
    p = os.path.join(state_path(root), HISTORY)
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def read_history(root, limit=None):
    p = os.path.join(state_path(root), HISTORY)
    events = []
    if os.path.isfile(p):
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except ValueError:
                        pass
    if limit:
        events = events[-limit:]
    return events


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


# ---------------- HTML report ----------------

REPORT_CSS = """
:root{--bg:#f5f7fb;--card:#ffffff;--ink:#1c2434;--muted:#667085;--line:#e4e9f2;
--added:#067647;--modified:#b54708;--deleted:#b42318;--accent:#155eef;}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.7}
.wrap{max-width:980px;margin:0 auto;padding:24px 16px 64px}
header.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:18px 0}
.brand{font-size:1.5rem;font-weight:800}
.brand small{display:block;font-size:.8rem;color:var(--muted);font-weight:400}
.langbtn{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px 18px;
cursor:pointer;font-weight:700;color:var(--accent);font-size:.95rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:16px}
.stats{display:flex;gap:12px;flex-wrap:wrap}
.stat{flex:1;min-width:130px;background:var(--card);border:1px solid var(--line);border-radius:14px;
padding:16px;text-align:center}
.stat .n{font-size:1.8rem;font-weight:800}.stat .l{color:var(--muted);font-size:.85rem}
.stat.added .n{color:var(--added)}.stat.modified .n{color:var(--modified)}.stat.deleted .n{color:var(--deleted)}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:start}
th{color:var(--muted);font-size:.8rem}
td.path{direction:ltr;text-align:left;font-family:Consolas,monospace;font-size:.82rem}
.badge{display:inline-block;border-radius:8px;padding:2px 10px;font-size:.78rem;font-weight:800;color:#fff}
.b-added{background:var(--added)}.b-modified{background:var(--modified)}.b-deleted{background:var(--deleted)}
.b-perm{background:#6941c6}
.rbadge{display:inline-block;border-radius:8px;padding:2px 8px;font-size:.72rem;font-weight:800;color:#fff}
.r-critical{background:#b42318}.r-high{background:#dc6803}.r-medium{background:#b54708}.r-low{background:#98a2b3}
.catchip{display:inline-block;border:1px solid var(--line);border-radius:8px;padding:1px 8px;
font-size:.72rem;color:var(--muted)}
.note{font-size:.78rem;color:var(--muted);font-family:inherit}
.dif summary{cursor:pointer;color:var(--accent);font-size:.8rem;font-weight:700}
.dif pre{direction:ltr;text-align:left;background:#0f1728;color:#dbe4f0;border-radius:8px;padding:10px;
font-size:.75rem;overflow-x:auto;white-space:pre-wrap;max-height:320px;overflow-y:auto}
.alertline{background:#fef3f2;border:1px solid #fecdca;color:#b42318;border-radius:8px;
padding:8px 12px;font-weight:700;font-size:.88rem;margin-bottom:8px}
.ev{border:1px solid var(--line);border-radius:12px;margin-bottom:10px;overflow:hidden}
.ev .head{display:flex;gap:10px;align-items:center;padding:10px 14px;background:#f8fafc;cursor:pointer;flex-wrap:wrap}
.ev .head .when{font-weight:700;font-size:.9rem}
.ev .head .sum{color:var(--muted);font-size:.82rem}
.ev .body{display:none;padding:12px 14px}
.ev.open .body{display:block}
.clean{color:var(--added);font-weight:700}
footer{color:var(--muted);font-size:.8rem;text-align:center;margin-top:30px}
.ok-banner{background:#ecfdf3;border:1px solid #a6f4c5;color:#067647;border-radius:12px;padding:14px 18px;font-weight:700}
"""

REPORT_JS = r"""
let LANG='ar';
const T={
 title:{ar:'تقرير مراقب سلامة الملفات',en:'File Integrity Monitor Report'},
 root:{ar:'المجلد المراقب',en:'Watched folder'},files:{ar:'ملفات تحت المراقبة',en:'Files under watch'},
 checks:{ar:'عدد الفحوصات',en:'Checks run'},last:{ar:'آخر فحص',en:'Last check'},
 changes:{ar:'تغييرات مسجلة',en:'Recorded changes'},
 added:{ar:'جديدة',en:'Added'},modified:{ar:'معدّلة',en:'Modified'},deleted:{ar:'محذوفة',en:'Deleted'},
 clean:{ar:'الحالة الحالية: سليمة — لا تغييرات عن آخر خط أساس ✓',en:'Current status: clean — no changes since the last baseline ✓'},
 dirty:{ar:'الحالة الحالية: توجد تغييرات غير محلولة!',en:'Current status: unreviewed changes detected!'},
 history:{ar:'سجل الأحداث',en:'Event history'},file:{ar:'الملف',en:'File'},type:{ar:'نوع التغيير',en:'Change'},
 noev:{ar:'لا أحداث بعد',en:'No events yet'},
 baseline:{ar:'تاريخ خط الأساس',en:'Baseline date'},
 kind:{added:{ar:'جديد',en:'added'},modified:{ar:'معدّل',en:'modified'},deleted:{ar:'محذوف',en:'deleted'},
 perm:{ar:'صلاحيات',en:'perms'}},
 risk:{critical:{ar:'حرج',en:'CRITICAL'},high:{ar:'عالٍ',en:'HIGH'},medium:{ar:'متوسط',en:'MED'},low:{ar:'منخفض',en:'LOW'}},
 cat:{secret:{ar:'أسرار',en:'secret'},binary:{ar:'تنفيذي',en:'binary'},script:{ar:'سكربت',en:'script'},
 config:{ar:'إعدادات',en:'config'},startup:{ar:'بدء تشغيل',en:'startup'},web:{ar:'ويب',en:'web'},
 doc:{ar:'مستند',en:'doc'},media:{ar:'وسائط',en:'media'},other:{ar:'أخرى',en:'other'}},
 difflbl:{ar:'الفرق عن خط الأساس',en:'Diff from baseline'},
 tampered:{ar:'🚨 تحذير: ملف خط الأساس نفسه عُدّل خارج الأداة — راجع سلامة المراقبة!',
 en:'🚨 WARNING: the baseline file itself was modified outside the tool - review monitor integrity!'},
 burst:{ar:'🚨 تغيير جماعي ضخم — نمط يشبه برامج الفدية أو التدمير المتعمد',
 en:'🚨 Mass-change burst - ransomware-like or destructive pattern'}
};
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function rows(list,kind,details){let h='';for(const p of list){
 const d=(details||{})[p]||{};const rk=d.risk||'low';const ct=d.cat||'other';
 const note=d['note_'+LANG]||'';const mc=d.mode_change?` (${esc(d.mode_change)})`:'';
 h+=`<tr><td><span class="badge b-${kind}">${T.kind[kind][LANG]}</span></td>
 <td><span class="rbadge r-${rk}">${T.risk[rk][LANG]}</span></td>
 <td><span class="catchip">${T.cat[ct][LANG]}</span></td>
 <td class="path">${esc(p)}${mc}${note?`<div class="note">${esc(note)}</div>`:''}
 ${d.diff?`<details class="dif"><summary>${T.difflbl[LANG]}</summary><pre>${esc(d.diff)}</pre></details>`:''}</td></tr>`;}return h}
function permRows(list,details){let h='';for(const pe of (list||[])){
 const d=(details||{})[pe.path]||{};const rk=d.risk||'medium';const ct=d.cat||'other';
 h+=`<tr><td><span class="badge b-perm">${T.kind.perm[LANG]}</span></td>
 <td><span class="rbadge r-${rk}">${T.risk[rk][LANG]}</span></td>
 <td><span class="catchip">${T.cat[ct][LANG]}</span></td>
 <td class="path">${esc(pe.path)} (${esc(d.mode_change||'')})<div class="note">${esc(d['note_'+LANG]||'')}</div></td></tr>`;}return h}
function render(){
 const d=window.FIM_DATA;
 document.documentElement.lang=LANG;document.documentElement.dir=LANG==='ar'?'rtl':'ltr';
 let totA=0,totM=0,totD=0;
 for(const e of d.events){totA+=e.added.length;totM+=e.modified.length;totD+=e.deleted.length;}
 let eh='';
 if(!d.events.length)eh=`<div class="card">${T.noev[LANG]}</div>`;
 else{
  for(let i=d.events.length-1;i>=0;i--){const e=d.events[i];
   const n=e.added.length+e.modified.length+e.deleted.length+((e.perm||[]).length);
   const eb=(e.baseline_tampered?`<div class="alertline">${T.tampered[LANG]}</div>`:'')
    +(e.burst?`<div class="alertline">${T.burst[LANG]}</div>`:'');
   eh+=`<div class="ev${i===d.events.length-1&&n?' open':''}">
   <div class="head" onclick="this.parentElement.classList.toggle('open')">
   <span class="when">${esc(e.ts)}</span>
   <span class="sum">${n?(`+${e.added.length} ~${e.modified.length} -${e.deleted.length} ⚙${(e.perm||[]).length}`):'✓'}</span></div>
   <div class="body">${eb}${n?`<table><tr><th>${T.type[LANG]}</th><th></th><th></th><th>${T.file[LANG]}</th></tr>
   ${rows(e.added,'added',e.details)}${rows(e.modified,'modified',e.details)}${rows(e.deleted,'deleted',e.details)}${permRows(e.perm,e.details)}</table>`:`<span class="clean">✓ clean</span>`}</div></div>`;
  }
 }
 const banner=(d.baseline_tampered?`<div class="card" style="background:#fef3f2;border-color:#fecdca;color:#b42318;font-weight:700">${T.tampered[LANG]}</div>`:'')
 +(d.dirty?`<div class="card" style="background:#fef3f2;border-color:#fecdca;color:#b42318;font-weight:700">⚠ ${T.dirty[LANG]}</div>`
 :`<div class="ok-banner card">${T.clean[LANG]}</div>`);
 document.getElementById('app').innerHTML=`
 <header class="top"><div class="brand">🔒 FIM<small>${T.title[LANG]}</small></div>
 <button class="langbtn" onclick="LANG=LANG==='ar'?'en':'ar';render()">${LANG==='ar'?'English':'العربية'}</button></header>
 ${banner}
 <div class="stats">
  <div class="stat"><div class="n">${d.file_count}</div><div class="l">${T.files[LANG]}</div></div>
  <div class="stat"><div class="n">${d.events.length}</div><div class="l">${T.checks[LANG]}</div></div>
  <div class="stat added"><div class="n">${totA}</div><div class="l">${T.added[LANG]}</div></div>
  <div class="stat modified"><div class="n">${totM}</div><div class="l">${T.modified[LANG]}</div></div>
  <div class="stat deleted"><div class="n">${totD}</div><div class="l">${T.deleted[LANG]}</div></div>
 </div>
 <div class="card" style="margin-top:16px">
  <div><b>${T.root[LANG]}:</b> <span class="path" style="font-family:Consolas,monospace">${esc(d.root)}</span></div>
  <div><b>${T.baseline[LANG]}:</b> ${esc(d.baseline_date||'-')}</div>
  <div><b>${T.last[LANG]}:</b> ${esc(d.last_check||'-')}</div>
 </div>
 <h2 style="font-size:1.1rem;margin:18px 0 10px">${T.history[LANG]}</h2>${eh}`;
}
render();
"""


def build_report(root):
    root = os.path.abspath(root)
    baseline, tampered = load_baseline(root)
    events = read_history(root)
    dirty = False
    if events:
        last = events[-1]
        dirty = bool(last.get("added") or last.get("modified") or last.get("deleted")
                     or last.get("perm"))
    data = {
        "root": root,
        "file_count": (baseline or {}).get("file_count", 0),
        "baseline_date": (baseline or {}).get("created_at"),
        "baseline_tampered": tampered,
        "last_check": events[-1]["ts"] if events else None,
        "events": events,
        "dirty": dirty,
    }
    payload = json.dumps(data, ensure_ascii=False)
    return ("<!DOCTYPE html><html lang=\"ar\" dir=\"rtl\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>FIM Report</title><style>" + REPORT_CSS + "</style></head>"
            "<body><div class=\"wrap\" id=\"app\"></div>"
            "<script>window.FIM_DATA=" + payload + ";</script>"
            "<script>" + REPORT_JS + "</script></body></html>")


# ---------------- commands ----------------

def cmd_init(args):
    root = os.path.abspath(args.folder)
    if not os.path.isdir(root):
        print("المجلد غير موجود / folder not found: %s" % root)
        return 1
    print("جاري بناء خط الأساس... / building baseline...")
    files, warns = snapshot(root)
    data = save_baseline(root, files)
    print("")
    print("  ✅ تم إنشاء خط الأساس / baseline created")
    print("  المجلد / folder : %s" % data["root"])
    print("  الملفات / files : %d" % data["file_count"])
    if warns:
        print("  ⚠ تعذّر قراءة %d ملف (صلاحيات) / %d files unreadable" % (len(warns), len(warns)))
    print("  الحالة تُحفظ في / state stored in: %s" % state_path(root))
    return 0


def do_check(root, quiet=False):
    """Run one check. Returns (event, warns) or None on missing baseline."""
    loaded = load_baseline(root)
    if loaded[0] is None:
        return None
    baseline, tampered = loaded
    current, warns = snapshot(root)
    added, modified, deleted, perm, details, burst = analyze_changes(
        baseline["files"], current, root)
    event = {"ts": now_iso(), "added": added, "modified": modified,
             "deleted": deleted, "perm": perm, "details": details,
             "burst": burst, "baseline_tampered": tampered,
             "warnings": len(warns)}
    append_history(root, event)
    return event, warns


def print_event(event):
    a, m, d = event["added"], event["modified"], event["deleted"]
    p = event.get("perm", [])
    details = event.get("details", {})
    if event.get("baseline_tampered"):
        print("  🚨 خط أساس FIM نفسه عُدّل خارج الأداة! / FIM baseline was tampered with outside the tool!")
    if event.get("burst"):
        print("  🚨 تغيير جماعي ضخم (%d+ تغيير) — نمط يشبه برامج الفدية! / mass-change burst (%d+) - ransomware-like pattern!" % (BURST_THRESHOLD, BURST_THRESHOLD))
    if not a and not m and not d and not p:
        print("  ✅ سليم — لا تغييرات / clean - no changes")
        return
    icons = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}

    def line(kind, rel):
        det = details.get(rel, {})
        risk = det.get("risk", "low")
        cat = det.get("cat", "other")
        note = det.get("note_ar") or ""
        tail = ("  <%s/%s> %s" % (RISK_AR[risk], CAT_AR[cat], note)) if det else ""
        icon = icons.get(risk, "⬜")
        print("  %s [%s] %s%s" % (icon, CHANGE_AR[kind] + " / " + CHANGE_EN[kind], rel, tail))
        if det.get("diff"):
            for dl in det["diff"].splitlines()[:12]:
                print("      %s" % dl)
            if det["diff"].count("\n") > 12:
                print("      ... (التقرير فيه الفرق الكامل / full diff in the report)")

    for rel in a:
        line("added", rel)
    for rel in m:
        line("modified", rel)
    for rel in d:
        line("deleted", rel)
    for pe in p:
        det = details.get(pe["path"], {})
        risk = det.get("risk", "medium")
        print("  %s [%s] %s  (%s)" % (icons.get(risk, "🟨"),
              CHANGE_AR["perm"] + " / permissions", pe["path"],
              det.get("mode_change", "")))
    print("  المجموع / total: +%d ~%d -%d ⚙%d" % (len(a), len(m), len(d), len(p)))


def cmd_check(args):
    root = os.path.abspath(args.folder)
    out = do_check(root)
    if out is None:
        print("لا يوجد خط أساس. نفّذ أولًا / no baseline yet, run first:")
        print("  python3 fim.py init \"%s\"" % root)
        return 1
    event, warns = out
    print_event(event)
    if warns:
        print("  ⚠ %d ملف غير مقروء / unreadable files" % len(warns))
    rep = args.report
    if rep:
        with open(rep, "w", encoding="utf-8") as f:
            f.write(build_report(root))
        print("  التقرير / report: %s" % os.path.abspath(rep))
    return 1 if (event["added"] or event["modified"] or event["deleted"] or event.get("perm")) else 0


def cmd_watch(args):
    root = os.path.abspath(args.folder)
    if load_baseline(root)[0] is None:
        print("لا يوجد خط أساس. نفّذ أولًا / no baseline yet, run first:")
        print("  python3 fim.py init \"%s\"" % root)
        return 1
    print("👁  المراقبة تعمل على / watching: %s" % root)
    print("   كل %d ثانية. للإيقاف: Ctrl+C / every %ds, Ctrl+C to stop" % (args.interval, args.interval))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(build_report(root))
    try:
        while True:
            event, warns = do_check(root)
            n = len(event["added"]) + len(event["modified"]) + len(event["deleted"]) + len(event.get("perm", []))
            if n:
                print("\n🚨 [%s] تنبيه! رُصدت %d تغييرات / ALERT! %d change(s) detected:" % (event["ts"], n, n))
                print_event(event)
                if args.beep:
                    try:
                        sys.stdout.write("\a")
                        sys.stdout.flush()
                    except Exception:
                        pass
            else:
                print("\r[%s] سليم / clean   " % event["ts"], end="", flush=True)
            if args.report:
                with open(args.report, "w", encoding="utf-8") as f:
                    f.write(build_report(root))
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n  توقفت المراقبة / watch stopped.")
        return 0


def cmd_rebaseline(args):
    root = os.path.abspath(args.folder)
    if load_baseline(root)[0] is None:
        print("لا يوجد خط أساس بعد / no baseline yet.")
        return 1
    files, warns = snapshot(root)
    save_baseline(root, files)
    append_history(root, {"ts": now_iso(), "added": [], "modified": [], "deleted": [],
                          "rebaseline": True, "warnings": len(warns)})
    print("  ✅ تم تحديث خط الأساس (%d ملف) / baseline updated (%d files)" % (len(files), len(files)))
    return 0


def cmd_report(args):
    root = os.path.abspath(args.folder)
    out = args.output or "fim-report.html"
    with open(out, "w", encoding="utf-8") as f:
        f.write(build_report(root))
    print("  التقرير / report: %s" % os.path.abspath(out))
    return 0


def cmd_history(args):
    root = os.path.abspath(args.folder)
    events = read_history(root, limit=args.limit)
    if not events:
        print("لا أحداث بعد / no events yet.")
        return 0
    for e in events:
        n = len(e.get("added", [])) + len(e.get("modified", [])) + len(e.get("deleted", []))
        tag = "✓" if n == 0 else ("🔄 rebaseline" if e.get("rebaseline") else "🚨 %d" % n)
        print("  %s  %s" % (e["ts"], tag))
    return 0


def cmd_ui(args):
    root = os.path.abspath(args.folder)
    serve(root, args.host, args.port)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="fim",
        description="FIM - File Integrity Monitor: SHA-256 baselines, change detection, alerts, history.")
    ap.add_argument("--version", action="store_true", help="show version and exit")
    sub = ap.add_subparsers(dest="cmd")

    def add_folder(p):
        p.add_argument("folder", help="folder to watch")

    p = sub.add_parser("init", help="create the baseline for a folder")
    add_folder(p)

    p = sub.add_parser("check", help="compare the folder against its baseline once")
    add_folder(p)
    p.add_argument("--report", help="also write an HTML report to this file")

    p = sub.add_parser("watch", help="keep checking on an interval and alert on change")
    add_folder(p)
    p.add_argument("--interval", type=int, default=10, help="seconds between checks (default 10)")
    p.add_argument("--report", help="keep this HTML report updated after every check")
    p.add_argument("--beep", action="store_true", help="beep on alert")

    p = sub.add_parser("rebaseline", help="accept the current state as the new baseline")
    add_folder(p)

    p = sub.add_parser("report", help="render the HTML report from the history log")
    add_folder(p)
    p.add_argument("-o", "--output", help="report file (default fim-report.html)")

    p = sub.add_parser("history", help="print the event history")
    add_folder(p)
    p.add_argument("--limit", type=int, default=30, help="max events to show (default 30)")

    p = sub.add_parser("app", help="double-click mode: pick a folder in the page, then watch it")
    p.add_argument("folder", nargs="?", help="optional folder to start with")
    p.add_argument("--port", type=int, default=0, help="0 = pick a free port")

    p = sub.add_parser("ui", help="start the local web dashboard")
    add_folder(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8001)

    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        argv = ["app"]
    args = ap.parse_args(argv)
    if args.version:
        print("FIM v%s" % VERSION)
        return 0
    if args.cmd == "app":
        serve(args.folder and os.path.abspath(args.folder) or None, "127.0.0.1", args.port)
        return 0
    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "check":
        return cmd_check(args)
    if args.cmd == "watch":
        return cmd_watch(args)
    if args.cmd == "rebaseline":
        return cmd_rebaseline(args)
    if args.cmd == "report":
        return cmd_report(args)
    if args.cmd == "history":
        return cmd_history(args)
    if args.cmd == "ui":
        return cmd_ui(args)
    ap.print_help()
    print("\nمثال / example:")
    print("  python3 fim.py init /path/to/folder")
    print("  python3 fim.py watch /path/to/folder --interval 5 --report report.html")
    return 0


# ---------------- local web dashboard ----------------

UI_PAGE = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FIM Dashboard</title><style>__CSS__
.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px}
.tbtn{border:1px solid var(--line);background:var(--card);border-radius:10px;padding:10px 18px;
font-weight:700;cursor:pointer;color:var(--ink);font-size:.95rem}
.tbtn.primary{background:var(--accent);color:#fff;border-color:var(--accent)}
.tbtn.danger{background:#fff;color:#b42318;border-color:#fecdca}
.live{display:inline-flex;align-items:center;gap:6px;color:var(--muted);font-size:.85rem}
.dot{width:9px;height:9px;border-radius:50%;background:#12b76a;display:inline-block}
</style></head><body><div class="wrap">
<div class="toolbar">
<button class="tbtn primary" id="checkbtn"></button>
<button class="tbtn danger" id="rebasebtn"></button>
<button class="tbtn" id="dlbtn"></button>
<button class="tbtn" id="folderbtn"></button>
<span class="live"><span class="dot"></span><span id="livetxt"></span></span>
</div>
<div id="app"></div>
</div>
<script>
const B={check:{ar:'افحص الآن',en:'Check now'},rebase:{ar:'قبول الحالة الحالية كخط أساس جديد',
en:'Accept current state as new baseline'},dl:{ar:'تحميل التقرير',en:'Download report'},
live:{ar:'مباشر — تحديث تلقائي كل ٥ ثوانٍ',en:'live - auto refresh every 5s'},
working:{ar:'جاري الفحص...',en:'Checking...'},confirm:{ar:'متأكد؟ سيتم اعتبار الوضع الحالي هو الأصل السليم.',
en:'Sure? The current state becomes the trusted baseline.'}};
function applyBar(){document.getElementById('checkbtn').textContent=B.check[LANG];
document.getElementById('rebasebtn').textContent=B.rebase[LANG];
document.getElementById('dlbtn').textContent=B.dl[LANG];
document.getElementById('livetxt').textContent=B.live[LANG];document.getElementById('folderbtn').textContent=P.chg[LANG];}
const P={pick:{ar:'اختر المجلد اللي عايز تراقبه',en:'Choose the folder you want to protect'},
use:{ar:'راقب المجلد ده',en:'Watch this folder'},up:{ar:'⬆ فوق',en:'⬆ Up'},home:{ar:'🏠 الرئيسية',en:'🏠 Home'},
hint:{ar:'اضغط على أي مجلد لفتحه، ولما توصل للمجلد المطلوب اضغط «راقب المجلد ده». الأداة بتقرأ الملفات بس ومش بتغيّر فيها حاجة.',
en:'Click a folder to open it. When you reach the one you want, press "Watch this folder". The tool only reads files and never changes them.'},
nobase:{ar:'المجلد ده لسه مفيهوش بصمات. اضغط الزرار عشان نسجّل الحالة السليمة الحالية لكل الملفات.',
en:'This folder has no fingerprints yet. Press the button to record the current clean state of every file.'},
mk:{ar:'سجّل الحالة السليمة (بصمة لكل ملف)',en:'Record clean state (fingerprint every file)'},
chg:{ar:'غيّر المجلد',en:'Change folder'},wait:{ar:'جاري التسجيل...',en:'Working...'}};
function toggleLang(){LANG=LANG==='ar'?'en':'ar';refresh();}
function bar(show){document.querySelector('.toolbar').style.display=show?'':'none';}
async function browse(path){const r=await fetch('/api/browse'+(path?'?path='+encodeURIComponent(path):''));
const d=await r.json();window.CUR=d.path;
let h='<div class="card"><h2 style="margin:0 0 8px">📁 '+P.pick[LANG]+'</h2><p>'+P.hint[LANG]+'</p>'+
'<div class="path" dir="ltr" style="font-family:Consolas,monospace;margin:10px 0;font-weight:700">'+esc(d.path)+'</div>'+
'<div class="toolbar"><button class="tbtn primary" id="usebtn">'+P.use[LANG]+'</button>'+
(d.parent?'<button class="tbtn" data-p="'+esc(d.parent)+'">'+P.up[LANG]+'</button>':'')+
d.roots.map(x=>'<button class="tbtn" data-p="'+esc(x)+'">'+esc(x)+'</button>').join('')+
'<button class="tbtn" id="homebtn">'+P.home[LANG]+'</button>'+
'<button class="langbtn" id="plang">'+(LANG==='ar'?'English':'العربية')+'</button></div>'+
'<div style="max-height:380px;overflow:auto;border:1px solid var(--line);border-radius:10px">'+
d.dirs.map(x=>'<div class="dirrow" style="padding:10px 14px;cursor:pointer;border-bottom:1px solid var(--line)" dir="ltr" data-p="'+esc(x.p)+'">📁 '+esc(x.n)+'</div>').join('')+
(d.dirs.length?'':'<div style="padding:14px;color:var(--muted)">—</div>')+'</div></div>';
document.documentElement.lang=LANG;document.documentElement.dir=LANG==='ar'?'rtl':'ltr';
document.getElementById('app').innerHTML=h;
document.querySelectorAll('[data-p]').forEach(e=>e.onclick=()=>browse(e.getAttribute('data-p')));
document.getElementById('homebtn').onclick=()=>browse('');
document.getElementById('plang').onclick=()=>{LANG=LANG==='ar'?'en':'ar';browse(window.CUR);};
document.getElementById('usebtn').onclick=async()=>{await fetch('/api/select',{method:'POST',
body:JSON.stringify({path:window.CUR})});refresh();};}
async function refresh(){const r=await fetch('/api/state');window.FIM_DATA=await r.json();
const d=window.FIM_DATA;
if(d.no_folder){bar(false);if(!document.querySelector('.dirrow')&&!window.BROWSING){window.BROWSING=1;await browse(d.home);window.BROWSING=0;}return;}
bar(true);
if(d.no_baseline){document.getElementById('app').innerHTML='<div class="card"><p><b>📁 '+esc(d.root)+'</b></p><p>'+P.nobase[LANG]+
'</p><div class="toolbar"><button class="tbtn primary" id="mkbtn">'+P.mk[LANG]+'</button><button class="tbtn" id="chgbtn">'+P.chg[LANG]+
'</button><button class="langbtn" onclick="toggleLang()">'+(LANG==='ar'?'English':'العربية')+'</button></div></div>';
document.getElementById('mkbtn').onclick=async()=>{const b=document.getElementById('mkbtn');b.textContent=P.wait[LANG];b.disabled=true;
await fetch('/api/init',{method:'POST'});refresh();};
document.getElementById('chgbtn').onclick=async()=>{await fetch('/api/unselect',{method:'POST'});refresh();};return;}
render();}
document.getElementById('checkbtn').onclick=async()=>{const b=document.getElementById('checkbtn');
b.textContent=B.working[LANG];b.disabled=true;await fetch('/api/check',{method:'POST'});
await refresh();b.disabled=false;applyBar();};
document.getElementById('rebasebtn').onclick=async()=>{if(!confirm(B.confirm[LANG]))return;
await fetch('/api/rebaseline',{method:'POST'});await refresh();};
document.getElementById('dlbtn').onclick=()=>{window.location='/report.html';};
document.getElementById('folderbtn').onclick=async()=>{await fetch('/api/unselect',{method:'POST'});refresh();};
applyBar();refresh();setInterval(refresh,5000);
</script></body></html>"""


def serve(root=None, host="127.0.0.1", port=8001):
    R = {"root": root}
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    report_js = REPORT_JS.rstrip()
    if report_js.endswith("render();"):
        report_js = report_js[:-len("render();")]
    page_html = UI_PAGE.replace("__CSS__", REPORT_CSS)
    page_html = page_html.replace("<script>\nconst B=",
                                  "<script>" + report_js + "\nconst B=", 1)
    page = page_html.encode("utf-8")

    def state_json():
        if not R["root"]:
            return {"no_folder": True, "home": os.path.expanduser("~")}
        baseline, tampered = load_baseline(R["root"])
        events = read_history(R["root"])
        dirty = False
        if events:
            last = events[-1]
            dirty = bool(last.get("added") or last.get("modified") or last.get("deleted")
                         or last.get("perm"))
        return {"root": R["root"],
                "file_count": (baseline or {}).get("file_count", 0),
                "baseline_date": (baseline or {}).get("created_at"),
                "baseline_tampered": tampered,
                "last_check": events[-1]["ts"] if events else None,
                "events": events, "dirty": dirty,
                "no_baseline": baseline is None}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8"):
            data = body if isinstance(body, bytes) else body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = __import__("urllib.parse", fromlist=["urlparse"]).urlparse(self.path)
            if u.path == "/":
                self._send(200, page)
            elif u.path == "/api/browse":
                q = __import__("urllib.parse", fromlist=["parse_qs"]).parse_qs(u.query)
                d = os.path.abspath((q.get("path") or [os.path.expanduser("~")])[0])
                if not os.path.isdir(d):
                    d = os.path.expanduser("~")
                dirs = []
                try:
                    for name in sorted(os.listdir(d), key=str.lower):
                        if name.startswith("."):
                            continue
                        if os.path.isdir(os.path.join(d, name)):
                            dirs.append({"n": name, "p": os.path.join(d, name)})
                except OSError:
                    pass
                parent = os.path.dirname(d)
                roots = []
                if os.name == "nt":
                    import string
                    roots = [c + ":\\" for c in string.ascii_uppercase if os.path.isdir(c + ":\\")]
                self._send(200, __import__("json").dumps(
                    {"path": d, "parent": parent if parent != d else "", "dirs": dirs[:500],
                     "roots": roots}, ensure_ascii=False), "application/json")
            elif u.path == "/api/state":
                self._send(200, __import__("json").dumps(state_json(), ensure_ascii=False),
                           "application/json")
            elif u.path == "/report.html" and R["root"]:
                self._send(200, build_report(R["root"]))
            else:
                self._send(404, "not found", "text/plain; charset=utf-8")

        def do_POST(self):
            u = __import__("urllib.parse", fromlist=["urlparse"]).urlparse(self.path)
            if u.path == "/api/select":
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    pth = os.path.abspath(str(__import__("json").loads(self.rfile.read(n) or b"{}").get("path", "")))
                except Exception:
                    pth = ""
                if not pth or not os.path.isdir(pth):
                    self._send(400, '{"ok": false}', "application/json")
                    return
                R["root"] = pth
                self._send(200, '{"ok": true}', "application/json")
            elif u.path == "/api/unselect":
                R["root"] = None
                self._send(200, '{"ok": true}', "application/json")
            elif not R["root"] and u.path.startswith("/api/"):
                self._send(400, '{"ok": false}', "application/json")
            elif u.path == "/api/init":
                files, warns = snapshot(R["root"])
                save_baseline(R["root"], files)
                self._send(200, '{"ok": true}', "application/json")
            elif u.path == "/api/check":
                out = do_check(R["root"])
                self._send(200, __import__("json").dumps({"ok": out is not None}), "application/json")
            elif u.path == "/api/rebaseline":
                files, warns = snapshot(R["root"])
                save_baseline(R["root"], files)
                append_history(R["root"], {"ts": now_iso(), "added": [], "modified": [],
                                      "deleted": [], "rebaseline": True, "warnings": len(warns)})
                self._send(200, '{"ok": true}', "application/json")
            else:
                self._send(404, "not found", "text/plain; charset=utf-8")

    srv = ThreadingHTTPServer((host, port), H)
    url = "http://%s:%d/" % (host, srv.server_address[1])
    print("")
    print("  🔒 FIM - File Integrity Monitor v%s" % VERSION)
    print("  لوحة المراقبة تعمل على / dashboard at: %s" % url)
    print("  المجلد / folder: %s" % (R["root"] or "(اختره من الصفحة / choose in the page)"))
    print("  Ctrl+C للإيقاف / to stop")
    try:
        import webbrowser
        webbrowser.open(url)
    except Exception:
        pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n  تم الإيقاف / stopped.")


if __name__ == "__main__":
    sys.exit(main())
