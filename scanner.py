#!/usr/bin/env python3
"""Small Tkinter VirusTotal scanner for files, folders, and ZIP archives.

Requires the official VirusTotal vt-py client. API key is read from
virustotal_api_key.txt beside this script; reports are cached locally.
"""
from __future__ import annotations

import hashlib
import json
import queue
import threading
import time
import zipfile
from pathlib import Path, PurePosixPath
try:
    from tkinter import Tk, StringVar, filedialog, messagebox, ttk
    from tkinter.scrolledtext import ScrolledText
except ImportError:  # Keep hashing/ZIP helpers importable on headless systems.
    Tk = StringVar = filedialog = messagebox = ttk = ScrolledText = None

import vt

APP_DIR = Path(__file__).resolve().parent
API_KEY_FILE = APP_DIR / "virustotal_api_key.txt"
CACHE_DIR = APP_DIR / "cache" / "reports"
MAX_FILE_SIZE = 32 * 1024 * 1024  # VirusTotal's standard file-upload limit.
MAX_ZIP_FILES = 2_000
MAX_ZIP_UNPACKED = 500 * 1024 * 1024


def ensure_api_key_file() -> None:
    """Create an empty key file on first run; never overwrite an existing key."""
    API_KEY_FILE.touch(exist_ok=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def object_value(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def report_from_vt(file_obj, sha256: str) -> dict:
    stats = object_value(file_obj, "last_analysis_stats", {}) or {}
    if hasattr(stats, "to_dict"):
        stats = stats.to_dict()
    stats = dict(stats) if isinstance(stats, dict) else {}
    return {
        "sha256": sha256,
        "name": object_value(file_obj, "meaningful_name", "") or "",
        "type": object_value(file_obj, "type_description", "") or "",
        "reputation": object_value(file_obj, "reputation", 0) or 0,
        "stats": stats,
        "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
        "status": "completed",
        "cached_at": int(time.time()),
    }


def cache_path(sha256: str) -> Path:
    return CACHE_DIR / f"{sha256}.json"


def load_cached_report(sha256: str):
    try:
        return json.loads(cache_path(sha256).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def save_report(report: dict) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    target = cache_path(report["sha256"])
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2), encoding="utf-8")
    temporary.replace(target)


def scan_with_virustotal(path: Path, client) -> dict:
    size = path.stat().st_size
    if size > MAX_FILE_SIZE:
        raise ValueError(f"Too large ({size / (1024 * 1024):.1f} MB). Max supported here is 32 MB.")
    sha256 = sha256_file(path)
    cached = load_cached_report(sha256)
    if cached and cached.get("status") == "completed":
        cached["cache_hit"] = True
        return cached

    try:
        file_obj = client.get_object(f"/files/{sha256}")
        report = report_from_vt(file_obj, sha256)
        report["cache_hit"] = False
        save_report(report)
        return report
    except vt.error.APIError as exc:
        # A hash miss is expected for a file VirusTotal has not seen before.
        if getattr(exc, "code", "") not in {"NotFoundError", "NotFound"}:
            raise

    # A previously submitted analysis may still be processing; avoid uploading it again.
    if cached and cached.get("status") == "submitted":
        cached["cache_hit"] = True
        return cached

    with path.open("rb") as file_stream:
        analysis = client.scan_file(file_stream)
    analysis_id = object_value(analysis, "id", "") or ""
    # Give VT a short window to finish, but do not hold up a whole batch forever.
    for _ in range(6):
        time.sleep(5)
        try:
            current = client.get_object(f"/analyses/{analysis_id}")
        except vt.error.APIError:
            continue
        if object_value(current, "status") == "completed":
            file_obj = client.get_object(f"/files/{sha256}")
            report = report_from_vt(file_obj, sha256)
            report["cache_hit"] = False
            save_report(report)
            return report

    report = {
        "sha256": sha256,
        "name": path.name,
        "status": "submitted",
        "analysis_id": analysis_id,
        "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
        "message": "Analysis submitted; open the VirusTotal link to see the finished result.",
        "cache_hit": False,
        "cached_at": int(time.time()),
    }
    save_report(report)
    return report


def safe_extract_zip(archive: Path, destination: Path) -> list[Path]:
    """Extract regular files only, rejecting traversal and oversized ZIP bombs."""
    extracted = []
    total_size = 0
    with zipfile.ZipFile(archive) as zf:
        entries = [item for item in zf.infolist() if not item.is_dir()]
        if len(entries) > MAX_ZIP_FILES:
            raise ValueError(f"ZIP has too many files (limit {MAX_ZIP_FILES}).")
        for item in entries:
            # Treat ZIP paths as POSIX regardless of the host operating system.
            member = PurePosixPath(item.filename.replace("\\", "/"))
            if member.is_absolute() or ".." in member.parts or not member.parts:
                continue
            # Do not extract symlinks or special file entries.
            if (item.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            total_size += item.file_size
            if total_size > MAX_ZIP_UNPACKED:
                raise ValueError("ZIP expands beyond the 500 MB safety limit.")
            output = destination.joinpath(*member.parts)
            output.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(item) as source, output.open("wb") as target:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    target.write(chunk)
            extracted.append(output)
    return extracted


def collect_files(paths: list[Path], work_dir: Path) -> list[Path]:
    results = []
    for path in paths:
        if path.is_dir():
            results.extend(p for p in path.rglob("*") if p.is_file())
        elif path.is_file() and zipfile.is_zipfile(path):
            results.extend(safe_extract_zip(path, work_dir / f"zip_{len(results)}"))
        elif path.is_file():
            results.append(path)
    # Avoid duplicate scans if files were selected both directly and by folder.
    unique = {}
    for path in results:
        try:
            unique[str(path.resolve())] = path
        except OSError:
            continue
    return list(unique.values())


class ScannerApp:
    def __init__(self, root: Tk):
        self.root = root
        self.root.title("Sims 4 Mods — VirusTotal scanner")
        self.root.geometry("760x560")
        self.root.minsize(620, 420)
        self.selected = []
        self.events = queue.Queue()
        self.busy = False

        frame = ttk.Frame(root, padding=14)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="VirusTotal file scanner", font=("TkDefaultFont", 16, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Choose files, a folder, or ZIP archives. Reports are cached by SHA-256.").pack(anchor="w", pady=(3, 12))

        key_row = ttk.Frame(frame)
        key_row.pack(fill="x", pady=(0, 10))
        ttk.Label(key_row, text=f"API key file: {API_KEY_FILE.name}").pack(side="left")
        ttk.Button(key_row, text="Open key file", command=self.open_key_file).pack(side="right")

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(0, 8))
        ttk.Button(buttons, text="Choose files…", command=self.choose_files).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="Choose folder…", command=self.choose_folder).pack(side="left", padx=6)
        ttk.Button(buttons, text="Choose ZIP…", command=self.choose_zip).pack(side="left", padx=6)
        self.scan_button = ttk.Button(buttons, text="Scan with VirusTotal", command=self.start_scan)
        self.scan_button.pack(side="right")

        self.selection_text = StringVar(value="No files or folders selected")
        ttk.Label(frame, textvariable=self.selection_text, wraplength=710).pack(anchor="w", pady=(0, 8))
        self.log = ScrolledText(frame, height=20, wrap="word", state="disabled")
        self.log.pack(fill="both", expand=True)
        ttk.Label(frame, text="Warning: selected file contents are uploaded to VirusTotal for analysis.").pack(anchor="w", pady=(9, 0))
        self.root.after(150, self.process_events)

    def open_key_file(self):
        ensure_api_key_file()
        try:
            import os
            import subprocess
            import sys
            if sys.platform.startswith("win"):
                os.startfile(str(API_KEY_FILE))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(API_KEY_FILE)])
            else:
                subprocess.Popen(["xdg-open", str(API_KEY_FILE)])
        except Exception as exc:
            messagebox.showinfo("API key", f"Put your VirusTotal API key in this file:\n{API_KEY_FILE}\n\n{exc}")

    def add_paths(self, paths):
        self.selected.extend(Path(path) for path in paths if path)
        self.selection_text.set(f"Selected: {len(self.selected)} item(s) — " + ", ".join(p.name for p in self.selected[-5:]))

    def choose_files(self):
        paths = filedialog.askopenfilenames(title="Choose files to scan", filetypes=[("All files", "*.*")])
        self.add_paths(paths)

    def choose_folder(self):
        path = filedialog.askdirectory(title="Choose a folder (including a Google Drive/Dropbox synced folder)")
        if path:
            self.add_paths([path])

    def choose_zip(self):
        paths = filedialog.askopenfilenames(title="Choose ZIP archive(s)", filetypes=[("ZIP archives", "*.zip"), ("All files", "*.*")])
        self.add_paths(paths)

    def log_line(self, text):
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def start_scan(self):
        if self.busy:
            return
        if not self.selected:
            messagebox.showwarning("Nothing selected", "Choose one or more files, a folder, or ZIP archive first.")
            return
        ensure_api_key_file()
        api_key = API_KEY_FILE.read_text(encoding="utf-8").strip()
        if not api_key:
            messagebox.showwarning("API key needed", f"Paste your VirusTotal API key into:\n{API_KEY_FILE}")
            self.open_key_file()
            return
        selected, self.selected = self.selected, []
        self.selection_text.set("Scanning…")
        self.busy = True
        self.scan_button.configure(state="disabled")
        threading.Thread(target=self.scan_worker, args=(selected, api_key), daemon=True).start()

    def scan_worker(self, selected, api_key):
        try:
            with __import__("tempfile").TemporaryDirectory(prefix="vt_scan_") as temp:
                work_dir = Path(temp)
                files = collect_files(selected, work_dir)
                self.events.put(("log", f"Found {len(files)} file(s)."))
                if not files:
                    self.events.put(("log", "No regular files found."))
                with vt.Client(api_key) as client:
                    for index, path in enumerate(files, 1):
                        self.events.put(("log", f"[{index}/{len(files)}] {path.name} — checking…"))
                        try:
                            report = scan_with_virustotal(path, client)
                            if report.get("status") == "completed":
                                stats = report.get("stats", {})
                                summary = f"malicious: {stats.get('malicious', 0)}, suspicious: {stats.get('suspicious', 0)}, clean: {stats.get('undetected', 0)}"
                                marker = "cached" if report.get("cache_hit") else "VT"
                                self.events.put(("log", f"  {marker}: {summary} | {report['permalink']}"))
                            else:
                                self.events.put(("log", f"  submitted | {report['permalink']}"))
                        except Exception as exc:
                            self.events.put(("log", f"  ERROR: {exc}"))
            self.events.put(("done", None))
        except Exception as exc:
            self.events.put(("fatal", str(exc)))

    def process_events(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == "log":
                    self.log_line(value)
                elif kind == "fatal":
                    self.log_line(f"ERROR: {value}")
                    messagebox.showerror("Scanner error", value)
                    self.busy = False
                    self.scan_button.configure(state="normal")
                    self.selection_text.set(f"Selected: {len(self.selected)} item(s)")
                elif kind == "done":
                    self.busy = False
                    self.scan_button.configure(state="normal")
                    self.selection_text.set(f"Selected: {len(self.selected)} item(s)")
                    self.log_line("Finished. Cached results are in cache/reports/.")
        except queue.Empty:
            pass
        self.root.after(150, self.process_events)


def main():
    if Tk is None:
        raise SystemExit("Tkinter is not installed. Install Python with Tk support to run the desktop GUI.")
    ensure_api_key_file()
    root = Tk()
    try:
        ttk.Style(root).theme_use("clam")
    except Exception:
        pass
    ScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
