# Sims 4 Mods — VirusTotal scanner

A small desktop scanner in one Python script (`scanner.py`). It uses the official [VirusTotal `vt-py` client](https://github.com/VirusTotal/vt-py), scans files you choose, recursively scans folders, and safely unpacks ZIP files into a temporary directory before scanning their contents. It accepts any regular file type (including `.package`, `.ts4script`, PDF, PNG, JPG, and others).

## One-click setup and start

Python 3.10+ must already be installed on the computer. The launcher creates a project-local virtual environment, installs `vt-py` from `requirements.txt`, and starts the scanner. It does not install the Python interpreter itself. It reuses `.venv` and pip's download cache on later starts.

- **Windows:** double-click `Scripts/start_windows.bat`.
- **Linux:** run `Scripts/start_linux.sh` (if needed, first run `chmod +x Scripts/start_linux.sh`). On Debian/Ubuntu, if Python or Tkinter is missing, install system packages with `sudo apt install python3 python3-venv python3-tk`.

The local Python environment is created in `.venv/`: its interpreter is `.venv/Scripts/python.exe` on Windows and `.venv/bin/python` on Linux. Platform entry points are in `py/` (`scanner-windows.py` and `scanner-linux.py`); both launch the shared GUI in `scanner.py`. If your Python installation is not on PATH, set the `PYTHON` environment variable to its full executable path before starting the launcher.

On first run, the program creates `virustotal_api_key.txt` beside `scanner.py`. Paste your VirusTotal API key into that file and save it. Then choose **files**, a **folder**, or **ZIP** archive(s). ZIP files are extracted only to a temporary folder and deleted when scanning finishes.

At the end of a batch, the app displays counts for **Virus**, **Safe**, **Suspicious**, **Unknown**, and **Pending**, and saves a timestamped `scan-report-*.txt` summary. By default, summaries go to the local `reports/` folder. Use **Choose report folder…** to select a Google Drive/Dropbox desktop-synced `reports` folder if you want the summaries to sync to cloud storage. The app writes to the local synced folder; it does not sign in to Drive or Dropbox itself.

For manual setup instead, run `py -m pip install -r requirements.txt` and `py scanner.py` on Windows, or `python3 -m pip install -r requirements.txt` and `python3 scanner.py` on Linux.

## Google Drive and Dropbox

Choose the folder where the Google Drive or Dropbox desktop app syncs your files. The scanner reads the locally synced files; this script does not sign in to either cloud service or download cloud-only/online-only files. Make sure the files are available offline first.

## Cache, privacy, and limits

- Per-file results are cached in `cache/reports/` by SHA-256. Batch summaries go to `reports/` by default. The script does **not** keep copies of uploaded files. The API key, cache, report output, and report-folder setting are excluded from Git.
- A file is labeled **Safe** only when VirusTotal returns engine results with zero malicious and suspicious detections. Missing/empty engine stats are labeled **Unknown**, not safe. Older cache entries with missing stats are refreshed from VirusTotal when possible.
- VirusTotal receives the file contents when a new file is submitted. Do not scan private or sensitive files unless you are comfortable sharing them with VirusTotal under your account's terms.
- Standard file uploads are limited to 32 MB in this script. ZIP extraction is limited to 2,000 entries and 500 MB unpacked to reduce zip-bomb risk.
- VirusTotal API keys have account-specific quotas and rate limits. If a scan is submitted but not finished after about 30 seconds, the app prints a VirusTotal link; open it later for the result.

The script does not delete, modify, or quarantine the original files. Treat detections as a signal for review, not as a guarantee that a file is safe or malicious.
