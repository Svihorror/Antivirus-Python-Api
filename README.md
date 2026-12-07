# Sims 4 Mods — VirusTotal scanner

A small desktop scanner in one Python script (`scanner.py`). It uses the official [VirusTotal `vt-py` client](https://github.com/VirusTotal/vt-py), scans files you choose, recursively scans folders, and safely unpacks ZIP files into a temporary directory before scanning their contents. It accepts any regular file type (including `.package`, `.ts4script`, PDF, PNG, JPG, and others).

## Start (Windows)

1. Install Python 3.10+ and make sure **Tkinter** is installed (it is included with most standard Windows Python installers).
2. Open a terminal in this project folder and run:

   ```powershell
   py -m pip install -r requirements.txt
   py scanner.py
   ```

3. On first run, the program creates `virustotal_api_key.txt` beside `scanner.py`. Paste your VirusTotal API key into that file, save it, and click **Scan with VirusTotal**. Use **Open key file** in the app if you need to open it again.
4. Choose **files**, a **folder**, or **ZIP** archive(s). ZIP files are extracted only to a temporary folder and deleted when scanning finishes.

On Linux/macOS, use `python3 -m pip install -r requirements.txt` and `python3 scanner.py`.

## Google Drive and Dropbox

Choose the folder where the Google Drive or Dropbox desktop app syncs your files. The scanner reads the locally synced files; this script does not sign in to either cloud service or download cloud-only/online-only files. Make sure the files are available offline first.

## Cache, privacy, and limits

- Results are cached in `cache/reports/` by SHA-256 so a completed report can be reused. The script does **not** keep copies of uploaded files. The API key and cache are excluded from Git.
- VirusTotal receives the file contents when a new file is submitted. Do not scan private or sensitive files unless you are comfortable sharing them with VirusTotal under your account's terms.
- Standard file uploads are limited to 32 MB in this script. ZIP extraction is limited to 2,000 entries and 500 MB unpacked to reduce zip-bomb risk.
- VirusTotal API keys have account-specific quotas and rate limits. If a scan is submitted but not finished after about 30 seconds, the app prints a VirusTotal link; open it later for the result.

The script does not delete, modify, or quarantine the original files. Treat detections as a signal for review, not as a guarantee that a file is safe or malicious.
