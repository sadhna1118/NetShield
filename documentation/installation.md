# NetShield Installation Guide (Windows 11)

## Prerequisites

- **OS:** Windows 11
- **Python:** 3.10+ (Verified on Python 3.11.9)
- **Git:** Git for Windows
- **Nmap + Npcap (Recommended):** Required for full `-sn` host discovery and `-sV` service/version detection.

## 1. Install Nmap & Npcap on Windows 11

Run in PowerShell:

```powershell
winget install --id Insecure.Nmap -e
```

> During the setup wizard, keep **Npcap** checked so Windows allows packet-level network probing. Afterward, close and reopen PowerShell and verify:

```powershell
nmap --version
```

*(Note: If Nmap is not yet installed, NetShield automatically runs in **Pure-Python Safe TCP Fallback Mode** for authorized localhost/private TCP checks.)*

## 2. Clone & Setup Virtual Environment

```powershell
cd "C:\path\to\NetShield"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks `Activate.ps1`, run once for your current user:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

## 3. Run NetShield

### Development / Local Lab Mode
```powershell
.\.venv\Scripts\python.exe app.py
```

### Production WSGI Mode (Waitress)
```powershell
.\.venv\Scripts\python.exe serve.py
```

Open your browser to `http://127.0.0.1:5000`.

## 4. Run Automated Verification Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
