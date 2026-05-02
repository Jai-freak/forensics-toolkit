# 🛡️ Digital Forensics Mini Toolkit

A full-stack web application providing essential digital forensics tools for investigators and cybersecurity students.

## 🔧 Tools Included

| Tool | Description |
|------|-------------|
| 🔐 Hash Generator | MD5, SHA-1, SHA-256, SHA-512 for text or files |
| 📂 File Integrity Checker | Compare file hash against known hash to detect tampering |
| 🖼️ Image Metadata Extractor | EXIF data, camera info, GPS coordinates |
| 🔑 Password Analyzer | Strength score, entropy, complexity feedback |
| 📜 Log Analyzer | Failed logins, suspicious IPs, attack patterns |
| 🔍 Steganography Detector | LSB analysis to detect hidden data in images |
| 🌐 URL Scanner | Phishing detection, risk scoring, domain analysis |

## 🚀 Quick Setup (VS Code)

### Step 1 — Open in VS Code
```
File → Open Folder → Select the forensics-toolkit folder
```

### Step 2 — Open Terminal 

### Step 3 — Create Virtual Environment
```bash
python -m venv venv
```

### Step 4 — Activate It
```bash
# Windows
venv\Scripts\activate

# Mac / Linux
source venv/bin/activate
```

### Step 5 — Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 6 — Run the App
```bash
python app.py
```

### Step 7 — Open in Browser
```
http://localhost:5000
```

## 📁 Project Structure
```
forensics-toolkit/
├── app.py                  ← Main Flask application
├── config.py               ← Configuration settings
├── database.py             ← SQLite setup
├── requirements.txt        ← Python dependencies
│
├── tools/                  ← Core forensics logic
│   ├── hashing.py
│   ├── metadata.py
│   ├── password_checker.py
│   ├── log_analyzer.py
│   ├── steganography.py
│   └── url_scanner.py
│
├── templates/              ← HTML templates
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   └── tools/
│       ├── hash.html
│       ├── metadata.html
│       ├── password.html
│       ├── logs.html
│       ├── stego.html
│       └── url.html
│
├── static/
│   ├── css/style.css
│   └── js/main.js
│
└── uploads/               ← Temp uploaded files
```

## 🛠️ Tech Stack
- **Backend:** Python + Flask
- **Database:** SQLite (via built-in sqlite3)
- **Frontend:** HTML5 + CSS3 + Vanilla JavaScript
- **Libraries:** Pillow, exifread, Werkzeug

## 🔐 Default Behavior
- All tools require login
- Passwords are hashed with Werkzeug's PBKDF2
- Sessions are managed via Flask's signed cookies
- Activity log tracks every tool usage
