import os
from functools import wraps
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from config import Config
from database import init_db, get_db
from tools.hashing import generate_hashes, compare_hash
from tools.metadata import extract_metadata
from tools.password_checker import analyze_password
from tools.log_analyzer import analyze_log
from tools.steganography import detect_hidden_data
from tools.url_scanner import scan_url

# ─── App Setup ────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.config.from_object(Config)

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
init_db()


# ─── Helpers ──────────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def allowed_file(filename):
    return (
        '.' in filename and
        filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']
    )


def log_activity(user_id, tool, filename, summary):
    db = get_db()
    db.execute(
        'INSERT INTO activity_log (user_id, tool_used, filename, result_summary) VALUES (?,?,?,?)',
        (user_id, tool, filename or '', str(summary)[:300])
    )
    db.commit()
    db.close()


# ─── Auth Routes ──────────────────────────────────────────────────────────────

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm_password', '')

        if not username or not email or not password:
            flash('All fields are required.', 'danger')
        elif password != confirm:
            flash('Passwords do not match.', 'danger')
        elif len(password) < 6:
            flash('Password must be at least 6 characters.', 'danger')
        else:
            hashed = generate_password_hash(password)
            db = get_db()
            try:
                db.execute(
                    'INSERT INTO users (username, email, password_hash) VALUES (?,?,?)',
                    (username, email, hashed)
                )
                db.commit()
                flash('Account created successfully! Please log in.', 'success')
                return redirect(url_for('login'))
            except Exception:
                flash('Username or email already exists.', 'danger')
            finally:
                db.close()

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        db = get_db()
        user = db.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()
        db.close()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash(f'Welcome back, {username}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'danger')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('login'))


# ─── Dashboard ────────────────────────────────────────────────────────────────

@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    total = db.execute(
        'SELECT COUNT(*) as cnt FROM activity_log WHERE user_id=?',
        (session['user_id'],)
    ).fetchone()['cnt']

    recent = db.execute(
        'SELECT * FROM activity_log WHERE user_id=? ORDER BY timestamp DESC LIMIT 8',
        (session['user_id'],)
    ).fetchall()

    tool_counts = db.execute(
        'SELECT tool_used, COUNT(*) as cnt FROM activity_log WHERE user_id=? GROUP BY tool_used',
        (session['user_id'],)
    ).fetchall()
    db.close()

    return render_template('dashboard.html',
                           total=total,
                           recent=recent,
                           tool_counts=tool_counts)


# ─── Tool: Hash Generator ─────────────────────────────────────────────────────

@app.route('/tools/hash', methods=['GET', 'POST'])
@login_required
def hash_tool():
    result = None
    compare_result = None
    source = None

    if request.method == 'POST':
        action = request.form.get('action', 'generate')
        known_hash = request.form.get('known_hash', '').strip()

        # Get input data
        if 'file' in request.files and request.files['file'].filename:
            f = request.files['file']
            data = f.read()
            source = f'File: {secure_filename(f.filename)}'
        else:
            text = request.form.get('text_input', '')
            data = text.encode('utf-8')
            source = f'Text input ({len(text)} chars)'

        if action == 'compare' and known_hash:
            compare_result = compare_hash(data, known_hash)
            result = compare_result['hashes']
            log_activity(session['user_id'], 'File Integrity Checker', source,
                         f"Match: {compare_result['match']}")
        else:
            result = generate_hashes(data)
            log_activity(session['user_id'], 'Hash Generator', source,
                         f"SHA256: {result['SHA-256'][:16]}...")

    return render_template('tools/hash.html',
                           result=result,
                           compare_result=compare_result,
                           source=source)


# ─── Tool: Image Metadata Extractor ──────────────────────────────────────────

@app.route('/tools/metadata', methods=['GET', 'POST'])
@login_required
def metadata_tool():
    result = None
    filename = None

    if request.method == 'POST':
        if 'file' not in request.files or not request.files['file'].filename:
            flash('Please select an image file.', 'warning')
            return redirect(request.url)

        f = request.files['file']
        filename = secure_filename(f.filename)

        if not allowed_file(filename):
            flash('Invalid file type. Please upload an image (PNG, JPG, JPEG, GIF, BMP).', 'danger')
            return redirect(request.url)

        file_bytes = f.read()
        result = extract_metadata(file_bytes)
        log_activity(session['user_id'], 'Image Metadata Extractor', filename,
                     f"EXIF fields: {len(result.get('exif', {}))}, GPS: {result.get('gps') is not None}")

    return render_template('tools/metadata.html', result=result, filename=filename)


# ─── Tool: Password Strength Analyzer ────────────────────────────────────────

@app.route('/tools/password', methods=['GET', 'POST'])
@login_required
def password_tool():
    result = None
    if request.method == 'POST':
        pwd = request.form.get('password', '')
        if not pwd:
            flash('Please enter a password to analyze.', 'warning')
        else:
            result = analyze_password(pwd)
            log_activity(session['user_id'], 'Password Analyzer', None,
                         f"Strength: {result['strength']}, Score: {result['score']}/10")

    return render_template('tools/password.html', result=result)


# ─── Tool: Log Analyzer ───────────────────────────────────────────────────────

@app.route('/tools/logs', methods=['GET', 'POST'])
@login_required
def log_tool():
    result = None
    filename = None

    if request.method == 'POST':
        if 'file' not in request.files or not request.files['file'].filename:
            flash('Please upload a log file.', 'warning')
            return redirect(request.url)

        f = request.files['file']
        filename = secure_filename(f.filename)

        try:
            content = f.read().decode('utf-8', errors='replace')
            result = analyze_log(content)
            log_activity(session['user_id'], 'Log Analyzer', filename,
                         f"Lines: {result['total_lines']}, Failed: {result['failed_attempts']}, Risk: {result['risk_level']}")
        except Exception as e:
            flash(f'Error reading log file: {str(e)}', 'danger')

    return render_template('tools/logs.html', result=result, filename=filename)


# ─── Tool: Steganography Detector ────────────────────────────────────────────

@app.route('/tools/stego', methods=['GET', 'POST'])
@login_required
def stego_tool():
    result = None
    filename = None

    if request.method == 'POST':
        if 'file' not in request.files or not request.files['file'].filename:
            flash('Please upload an image file.', 'warning')
            return redirect(request.url)

        f = request.files['file']
        filename = secure_filename(f.filename)

        if not allowed_file(filename):
            flash('Please upload a valid image file.', 'danger')
            return redirect(request.url)

        file_bytes = f.read()
        result = detect_hidden_data(file_bytes)
        log_activity(session['user_id'], 'Steganography Detector', filename,
                     result.get('verdict', 'N/A'))

    return render_template('tools/stego.html', result=result, filename=filename)


# ─── Tool: URL Scanner ────────────────────────────────────────────────────────

@app.route('/tools/url', methods=['GET', 'POST'])
@login_required
def url_tool():
    result = None
    if request.method == 'POST':
        url = request.form.get('url', '').strip()
        if not url:
            flash('Please enter a URL to scan.', 'warning')
        else:
            result = scan_url(url)
            log_activity(session['user_id'], 'URL Scanner', None,
                         f"URL: {url[:50]}, Risk: {result['risk_level']}")

    return render_template('tools/url.html', result=result)


# ─── Run ──────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
