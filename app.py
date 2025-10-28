import os, io, uuid, shutil
from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory, send_file, jsonify, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, login_required, logout_user, current_user, UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from datetime import datetime as dt, timedelta
import bcrypt
from crypto import encrypt_bytes, decrypt_bytes

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STORAGE_DIR = os.path.join(BASE_DIR, 'storage')
RECYCLE_DIR = os.path.join(STORAGE_DIR, 'recycle')
os.makedirs(STORAGE_DIR, exist_ok=True)
os.makedirs(RECYCLE_DIR, exist_ok=True)

app = Flask(__name__, template_folder='templates', static_folder='static')
app.config['SECRET_KEY'] = os.environ.get('DOCUVAULT_SECRET','change-this-secret')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'docuvault.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_PERMANENT'] = False
app.config['REMEMBER_COOKIE_DURATION'] = 0

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])
RETENTION_DAYS = int(os.environ.get('DOCUVAULT_RECYCLE_RETENTION_DAYS', '7'))

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=dt.utcnow)
    files = db.relationship('Document', backref='owner', lazy=True)
    def set_password(self, pw): self.password_hash = generate_password_hash(pw)
    def check_password(self, pw): return check_password_hash(self.password_hash, pw)

class Document(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(300), nullable=False)
    storage_name = db.Column(db.String(64), nullable=False, unique=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    uploaded_at = db.Column(db.DateTime, default=dt.utcnow)
    revoked = db.Column(db.Boolean, default=False)
    deleted = db.Column(db.Boolean, default=False)
    deleted_at = db.Column(db.DateTime, nullable=True)
    shares = db.relationship('Share', backref='document', lazy=True)

class Share(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(128), unique=True, nullable=False)
    document_id = db.Column(db.Integer, db.ForeignKey('document.id'), nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=dt.utcnow)
    revoked = db.Column(db.Boolean, default=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.cli.command('db_init')
def db_init():
    db.create_all(); print('Database initialized.')

# helper file operations
def secure_move_to_recycle(storage_name):
    enc_path = os.path.join(STORAGE_DIR, storage_name + '.enc')
    meta_path = os.path.join(STORAGE_DIR, storage_name + '.meta')
    plain_path = os.path.join(STORAGE_DIR, storage_name)
    for p in (enc_path, meta_path, plain_path):
        if os.path.exists(p):
            dest = os.path.join(RECYCLE_DIR, os.path.basename(p))
            shutil.move(p, dest)

def restore_from_recycle(storage_name):
    enc_name = storage_name + '.enc'
    meta_name = storage_name + '.meta'
    plain_name = storage_name
    for name in (enc_name, meta_name, plain_name):
        src = os.path.join(RECYCLE_DIR, name)
        if os.path.exists(src):
            shutil.move(src, os.path.join(STORAGE_DIR, name))

def permanently_remove(storage_name):
    enc = os.path.join(RECYCLE_DIR, storage_name + '.enc')
    meta = os.path.join(RECYCLE_DIR, storage_name + '.meta')
    plain = os.path.join(RECYCLE_DIR, storage_name)
    for p in (enc, meta, plain):
        try:
            if os.path.exists(p): os.remove(p)
        except Exception:
            pass

@app.route('/')
def index():
    if not current_user.is_authenticated:
        return render_template('landing.html')
    docs = Document.query.filter_by(owner_id=current_user.id, deleted=False).all()
    return render_template('dashboard.html', docs=docs)

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        email = request.form['email'].lower().strip(); pw = request.form['password']
        if User.query.filter_by(email=email).first(): flash('Email already registered','error'); return redirect(url_for('register'))
        u = User(email=email); u.set_password(pw); db.session.add(u); db.session.commit(); flash('Registered. Please login.','success'); return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].lower().strip(); pw = request.form['password']
        u = User.query.filter_by(email=email).first()
        if u and u.check_password(pw): login_user(u, remember=False); flash('Logged in','success'); return redirect(url_for('index'))
        flash('Invalid credentials','error')
    return render_template('login.html')

@app.route('/logout', methods=['GET','POST'])
@login_required
def logout():
    logout_user(); flash('Logged out','info'); return redirect(url_for('index'))

@app.route('/forgot', methods=['GET','POST'])
def forgot():
    if request.method == 'POST':
        email = request.form.get('email','').lower().strip(); user = User.query.filter_by(email=email).first()
        if not user: flash('If that email exists, a reset link will be shown below.','info'); return render_template('forgot.html', reset_link=None)
        token = serializer.dumps({'uid': user.id}); reset_url = url_for('reset_password', token=token, _external=True)
        flash('Reset link generated (demo): copy the link below to reset your password.','success'); return render_template('forgot.html', reset_link=reset_url)
    return render_template('forgot.html', reset_link=None)

@app.route('/reset/<token>', methods=['GET','POST'])
def reset_password(token):
    try: data = serializer.loads(token, max_age=3600)
    except SignatureExpired: flash('Reset link expired.','error'); return redirect(url_for('forgot'))
    except BadSignature: flash('Invalid reset link.','error'); return redirect(url_for('forgot'))
    user = User.query.get(data.get('uid'))
    if not user: flash('Invalid user.','error'); return redirect(url_for('forgot'))
    if request.method == 'POST': pw = request.form.get('password',''); user.set_password(pw); db.session.commit(); flash('Password reset. Please login.','success'); return redirect(url_for('login'))
    return render_template('reset.html', token=token)

@app.route('/upload', methods=['POST'])
@login_required
def upload():
    f = request.files.get('file')
    if not f: flash('No file uploaded','error'); return redirect(url_for('index'))
    filename = os.path.basename(f.filename); storage_name = uuid.uuid4().hex
    data = f.read()
    master_key = os.environ.get('DOCUVAULT_MASTER_KEY')
    if master_key:
        try:
            enc = encrypt_bytes(data, master_key)
            with open(os.path.join(STORAGE_DIR, storage_name + '.enc'), 'wb') as ef: ef.write(enc['ciphertext'])
            with open(os.path.join(STORAGE_DIR, storage_name + '.meta'), 'w', encoding='utf-8') as mf: mf.write(enc['wrapped_key'] + '\n' + enc['nonce'] + '\n')
        except Exception:
            with open(os.path.join(STORAGE_DIR, storage_name), 'wb') as pf: pf.write(data)
    else:
        with open(os.path.join(STORAGE_DIR, storage_name), 'wb') as pf: pf.write(data)
    doc = Document(filename=filename, storage_name=storage_name, owner_id=current_user.id)
    db.session.add(doc); db.session.commit(); flash('Uploaded','success'); return redirect(url_for('index'))

@app.route('/download/<int:doc_id>')
@login_required
def download(doc_id):
    doc = Document.query.get_or_404(doc_id)
    if doc.owner_id != current_user.id or doc.deleted: abort(403)
    enc = os.path.join(STORAGE_DIR, doc.storage_name + '.enc')
    meta = os.path.join(STORAGE_DIR, doc.storage_name + '.meta')
    if os.path.exists(enc) and os.path.exists(meta):
        with open(enc, 'rb') as ef, open(meta, 'r', encoding='utf-8') as mf:
            ciphertext = ef.read(); wrapped_key = mf.readline().strip(); nonce = mf.readline().strip()
        master_key = os.environ.get('DOCUVAULT_MASTER_KEY')
        if not master_key: abort(500)
        try: plaintext = decrypt_bytes(ciphertext, nonce, wrapped_key, master_key)
        except Exception: abort(500)
        return send_file(io.BytesIO(plaintext), as_attachment=True, download_name=doc.filename)
    return send_from_directory(STORAGE_DIR, doc.storage_name, as_attachment=True, download_name=doc.filename)

@app.route('/generate_share/<int:doc_id>', methods=['POST'])
@login_required
def generate_share(doc_id):
    doc = Document.query.get_or_404(doc_id)
    if doc.owner_id != current_user.id or doc.deleted: abort(403)
    password = request.form.get('password','').encode('utf-8')
    expires_seconds = int(request.form.get('expires', 3600))
    token = uuid.uuid4().hex
    pw_hash = bcrypt.hashpw(password, bcrypt.gensalt()).decode()
    expires_at = None
    if expires_seconds > 0: expires_at = dt.utcnow() + timedelta(seconds=expires_seconds)
    share = Share(token=token, document_id=doc.id, password_hash=pw_hash, expires_at=expires_at)
    db.session.add(share); db.session.commit()
    share_url = url_for('shared_view', token=token, _external=True)
    return jsonify({'ok': True, 'share_url': share_url})

@app.route('/shared/<token>')
def shared_view(token):
    share = Share.query.filter_by(token=token).first_or_404()
    if share.revoked: return render_template('shared_error.html', message='This share has been revoked.')
    if share.expires_at and dt.utcnow() > share.expires_at: return render_template('shared_error.html', message='This share has expired.')
    doc = Document.query.get(share.document_id)
    if not doc or doc.deleted: return render_template('shared_error.html', message='Document not available.')
    return render_template('shared_password.html', token=token)

@app.route('/shared/<token>/verify', methods=['POST'])
def shared_verify(token):
    share = Share.query.filter_by(token=token).first_or_404()
    if share.revoked: return jsonify({'ok': False, 'error': 'revoked'}), 403
    if share.expires_at and dt.utcnow() > share.expires_at: return jsonify({'ok': False, 'error': 'expired'}), 403
    password = request.form.get('password','').encode('utf-8')
    if not bcrypt.checkpw(password, share.password_hash.encode()): return jsonify({'ok': False, 'error': 'invalid_password'}), 401
    payload = {'doc_id': share.document_id, 'share_id': share.id}
    signed = serializer.dumps(payload)
    return jsonify({'ok': True, 'download_token': signed})

@app.route('/shared_download/<token>')
def shared_download(token):
    try: data = serializer.loads(token, max_age=7*24*3600)
    except SignatureExpired: return render_template('shared_error.html', message='This link has expired.')
    except BadSignature: return render_template('shared_error.html', message='Invalid link.')
    doc = Document.query.get(data.get('doc_id'))
    share = Share.query.get(data.get('share_id'))
    if not doc or not share or share.revoked or doc.deleted: return render_template('shared_error.html', message='Access denied.')
    enc = os.path.join(STORAGE_DIR, doc.storage_name + '.enc')
    meta = os.path.join(STORAGE_DIR, doc.storage_name + '.meta')
    if os.path.exists(enc) and os.path.exists(meta):
        with open(enc, 'rb') as ef, open(meta, 'r', encoding='utf-8') as mf:
            ciphertext = ef.read(); wrapped_key = mf.readline().strip(); nonce = mf.readline().strip()
        master_key = os.environ.get('DOCUVAULT_MASTER_KEY')
        if not master_key: return render_template('shared_error.html', message='Server missing master key.')
        try: plaintext = decrypt_bytes(ciphertext, nonce, wrapped_key, master_key)
        except Exception: return render_template('shared_error.html', message='Unable to decrypt file.')
        return send_file(io.BytesIO(plaintext), as_attachment=True, download_name=doc.filename)
    return send_from_directory(STORAGE_DIR, doc.storage_name, as_attachment=True, download_name=doc.filename)

@app.route('/delete/<int:doc_id>', methods=['POST'])
@login_required
def delete(doc_id):
    doc = Document.query.get_or_404(doc_id)
    if doc.owner_id != current_user.id or doc.deleted: abort(403)
    for s in doc.shares: s.revoked = True
    doc.deleted = True; doc.deleted_at = dt.utcnow(); db.session.commit(); secure_move_to_recycle(doc.storage_name)
    flash('Document moved to Recycle Bin','info'); return redirect(url_for('index'))

@app.route('/recycle_bin')
@login_required
def recycle_bin():
    docs = Document.query.filter_by(owner_id=current_user.id, deleted=True).all()
    return render_template('recycle.html', docs=docs, retention_days=RETENTION_DAYS)

@app.route('/recycle/restore/<int:doc_id>', methods=['POST'])
@login_required
def recycle_restore(doc_id):
    doc = Document.query.get_or_404(doc_id)
    if doc.owner_id != current_user.id or not doc.deleted: abort(403)
    if doc.deleted_at and dt.utcnow() - doc.deleted_at > timedelta(days=RETENTION_DAYS):
        permanently_remove(doc.storage_name); db.session.delete(doc); db.session.commit(); flash('Retention expired; permanently removed','error'); return redirect(url_for('recycle_bin'))
    restore_from_recycle(doc.storage_name); doc.deleted = False; doc.deleted_at = None; db.session.commit(); flash('Document restored','success'); return redirect(url_for('recycle_bin'))

@app.route('/recycle/permanent_delete/<int:doc_id>', methods=['POST'])
@login_required
def recycle_permanent_delete(doc_id):
    doc = Document.query.get_or_404(doc_id)
    if doc.owner_id != current_user.id or not doc.deleted: abort(403)
    permanently_remove(doc.storage_name)
    for s in doc.shares: db.session.delete(s)
    db.session.delete(doc); db.session.commit()
    flash('Document permanently deleted','info'); return redirect(url_for('recycle_bin'))

@app.cli.command('purge_recycle')
def purge_recycle():
    cutoff = dt.utcnow() - timedelta(days=RETENTION_DAYS)
    old = Document.query.filter(Document.deleted==True, Document.deleted_at < cutoff).all()
    for d in old:
        permanently_remove(d.storage_name)
        for s in d.shares: db.session.delete(s)
        db.session.delete(d)
    db.session.commit(); print('Purge completed.')

if __name__ == '__main__':
    app.run(debug=True)
