from flask import Flask, render_template, redirect, url_for, request, flash, send_from_directory
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import os
import uuid
from datetime import datetime

from bson.objectid import ObjectId
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = 'diploma-notes-secret-key-2024'
app.config['UPLOAD_FOLDER'] = 'static/notes'
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB max file size

app.config['MONGODB_URI'] = os.getenv('MONGODB_URI', 'mongodb://localhost:27017/')
app.config['MONGODB_DB'] = os.getenv('MONGODB_DB', 'diploma-notes')

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs('static/uploads', exist_ok=True)

mongo = MongoClient(app.config['MONGODB_URI'])
db = mongo[app.config['MONGODB_DB']]
users_col = db['users']
notes_col = db['notes']
purchases_col = db['purchases']

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Password reset tokens storage (token -> user_id)
reset_tokens = {}


class User(UserMixin):
    def __init__(self, doc: dict):
        self.doc = doc
        self.id = str(doc['_id'])
        self.name = doc.get('name')
        self.email = doc.get('email')
        self.phone = doc.get('phone')
        self.role = doc.get('role', 'student')


@login_manager.user_loader
def load_user(user_id):
    try:
        oid = ObjectId(user_id)
    except Exception:
        return None

    doc = users_col.find_one({'_id': oid})
    if not doc:
        return None
    return User(doc)


def _serialize_note(note_doc: dict):
    if not note_doc:
        return None
    note_doc = dict(note_doc)
    note_doc['id'] = str(note_doc['_id'])
    note_doc.pop('_id', None)

    # keep created_at as datetime for Jinja strftime
    return note_doc


def _serialize_user(user_doc: dict):
    if not user_doc:
        return None
    user_doc = dict(user_doc)
    user_doc['id'] = str(user_doc['_id'])
    user_doc.pop('_id', None)
    return user_doc


def _serialize_purchase(purchase_doc: dict):
    if not purchase_doc:
        return None

    purchase_doc = dict(purchase_doc)
    purchase_doc['id'] = str(purchase_doc['_id'])
    purchase_doc.pop('_id', None)

    # join to user + note for templates compatibility
    user_doc = users_col.find_one({'_id': ObjectId(purchase_doc['user_id'])})
    note_doc = notes_col.find_one({'_id': ObjectId(purchase_doc['note_id'])})

    purchase_doc['user'] = _serialize_user(user_doc)
    purchase_doc['note'] = _serialize_note(note_doc)

    # convert ids to string for any potential usage
    purchase_doc['user_id'] = str(purchase_doc['user_id'])
    purchase_doc['note_id'] = str(purchase_doc['note_id'])

    return purchase_doc


@app.route('/')
def index():
    branches = ['Computer Science', 'Civil', 'Mechanical', 'Electrical', 'Electronics']
    categories = ['Notes', 'Syllabus', 'PYQ']
    notes = []
    if current_user.is_authenticated:
        # only public view; show all notes
        cursor = notes_col.find({}).sort('created_at', -1)
        notes = [_serialize_note(d) for d in cursor]
    return render_template('index.html', branches=branches, categories=categories, notes=notes)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        phone = request.form.get('phone')
        password = request.form.get('password')

        if users_col.find_one({'email': email}):
            flash('Email already registered!', 'error')
            return redirect(url_for('register'))

        hashed_password = generate_password_hash(password, method='pbkdf2:sha256')

        users_col.insert_one({
            'name': name,
            'email': email,
            'phone': phone,
            'password': hashed_password,
            'role': 'student',
            'created_at': datetime.utcnow(),
        })

        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        user_doc = users_col.find_one({'email': email})
        if user_doc and check_password_hash(user_doc['password'], password):
            user = User(user_doc)
            login_user(user)
            if user.role == 'owner':
                return redirect(url_for('owner_dashboard'))
            return redirect(url_for('dashboard'))

        flash('Invalid email or password!', 'error')

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email')
        phone = request.form.get('phone')

        user_doc = users_col.find_one({'email': email, 'phone': phone})
        if not user_doc:
            flash('No account found with that email and phone number!', 'error')
            return render_template('forgot_password.html')

        token = str(uuid.uuid4())
        reset_tokens[token] = str(user_doc['_id'])

        flash(
            f'Password reset link: /reset-password/{token}. Share this link with the user (in production, this would be sent via email).',
            'success',
        )
        return redirect(url_for('login'))

    return render_template('forgot_password.html')


@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    user_id = reset_tokens.get(token)
    if not user_id:
        flash('Invalid or expired reset token!', 'error')
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if password != confirm_password:
            flash('Passwords do not match!', 'error')
            return render_template('reset_password.html', token=token)

        if len(password) < 6:
            flash('Password must be at least 6 characters!', 'error')
            return render_template('reset_password.html', token=token)

        try:
            oid = ObjectId(user_id)
        except Exception:
            flash('User not found!', 'error')
            return redirect(url_for('forgot_password'))

        hashed = generate_password_hash(password, method='pbkdf2:sha256')
        res = users_col.update_one({'_id': oid}, {'$set': {'password': hashed}})
        if res.matched_count == 0:
            flash('User not found!', 'error')
            return redirect(url_for('forgot_password'))

        reset_tokens.pop(token, None)
        flash('Password updated successfully! Please login with your new password.', 'success')
        return redirect(url_for('login'))

    return render_template('reset_password.html', token=token)


@app.route('/dashboard')
@login_required
def dashboard():
    if current_user.role == 'owner':
        return redirect(url_for('owner_dashboard'))

    user_oid = ObjectId(current_user.id)

    purchased_cursor = purchases_col.find({'user_id': user_oid, 'status': 'approved'}).sort('created_at', -1)
    pending_cursor = purchases_col.find({'user_id': user_oid, 'status': 'pending'}).sort('created_at', -1)

    purchased = [_serialize_purchase(d) for d in purchased_cursor]
    pending = [_serialize_purchase(d) for d in pending_cursor]

    return render_template('dashboard.html', purchased=purchased, pending=pending)


@app.route('/notes')
@login_required
def notes():
    branch = request.args.get('branch')
    category = request.args.get('category')

    query = {}
    if branch:
        query['branch'] = branch
    if category:
        query['category'] = category

    cursor = notes_col.find(query).sort('created_at', -1)
    all_notes = [_serialize_note(d) for d in cursor]

    branches = ['Computer Science', 'Civil', 'Mechanical', 'Electrical', 'Electronics']
    categories = ['Notes', 'Syllabus', 'PYQ']

    return render_template(
        'notes.html',
        notes=all_notes,
        branches=branches,
        categories=categories,
        selected_branch=branch,
        selected_category=category,
    )


@app.route('/note/<note_id>')
@login_required
def note_detail(note_id):
    try:
        note_oid = ObjectId(note_id)
    except Exception:
        flash('Invalid note!', 'error')
        return redirect(url_for('notes'))

    note_doc = notes_col.find_one({'_id': note_oid})
    if not note_doc:
        flash('Note not found!', 'error')
        return redirect(url_for('notes'))

    user_oid = ObjectId(current_user.id)

    purchased_doc = purchases_col.find_one({'user_id': user_oid, 'note_id': note_oid, 'status': 'approved'})
    pending_doc = purchases_col.find_one({'user_id': user_oid, 'note_id': note_oid, 'status': 'pending'})

    purchased = _serialize_purchase(purchased_doc) if purchased_doc else None
    pending = _serialize_purchase(pending_doc) if pending_doc else None

    return render_template('note_detail.html', note=_serialize_note(note_doc), purchased=purchased, pending=pending)


@app.route('/purchase/<note_id>', methods=['GET', 'POST'])
@login_required
def purchase(note_id):
    try:
        note_oid = ObjectId(note_id)
    except Exception:
        flash('Invalid note!', 'error')
        return redirect(url_for('notes'))

    note_doc = notes_col.find_one({'_id': note_oid})
    if not note_doc:
        flash('Note not found!', 'error')
        return redirect(url_for('notes'))

    user_oid = ObjectId(current_user.id)

    existing_purchase = purchases_col.find_one({'user_id': user_oid, 'note_id': note_oid})
    if existing_purchase:
        if existing_purchase.get('status') == 'approved':
            flash('You have already purchased this note!', 'info')
            return redirect(url_for('dashboard'))
        if existing_purchase.get('status') == 'pending':
            flash('Your payment is pending verification!', 'info')
            return redirect(url_for('dashboard'))

    if request.method == 'POST':
        if 'payment_proof' not in request.files:
            flash('Please upload payment proof!', 'error')
            return redirect(url_for('purchase', note_id=note_id))

        file = request.files['payment_proof']
        if file.filename == '':
            flash('Please select a file!', 'error')
            return redirect(url_for('purchase', note_id=note_id))

        filename = f"{current_user.id}_{note_id}_{datetime.now().strftime('%Y%m%d%H%M%S')}_{file.filename}"
        file.save(os.path.join('static/uploads', filename))

        purchases_col.insert_one({
            'user_id': user_oid,
            'note_id': note_oid,
            'payment_proof': filename,
            'status': 'pending',
            'created_at': datetime.utcnow(),
        })

        flash('Payment proof uploaded! Wait for verification.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('payment.html', note=_serialize_note(note_doc))


@app.route('/download/<note_id>')
@login_required
def download(note_id):
    try:
        note_oid = ObjectId(note_id)
    except Exception:
        flash('Invalid note!', 'error')
        return redirect(url_for('dashboard'))

    note_doc = notes_col.find_one({'_id': note_oid})
    if not note_doc:
        flash('Note not found!', 'error')
        return redirect(url_for('dashboard'))

    user_oid = ObjectId(current_user.id)
    purchase_doc = purchases_col.find_one({'user_id': user_oid, 'note_id': note_oid, 'status': 'approved'})

    if not purchase_doc:
        flash('Please purchase this note first!', 'error')
        return redirect(url_for('note_detail', note_id=note_id))

    file_path = note_doc.get('file_path')
    if not file_path:
        flash('File not available!', 'error')
        return redirect(url_for('dashboard'))

    return send_from_directory(app.config['UPLOAD_FOLDER'], file_path, as_attachment=True)


@app.route('/owner')
@login_required
def owner_dashboard():
    if current_user.role != 'owner':
        flash('Access denied!', 'error')
        return redirect(url_for('index'))

    total_sales = purchases_col.count_documents({'status': 'approved'})
    pending_cursor = purchases_col.find({'status': 'pending'}).sort('created_at', -1)
    pending = [_serialize_purchase(d) for d in pending_cursor]
    all_notes = [_serialize_note(d) for d in notes_col.find({}).sort('created_at', -1)]
    total_users = users_col.count_documents({'role': 'student'})

    return render_template(
        'owner/dashboard.html',
        sales=total_sales,
        pending=pending,
        notes=all_notes,
        users=total_users,
    )


@app.route('/owner/add-note', methods=['GET', 'POST'])
@login_required
def add_note():
    if current_user.role != 'owner':
        flash('Access denied!', 'error')
        return redirect(url_for('index'))

    if request.method == 'POST':
        title = request.form.get('title')
        branch = request.form.get('branch')
        category = request.form.get('category')
        description = request.form.get('description')

        file_path = None
        if 'file' in request.files:
            file = request.files['file']
            if file and file.filename != '':
                filename = f"{branch}_{category}_{file.filename}"
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                file_path = filename

        notes_col.insert_one({
            'title': title,
            'branch': branch,
            'category': category,
            'description': description,
            'file_path': file_path,
            'price': 19,
            'created_at': datetime.utcnow(),
        })

        flash('Note added successfully!', 'success')
        return redirect(url_for('owner_dashboard'))

    branches = ['Computer Science', 'Civil', 'Mechanical', 'Electrical', 'Electronics']
    categories = ['Notes', 'Syllabus', 'PYQ']
    return render_template('owner/add_note.html', branches=branches, categories=categories)


@app.route('/owner/verify-payments')
@login_required
def verify_payments():
    if current_user.role != 'owner':
        flash('Access denied!', 'error')
        return redirect(url_for('index'))

    pending_cursor = purchases_col.find({'status': 'pending'}).sort('created_at', -1)
    pending = [_serialize_purchase(d) for d in pending_cursor]
    return render_template('owner/verify.html', purchases=pending)


@app.route('/owner/approve/<purchase_id>')
@login_required
def approve_payment(purchase_id):
    if current_user.role != 'owner':
        flash('Access denied!', 'error')
        return redirect(url_for('index'))

    try:
        pid = ObjectId(purchase_id)
    except Exception:
        flash('Invalid purchase!', 'error')
        return redirect(url_for('verify_payments'))

    purchases_col.update_one({'_id': pid}, {'$set': {'status': 'approved'}})
    flash('Payment approved!', 'success')
    return redirect(url_for('verify_payments'))


@app.route('/owner/reject/<purchase_id>')
@login_required
def reject_payment(purchase_id):
    if current_user.role != 'owner':
        flash('Access denied!', 'error')
        return redirect(url_for('index'))

    try:
        pid = ObjectId(purchase_id)
    except Exception:
        flash('Invalid purchase!', 'error')
        return redirect(url_for('verify_payments'))

    purchases_col.update_one({'_id': pid}, {'$set': {'status': 'rejected'}})
    flash('Payment rejected!', 'success')
    return redirect(url_for('verify_payments'))


@app.route('/owner/delete-note/<note_id>')
@login_required
def delete_note(note_id):
    if current_user.role != 'owner':
        flash('Access denied!', 'error')
        return redirect(url_for('index'))

    try:
        nid = ObjectId(note_id)
    except Exception:
        flash('Invalid note!', 'error')
        return redirect(url_for('owner_dashboard'))

    note_doc = notes_col.find_one({'_id': nid})
    if note_doc and note_doc.get('file_path'):
        try:
            os.remove(os.path.join(app.config['UPLOAD_FOLDER'], note_doc['file_path']))
        except Exception:
            pass

    purchases_col.delete_many({'note_id': nid})
    notes_col.delete_one({'_id': nid})

    flash('Note deleted!', 'success')
    return redirect(url_for('owner_dashboard'))


@app.route('/owner/view-payment-proof/<filename>')
@login_required
def view_payment_proof(filename):
    if current_user.role != 'owner':
        flash('Access denied!', 'error')
        return redirect(url_for('index'))

    return send_from_directory('static/uploads', filename)


def ensure_owner():
    if users_col.find_one({'role': 'owner'}):
        return

    users_col.insert_one({
        'name': 'Owner',
        'email': 'owner@diplomanotes.com',
        'phone': '8294255694',
        'password': generate_password_hash('owner123', method='pbkdf2:sha256'),
        'role': 'owner',
        'created_at': datetime.utcnow(),
    })


ensure_owner()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)

