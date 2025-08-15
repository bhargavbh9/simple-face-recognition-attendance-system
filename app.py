from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
import os
from werkzeug.security import generate_password_hash, check_password_hash
import secrets
from encryption_utils import encrypt, decrypt
from datetime import datetime
from encryption_utils import encrypt  

# Initialize Flask app
app = Flask(__name__)

# Generate and set a secure secret key
app.secret_key = secrets.token_hex(24)

# Define SQLite DB path
DATABASE = 'db/database.db'

# Ensure db folder exists
os.makedirs('db', exist_ok=True)

# Helper function to parse date strings
def parse_date_string(date_str):
    """Convert date string to datetime object"""
    if not date_str:
        return None
    try:
        return datetime.strptime(date_str, '%Y-%m-%d %H:%M:%S')
    except ValueError:
        try:
            # Try alternative format in case of different format
            return datetime.strptime(date_str, '%Y-%m-%d %H:%M')
        except ValueError:
            return None

# Initialize DB if it doesn't exist
def init_db():
    with sqlite3.connect(DATABASE) as conn:
        # Create users table
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL
            )
        ''')
        # Create passwords table
        conn.execute('''
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                website_name TEXT,
                website_url TEXT,
                username TEXT,
                encrypted_password TEXT,
                category TEXT,
                notes TEXT,
                date_added TEXT DEFAULT CURRENT_TIMESTAMP,
                last_modified TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        ''')
        conn.commit()

# ---------------- INDEX PAGE ----------------
@app.route('/')
def index():
    # If user is already logged in, redirect to dashboard
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

# ---------------- REGISTER ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        hashed_pw = generate_password_hash(password)

        try:
            with sqlite3.connect(DATABASE) as conn:
                conn.execute("INSERT INTO users (email, password) VALUES (?, ?)", (email, hashed_pw))
                flash("Registration successful. Please login.", "success")
                return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Email already registered.", "danger")
    
    return render_template('register.html')

# ---------------- LOGIN ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        with sqlite3.connect(DATABASE) as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if user and check_password_hash(user[2], password):
                session['user_id'] = user[0]
                session['email'] = user[1]
                return redirect(url_for('dashboard'))
            else:
                flash("Invalid email or password.", "danger")

    return render_template('login.html')

# ---------------- DASHBOARD ----------------
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', email=session['email'])

# ---------------- GENERATE PASSWORD ----------------
@app.route('/generate')
def generate():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('generate.html', email=session['email'])

# ---------------- MANAGE PASSWORD ----------------
@app.route('/manage')
def manage_passwords():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    with sqlite3.connect(DATABASE) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM passwords WHERE user_id = ?", (session['user_id'],)).fetchall()

    # Decrypt passwords and parse dates before passing to template
    passwords = []
    for row in rows:
        passwords.append({
            'id': row['id'],
            'website_name': row['website_name'],
            'website_url': row['website_url'],
            'username': row['username'],
            'password': decrypt(row['encrypted_password']),
            'category': row['category'],
            'notes': row['notes'],
            'date_added': parse_date_string(row['date_added']),  # Convert to datetime
            'last_modified': parse_date_string(row['last_modified'])  # Convert to datetime
        })

    return render_template('manage.html', passwords=passwords)


@app.route('/add', methods=['GET', 'POST'])
def add_password():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        website_name = request.form['website_name']
        website_url = request.form['website_url']
        username = request.form['username']
        password = encrypt(request.form['password'])  # encrypt before storing
        category = request.form['category']
        notes = request.form['notes']
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        with sqlite3.connect(DATABASE) as conn:
            conn.execute('''
                INSERT INTO passwords (user_id, website_name, website_url, username, encrypted_password, category, notes, date_added, last_modified)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                session['user_id'], website_name, website_url, username, password,
                category, notes, now, now
            ))
        flash('Password saved successfully!', 'success')
        return redirect(url_for('manage_passwords'))

    return render_template('add_edit.html', action='Add', password_data={})

from encryption_utils import decrypt, encrypt  # Make sure both are defined

@app.route('/edit/<int:id>', methods=['GET', 'POST'])
def edit_password(id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    with sqlite3.connect(DATABASE) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM passwords WHERE id = ? AND user_id = ?", (id, session['user_id']))
        row = cursor.fetchone()

    if not row:
        flash("Password entry not found.", "danger")
        return redirect(url_for('manage_passwords'))

    # Prepare data
    password_data = {
        'website_name': row[2],
        'website_url': row[3],
        'username': row[4],
        'password': decrypt(row[5]),  # decrypt the password
        'category': row[6],
        'notes': row[7]
    }

    if request.method == 'POST':
        updated_pw = encrypt(request.form['password'])
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        with sqlite3.connect(DATABASE) as conn:
            conn.execute('''
                UPDATE passwords SET website_name = ?, website_url = ?, username = ?, encrypted_password = ?, category = ?, notes = ?, last_modified = ?
                WHERE id = ? AND user_id = ?
            ''', (
                request.form['website_name'], request.form['website_url'], request.form['username'],
                updated_pw, request.form['category'], request.form['notes'],
                now, id, session['user_id']
            ))
        flash("Password entry updated!", "success")
        return redirect(url_for('manage_passwords'))

    return render_template('add_edit.html', action='Edit', password_data=password_data)

@app.route('/delete/<int:id>')
def delete_password(id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    with sqlite3.connect(DATABASE) as conn:
        conn.execute("DELETE FROM passwords WHERE id = ? AND user_id = ?", (id, session['user_id']))
        conn.commit()

    flash("Password entry deleted successfully.", "info")
    return redirect(url_for('manage_passwords'))

# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for('index'))

# ---------------- MAIN ----------------
if __name__ == '__main__':
    init_db()
    app.run(debug=True)