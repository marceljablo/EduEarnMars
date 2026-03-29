# app.py - Flask Backend with Supabase
import os
import re
from flask import Flask, request, jsonify, session, render_template
from flask_cors import CORS
from supabase import create_client, Client
from datetime import datetime, timedelta
import uuid
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'eduearn-super-secret-key-2024')
CORS(app, supports_credentials=True, origins=['http://localhost:5000', 'http://127.0.0.1:5000'])

# Supabase Configuration
SUPABASE_URL = os.environ.get('SUPABASE_URL', 'https://fukhhiezcocyocpyupcy.supabase.co')
SUPABASE_KEY = os.environ.get('SUPABASE_KEY', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImZ1a2hoaWV6Y29jeW9jcHl1cGN5Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzQ3NzAyMzQsImV4cCI6MjA5MDM0NjIzNH0.sLrePx8kDZTxCeNFyM8XUsAeg-2-aTga8jwmKo3kNZU')
supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

# ============ Helper Functions ============
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Unauthorized'}), 401
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session or not session.get('is_admin', False):
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated_function

def get_current_user():
    if 'user_id' not in session:
        return None
    result = supabase.table('users').select('*').eq('id', session['user_id']).execute()
    if result.data:
        return result.data[0]
    return None

def get_current_month_key():
    now = datetime.now()
    return f"{now.year}-{now.month}"

def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_password(password):
    """Validate password strength"""
    if len(password) < 8:
        return False, 'Password must be at least 8 characters long'
    if not re.search(r'[A-Z]', password):
        return False, 'Password must contain at least one uppercase letter'
    if not re.search(r'[a-z]', password):
        return False, 'Password must contain at least one lowercase letter'
    if not re.search(r'[0-9]', password):
        return False, 'Password must contain at least one digit'
    return True, 'Valid'

# ============ Auth Routes ============
@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    fullname = data.get('fullname', '').strip()
    email = data.get('email', '').strip()
    referral_code = data.get('referral_code', '').strip()
    
    # Validate all fields
    if not username or not password or not fullname or not email:
        return jsonify({'error': 'All fields required'}), 400
    
    # Validate username (alphanumeric + underscore, 3-20 chars)
    if not re.match(r'^[a-zA-Z0-9_]{3,20}$', username):
        return jsonify({'error': 'Username must be 3-20 characters (alphanumeric and underscore only)'}), 400
    
    # Validate email format
    if not validate_email(email):
        return jsonify({'error': 'Invalid email format'}), 400
    
    # Validate password strength
    is_valid, msg = validate_password(password)
    if not is_valid:
        return jsonify({'error': msg}), 400
    
    # Check existing user by username
    existing_user = supabase.table('users').select('*').eq('username', username).execute()
    if existing_user.data:
        return jsonify({'error': 'Username already exists'}), 400
    
    # Check existing user by email
    existing_email = supabase.table('users').select('*').eq('email', email).execute()
    if existing_email.data:
        return jsonify({'error': 'Email already registered'}), 400
    
    # Generate unique user ID (full UUID)
    user_id = str(uuid.uuid4())
    user_code = f"U{uuid.uuid4().hex[:12].upper()}"
    
    # Hash the password
    hashed_password = generate_password_hash(password, method='pbkdf2:sha256')
    
    # Check referrer
    referred_by = None
    if referral_code:
        referrer = supabase.table('users').select('*').eq('user_code', referral_code).eq('approved', True).execute()
        if referrer.data:
            referred_by = referrer.data[0]['username']
    
    # Create user with hashed password
    new_user = {
        'id': user_id,
        'user_code': user_code,
        'username': username,
        'password': hashed_password,
        'fullname': fullname,
        'email': email,
        'approved': False,
        'banned': False,
        'is_admin': False,
        'balance': 0,
        'all_time_referrals': 0,
        'referred_by': referred_by,
        'created_at': datetime.now().isoformat()
    }
    
    try:
        result = supabase.table('users').insert(new_user).execute()
        if result.data:
            return jsonify({'message': 'Registration successful! Awaiting admin approval.', 'user_code': user_code}), 201
    except Exception as e:
        return jsonify({'error': 'Registration failed: ' + str(e)}), 500
    
    return jsonify({'error': 'Registration failed'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    result = supabase.table('users').select('*').eq('username', username).execute()
    
    if not result.data:
        return jsonify({'error': 'Invalid credentials'}), 401
    
    user = result.data[0]
    
    # Verify hashed password
    if not check_password_hash(user['password'], password):
        return jsonify({'error': 'Invalid credentials'}), 401
    
    if not user['approved']:
        return jsonify({'error': 'Account pending admin approval'}), 401
    if user['banned']:
        return jsonify({'error': 'Account has been banned'}), 401
    
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['is_admin'] = user['is_admin']
    
    return jsonify({
        'message': 'Login successful',
        'user': {
            'id': user['id'],
            'username': user['username'],
            'user_code': user['user_code'],
            'fullname': user['fullname'],
            'balance': user['balance'],
            'is_admin': user['is_admin'],
            'all_time_referrals': user.get('all_time_referrals', 0)
        }
    }), 200

@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'message': 'Logged out'}), 200

@app.route('/api/me', methods=['GET'])
@login_required
def get_me():
    user = get_current_user()
    if not user:
        return jsonify({'error': 'User not found'}), 404
    return jsonify({
        'id': user['id'],
        'username': user['username'],
        'user_code': user['user_code'],
        'fullname': user['fullname'],
        'balance': user['balance'],
        'is_admin': user['is_admin'],
        'all_time_referrals': user.get('all_time_referrals', 0),
        'approved': user['approved']
    }), 200

# ============ Referral & Bonus Routes ============
MILESTONES = [5, 10, 20, 35, 50, 75, 100]
MILESTONE_REWARDS = {5: 30, 10: 50, 20: 100, 35: 150, 50: 200, 75: 300, 100: 500}

def award_milestone_bonus(user, old_count, new_count):
    total_earned = 0
    for milestone in MILESTONES:
        if old_count < milestone <= new_count:
            reward = MILESTONE_REWARDS[milestone]
            total_earned += reward
            supabase.table('users').update({'balance': user['balance'] + total_earned}).eq('id', user['id']).execute()
    return total_earned

def add_referral_bonus(referrer_username, new_user_id):
    referrer = supabase.table('users').select('*').eq('username', referrer_username).execute()
    if not referrer.data:
        return None
    referrer = referrer.data[0]
    old_count = referrer.get('all_time_referrals', 0)
    new_count = old_count + 1
    
    # Add ₱50 referral bonus
    new_balance = referrer['balance'] + 50
    
    # Check milestones
    milestone_bonus = 0
    for milestone in MILESTONES:
        if old_count < milestone <= new_count:
            milestone_bonus += MILESTONE_REWARDS[milestone]
    
    new_balance += milestone_bonus
    
    # Update referrer
    supabase.table('users').update({
        'balance': new_balance,
        'all_time_referrals': new_count
    }).eq('id', referrer['id']).execute()
    
    # Update monthly referrals
    month_key = get_current_month_key()
    monthly = supabase.table('monthly_stats').select('*').eq('month_key', month_key).eq('username', referrer_username).execute()
    if monthly.data:
        supabase.table('monthly_stats').update({'count': monthly.data[0]['count'] + 1}).eq('id', monthly.data[0]['id']).execute()
    else:
        supabase.table('monthly_stats').insert({
            'month_key': month_key,
            'username': referrer_username,
            'count': 1
        }).execute()
    
    return {'referral_bonus': 50, 'milestone_bonus': milestone_bonus}

@app.route('/api/approve-user/<user_id>', methods=['POST'])
@admin_required
def approve_user(user_id):
    try:
        user_result = supabase.table('users').select('*').eq('id', user_id).execute()
        if not user_result.data:
            return jsonify({'error': 'User not found'}), 404
        
        user = user_result.data[0]
        supabase.table('users').update({'approved': True}).eq('id', user_id).execute()
        
        # Award referral bonus if referred
        if user.get('referred_by'):
            bonus = add_referral_bonus(user['referred_by'], user_id)
            if bonus:
                return jsonify({'message': f'User approved! Referrer earned ₱{bonus["referral_bonus"]} + ₱{bonus["milestone_bonus"]} milestone bonus'}), 200
        
        return jsonify({'message': 'User approved successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/users/pending', methods=['GET'])
@admin_required
def get_pending_users():
    result = supabase.table('users').select('*').eq('approved', False).eq('is_admin', False).execute()
    return jsonify(result.data), 200

@app.route('/api/users/all', methods=['GET'])
@admin_required
def get_all_users():
    result = supabase.table('users').select('*').order('created_at').execute()
    monthly = supabase.table('monthly_stats').select('*').eq('month_key', get_current_month_key()).execute()
    monthly_dict = {m['username']: m['count'] for m in monthly.data}
    
    users = []
    for u in result.data:
        users.append({
            'id': u['id'],
            'user_code': u['user_code'],
            'username': u['username'],
            'fullname': u['fullname'],
            'email': u['email'],
            'balance': u['balance'],
            'all_time_referrals': u.get('all_time_referrals', 0),
            'monthly_referrals': monthly_dict.get(u['username'], 0),
            'approved': u['approved'],
            'banned': u['banned'],
            'is_admin': u['is_admin']
        })
    return jsonify(users), 200

@app.route('/api/user/ban/<user_id>', methods=['POST'])
@admin_required
def ban_user(user_id):
    try:
        data = request.json
        supabase.table('users').update({'banned': data.get('banned', True)}).eq('id', user_id).execute()
        return jsonify({'message': 'User updated'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============ Quiz Routes ============
QUIZ_QUESTIONS = [
    {'text': '🔬 What planet is known as the Red Planet?', 'correct': 'Mars', 'options': ['Mars', 'Jupiter', 'Venus', 'Saturn']},
    {'text': '🧮 What is 15 × 8?', 'correct': '120', 'options': ['110', '120', '125', '115']},
    {'text': '📜 Who painted the Mona Lisa?', 'correct': 'Leonardo da Vinci', 'options': ['Van Gogh', 'Picasso', 'Leonardo da Vinci', 'Rembrandt']},
    {'text': '⚛️ What is the chemical symbol for Gold?', 'correct': 'Au', 'options': ['Ag', 'Fe', 'Au', 'Pb']},
    {'text': '📐 What is the square root of 169?', 'correct': '13', 'options': ['12', '13', '14', '11']},
    {'text': '🏛️ Which civilization built Machu Picchu?', 'correct': 'Inca', 'options': ['Aztec', 'Maya', 'Inca', 'Olmec']},
    {'text': '🔬 What is H2O commonly known as?', 'correct': 'Water', 'options': ['Oxygen', 'Water', 'Hydrogen', 'Salt']},
    {'text': '🧮 Solve: 12 × 11 = ?', 'correct': '132', 'options': ['121', '132', '144', '122']}
]

@app.route('/api/quiz/question', methods=['GET'])
@login_required
def get_quiz_question():
    import random
    question = random.choice(QUIZ_QUESTIONS)
    return jsonify(question), 200

@app.route('/api/quiz/answer', methods=['POST'])
@login_required
def submit_quiz_answer():
    data = request.json
    is_correct = data.get('is_correct', False)
    user = get_current_user()
    
    if is_correct:
        import random
        reward = random.randint(1, 10) / 10000  # 0.0001 to 0.001
        new_balance = user['balance'] + reward
        supabase.table('users').update({'balance': new_balance}).eq('id', user['id']).execute()
        return jsonify({'correct': True, 'reward': reward, 'new_balance': new_balance}), 200
    
    return jsonify({'correct': False, 'reward': 0}), 200

# ============ Withdrawal Routes ============
@app.route('/api/withdraw/request', methods=['POST'])
@login_required
def request_withdrawal():
    data = request.json
    amount = float(data.get('amount', 0))
    method = data.get('method', 'GCash')
    full_name = data.get('full_name', '')
    number = data.get('number', '')
    
    user = get_current_user()
    
    if amount < 5:
        return jsonify({'error': 'Minimum withdrawal is ₱5'}), 400
    if user['balance'] < amount:
        return jsonify({'error': 'Insufficient balance'}), 400
    
    withdrawal = {
        'id': str(uuid.uuid4())[:8],
        'user_id': user['id'],
        'username': user['username'],
        'amount': amount,
        'method': method,
        'full_name': full_name,
        'number': number,
        'status': 'pending',
        'created_at': datetime.now().isoformat()
    }
    
    supabase.table('withdrawals').insert(withdrawal).execute()
    return jsonify({'message': 'Withdrawal request submitted', 'id': withdrawal['id']}), 201

@app.route('/api/withdraw/pending', methods=['GET'])
@admin_required
def get_pending_withdrawals():
    result = supabase.table('withdrawals').select('*').eq('status', 'pending').execute()
    return jsonify(result.data), 200

@app.route('/api/withdraw/approve/<withdrawal_id>', methods=['POST'])
@admin_required
def approve_withdrawal(withdrawal_id):
    withdrawal = supabase.table('withdrawals').select('*').eq('id', withdrawal_id).execute()
    if not withdrawal.data:
        return jsonify({'error': 'Withdrawal not found'}), 404
    
    w = withdrawal.data[0]
    user = supabase.table('users').select('*').eq('id', w['user_id']).execute()
    if not user.data:
        return jsonify({'error': 'User not found'}), 404
    
    if user.data[0]['balance'] < w['amount']:
        return jsonify({'error': 'Insufficient balance'}), 400
    
    new_balance = user.data[0]['balance'] - w['amount']
    supabase.table('users').update({'balance': new_balance}).eq('id', w['user_id']).execute()
    supabase.table('withdrawals').update({'status': 'approved'}).eq('id', withdrawal_id).execute()
    
    return jsonify({'message': 'Withdrawal approved'}), 200

@app.route('/api/withdraw/reject/<withdrawal_id>', methods=['POST'])
@admin_required
def reject_withdrawal(withdrawal_id):
    supabase.table('withdrawals').update({'status': 'rejected'}).eq('id', withdrawal_id).execute()
    return jsonify({'message': 'Withdrawal rejected'}), 200

@app.route('/api/withdrawals/user', methods=['GET'])
@login_required
def get_user_withdrawals():
    user = get_current_user()
    result = supabase.table('withdrawals').select('*').eq('user_id', user['id']).execute()
    return jsonify(result.data), 200

# ============ Monthly Contest Routes ============
@app.route('/api/monthly/leaderboard', methods=['GET'])
def get_monthly_leaderboard():
    month_key = get_current_month_key()
    result = supabase.table('monthly_stats').select('*').eq('month_key', month_key).order('count', desc=True).execute()
    return jsonify(result.data), 200

@app.route('/api/monthly/my-stats', methods=['GET'])
@login_required
def get_my_monthly_stats():
    user = get_current_user()
    month_key = get_current_month_key()
    result = supabase.table('monthly_stats').select('*').eq('month_key', month_key).eq('username', user['username']).execute()
    count = result.data[0]['count'] if result.data else 0
    return jsonify({'monthly_referrals': count}), 200

@app.route('/api/referrals/my', methods=['GET'])
@login_required
def get_my_referrals():
    user = get_current_user()
    result = supabase.table('users').select('username', 'fullname').eq('referred_by', user['username']).eq('approved', True).execute()
    return jsonify(result.data), 200

@app.route('/api/referrals/count', methods=['GET'])
@login_required
def get_referral_count():
    user = get_current_user()
    return jsonify({'all_time': user.get('all_time_referrals', 0)}), 200

# ============ Prize Pool Routes ============
@app.route('/api/prize-pool', methods=['GET'])
def get_prize_pool():
    result = supabase.table('settings').select('value').eq('key', 'prize_pool').execute()
    if result.data:
        return jsonify({'prize_pool': float(result.data[0]['value'])}), 200
    return jsonify({'prize_pool': 1000}), 200

@app.route('/api/prize-pool', methods=['POST'])
@admin_required
def set_prize_pool():
    data = request.json
    amount = float(data.get('amount', 1000))
    existing = supabase.table('settings').select('*').eq('key', 'prize_pool').execute()
    if existing.data:
        supabase.table('settings').update({'value': str(amount)}).eq('key', 'prize_pool').execute()
    else:
        supabase.table('settings').insert({'key': 'prize_pool', 'value': str(amount)}).execute()
    return jsonify({'message': 'Prize pool updated', 'prize_pool': amount}), 200

# ============ Serve Frontend ============
@app.route('/')
def index():
    return render_template('index.html')

if __name__ == '__main__':
    app.run(debug=True, port=5000)