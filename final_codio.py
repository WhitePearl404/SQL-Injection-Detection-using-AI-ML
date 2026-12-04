import csv
import logging
import os
import secrets
from functools import wraps
from pathlib import Path

from flask import Flask, redirect, render_template_string, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from joblib import dump, load
from sqlalchemy.exc import IntegrityError
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.model_selection import train_test_split
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / 'data.txt'
CLASSIFIER_PATH = BASE_DIR / 'classifier.joblib'
VECTORIZER_PATH = BASE_DIR / 'vectorizer.joblib'
BLOCKED_LOG_PATH = BASE_DIR / 'blocked_ips.log'
APP_ENV = os.getenv('APP_ENV', 'development').lower()
SECRET_KEY = os.getenv('SECRET_KEY')

if APP_ENV == 'production' and not SECRET_KEY:
    raise RuntimeError('SECRET_KEY must be configured when APP_ENV=production')

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY or secrets.token_hex(32),
    SQLALCHEMY_DATABASE_URI=os.getenv(
        'DATABASE_URL', f"sqlite:///{BASE_DIR / 'app.db'}"
    ),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=(
        APP_ENV == 'production'
        or os.getenv('SESSION_COOKIE_SECURE', '0') == '1'
    ),
    MAX_CONTENT_LENGTH=16 * 1024,
)
db = SQLAlchemy(app)
CSRFProtect(app)

logger = logging.getLogger(__name__)
logger.setLevel(logging.WARNING)
block_handler = logging.FileHandler(BLOCKED_LOG_PATH)
block_handler.setLevel(logging.WARNING)
block_handler.setFormatter(logging.Formatter('%(asctime)s - BLOCKED - %(message)s'))
logger.addHandler(block_handler)


def load_dataset(path):
    texts = []
    labels = []

    with path.open('r', encoding='utf-8', newline='') as data_file:
        for row in csv.reader(data_file):
            if len(row) < 2:
                continue

            label = row[-1].strip()
            if label not in {'0', '1'}:
                continue

            text = ','.join(row[:-1]).strip()
            if text:
                texts.append(text)
                labels.append(label)

    return texts, labels


def train_model(texts, labels):
    X_train, X_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels,
    )

    fitted_vectorizer = TfidfVectorizer(
        analyzer='char_wb', ngram_range=(3, 5), max_features=10000
    )
    X_train_vectorized = fitted_vectorizer.fit_transform(X_train)
    fitted_classifier = LogisticRegression(
        max_iter=1000,
        class_weight='balanced',
        random_state=42,
    )
    fitted_classifier.fit(X_train_vectorized, y_train)

    y_pred = fitted_classifier.predict(fitted_vectorizer.transform(X_test))
    print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    dump(fitted_classifier, CLASSIFIER_PATH)
    dump(fitted_vectorizer, VECTORIZER_PATH)
    return fitted_classifier, fitted_vectorizer


texts, labels = load_dataset(DATA_PATH)
if not texts:
    raise RuntimeError(f'Dataset is empty or invalid: {DATA_PATH}')

if CLASSIFIER_PATH.is_file() and VECTORIZER_PATH.is_file():
    clf = load(CLASSIFIER_PATH)
    vectorizer = load(VECTORIZER_PATH)
    needs_retrain = (
        not isinstance(clf, LogisticRegression)
        or not isinstance(vectorizer, TfidfVectorizer)
        or getattr(vectorizer, 'analyzer', None) != 'char_wb'
    )
    if needs_retrain:
        clf, vectorizer = train_model(texts, labels)
else:
    clf, vectorizer = train_model(texts, labels)

similarity_vectorizer = TfidfVectorizer(
    analyzer='char_wb', ngram_range=(3, 5), max_features=10000
)
text_vectorized = similarity_vectorizer.fit_transform(texts)


class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        user_id = session.get('user_id')
        user = db.session.get(User, user_id) if user_id is not None else None
        if user is None:
            session.clear()
            return redirect(url_for('index'))
        return view(*args, **kwargs)

    return wrapped_view


def block_request():
    remote_addr = request.remote_addr or 'unknown'
    logger.warning("Blocked request from IP %s to URL %s", remote_addr, request.url)
    with BLOCKED_LOG_PATH.open('a', encoding='utf-8') as blocked_log:
        blocked_log.write(remote_addr + '\n')


LOGIN_TEMPLATE = '''
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in</title></head>
<body><main>
  <h1>Sign in</h1>
  {% if error %}<p role="alert">{{ error }}</p>{% endif %}
  <form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <label>Username <input name="username" required maxlength="80" autocomplete="username"></label>
    <label>Password <input type="password" name="password" required maxlength="128" autocomplete="current-password"></label>
    <button type="submit">Sign in</button>
  </form>
  <p><a href="{{ url_for('register') }}">Create an account</a></p>
</main></body></html>
'''

REGISTER_TEMPLATE = '''
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Create account</title></head>
<body><main>
  <h1>Create account</h1>
  {% if error %}<p role="alert">{{ error }}</p>{% endif %}
  <form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <label>Username <input name="username" required minlength="3" maxlength="80" autocomplete="username"></label>
    <label>Password <input type="password" name="password" required minlength="12" maxlength="128" autocomplete="new-password"></label>
    <button type="submit">Register</button>
  </form>
  <p><a href="{{ url_for('index') }}">Sign in</a></p>
</main></body></html>
'''

DASHBOARD_TEMPLATE = '''
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SQL query checker</title></head>
<body><main>
  <h1>Welcome, {{ user.name }}</h1>
  <p>Submit a query string to check whether the detector flags it as suspicious.</p>
  {% if result %}<p role="status">{{ result }}</p>{% endif %}
  <form method="post" action="{{ url_for('detect') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <label>Query <textarea name="query" required maxlength="500"></textarea></label>
    <button type="submit">Check query</button>
  </form>
  <form method="post" action="{{ url_for('logout') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button type="submit">Sign out</button>
  </form>
</main></body></html>
'''


@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or not password or len(password) > 128:
            return render_template_string(
                LOGIN_TEMPLATE, error='Enter a valid username and password.'
            ), 400

        user = User.query.filter_by(name=username).first()
        if user is None or not user.check_password(password):
            return render_template_string(
                LOGIN_TEMPLATE, error='Invalid username or password.'
            ), 401

        session.clear()
        session['user_id'] = user.id
        return redirect(url_for('dashboard'))

    return render_template_string(LOGIN_TEMPLATE, error=None)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not 3 <= len(username) <= 80 or not 12 <= len(password) <= 128:
            return render_template_string(
                REGISTER_TEMPLATE,
                error='Username must be 3-80 characters; password must be 12-128 characters.',
            ), 400

        if User.query.filter_by(name=username).first() is not None:
            return render_template_string(
                REGISTER_TEMPLATE, error='That username is already registered.'
            ), 409

        user = User(name=username)
        user.set_password(password)
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return render_template_string(
                REGISTER_TEMPLATE, error='That username is already registered.'
            ), 409
        return redirect(url_for('index'))

    return render_template_string(REGISTER_TEMPLATE, error=None)


@app.route('/dashboard')
@login_required
def dashboard():
    user = db.session.get(User, session['user_id'])
    return render_template_string(DASHBOARD_TEMPLATE, user=user, result=None)


@app.route('/detect', methods=['POST'])
@login_required
def detect():
    query = request.form.get('query', '').strip()
    if not query or len(query) > 500:
        return 'Query must be between 1 and 500 characters.', 400

    prediction = int(clf.predict(vectorizer.transform([query]))[0])
    similarity_vector = similarity_vectorizer.transform([query])
    similarity_score = float(
        cosine_similarity(similarity_vector, text_vectorized).max()
    )
    if prediction == 1 or similarity_score >= 0.6:
        block_request()
        return 'Query flagged as suspicious.', 403
    return render_template_string(
        DASHBOARD_TEMPLATE,
        user=db.session.get(User, session['user_id']),
        result='Query not flagged by the detector.',
    )


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    session.clear()
    return redirect(url_for('index'))


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=APP_ENV != 'production' and os.getenv('FLASK_DEBUG', '0') == '1')
