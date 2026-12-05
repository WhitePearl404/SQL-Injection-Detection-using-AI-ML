# SQL Injection Detection Demo

A Flask application that demonstrates machine-learning-based detection of SQL-injection-like text. Users can register and sign in, then submit text for the detector to classify. Accounts are stored using SQLAlchemy, and passwords are stored as hashes.

> **Important:** This is an educational prototype, not a SQL firewall. It classifies submitted text; it does not execute or secure SQL queries in another application. Always use parameterized queries for database access, regardless of a detector's result.

## Features

- Registration and sign-in with hashed passwords.
- Session-protected dashboard and query-checking endpoint.
- CSRF protection for form submissions.
- Character n-gram TF-IDF features with a logistic regression classifier.
- A cosine-similarity check against the labeled training dataset.
- Local SQLite storage by default, configurable through `DATABASE_URL`.
- Model evaluation and application route tests.

## Requirements

- Python 3.10 or later
- `pip`

## Run locally

From the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python final_codio.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000), create an account, and sign in. The default local database is `app.db`. If model artifacts are missing or incompatible, the app trains a classifier from `data.txt` and writes `classifier.joblib` and `vectorizer.joblib`.

The local development setup generates a temporary session secret when `SECRET_KEY` is not set; existing sessions will no longer work after restarting the app. Do not rely on that behavior in production.

## How detection works

The dataset is a CSV file where the final column is the label: `0` for benign and `1` for malicious. The app vectorizes submitted query text and applies the saved classifier. It also compares the query with dataset entries using cosine similarity. A classifier prediction of malicious or similarity of at least 0.6 causes the query to be flagged.

The model artifacts are serialized with Joblib and must be treated as trusted application files. Do not load model files from untrusted sources.

## Dataset and model evaluation

The current dataset contains **4,187 usable labeled samples**:

- **3,060 benign** samples (`0`)
- **1,127 malicious** samples (`1`)

Evaluation uses a stratified 80/20 train/test split with `random_state=42`: **3,349 training samples** and **838 held-out test samples**. On this split, the saved classifier achieved:

- **Accuracy:** 98.33%
- **Precision (malicious class):** 96.90%
- **Recall (malicious class):** 96.90%
- **F1 score (malicious class):** 96.90%

Confusion matrix, with rows as actual labels and columns as predicted labels in benign/malicious order:

```text
                 Predicted benign  Predicted malicious
Actual benign             605                  7
Actual malicious            7                219
```

These are results on this particular dataset split, not a guarantee of performance on new or real-world traffic. Update and independently validate the dataset before relying on the model for any operational decision.

## Routes

| Route | Method | Purpose |
|---|---|---|
| `/` | GET, POST | Sign-in form and authentication |
| `/register` | GET, POST | Create an account |
| `/dashboard` | GET | Signed-in user's query-checking page |
| `/detect` | POST | Check a query; requires sign-in |
| `/logout` | POST | End the current session |

## Run tests

Install the development dependencies and run the test suite:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The tests cover registration, authentication, sessions, CSRF, detector routing, and model metrics.

## Production deployment

Use a persistent secret and database, and serve the app behind HTTPS. Configure these environment variables in the hosting platform's secret/configuration manager:

```text
APP_ENV=production
SECRET_KEY=<persistent-random-secret>
DATABASE_URL=<persistent SQLAlchemy database URL>
```

Generate a secret locally, then configure it securely in the host; do not commit it:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Install dependencies and run the WSGI application with Gunicorn:

```bash
python -m pip install -r requirements.txt
gunicorn --bind 0.0.0.0:8000 wsgi:app
```

Production mode requires `SECRET_KEY` and enables secure session cookies. TLS should be terminated by a trusted HTTPS reverse proxy or hosting platform. The default SQLite database is suitable for local development; production use requires persistent storage. If using a database other than SQLite, install its SQLAlchemy driver as part of the deployment environment.

The WSGI entry point creates missing tables at startup. For ongoing schema changes to an existing deployment, use database migrations rather than relying on `create_all()`.

## Project files

- `final_codio.py` — Flask application, model loading/training, authentication, and detection routes.
- `data.txt` — labeled training data.
- `classifier.joblib`, `vectorizer.joblib` — serialized model artifacts.
- `wsgi.py` — Gunicorn entry point.
- `tests/` — route and model evaluation tests.
- `requirements.txt`, `requirements-dev.txt` — runtime and development dependencies.
