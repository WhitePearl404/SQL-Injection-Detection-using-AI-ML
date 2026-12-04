# SQL Injection Detection Demo

## Local development

Install dependencies and run the Flask development server:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python final_codio.py
```

The local development server uses a temporary random session key by default. Local sessions expire when the app restarts.

## Production

Configure these environment variables before starting the WSGI server:

- `APP_ENV=production`
- `SECRET_KEY`: a persistent, randomly generated secret kept outside the repository
- `DATABASE_URL`: a persistent database connection URL; SQLite is used when omitted

Production mode requires `SECRET_KEY` and always enables secure session cookies. Serve the app over HTTPS and terminate TLS at a trusted reverse proxy or hosting platform.

Install dependencies and start Gunicorn:

```bash
pip install -r requirements.txt
gunicorn --bind 0.0.0.0:8000 wsgi:app
```

The WSGI entry point creates the tables defined by the app when it starts. Use database migrations rather than `create_all()` if schema changes need to be applied to an existing production database.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```
