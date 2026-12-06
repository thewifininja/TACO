FROM python:3.14.8-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TACO_RUNTIME=container
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 taco \
    && useradd --no-log-init --uid 10001 --gid 10001 taco

COPY manage.py gunicorn.conf.py ./
COPY taco/ taco/
COPY directory/ directory/
COPY infrastructure/ infrastructure/
COPY accounts/ accounts/
COPY credentials/ credentials/
COPY templates/ templates/
COPY static/ static/
COPY static/ staticfiles/

USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "taco.wsgi:application", "--bind=0.0.0.0:8000", "--workers=2", "--access-logfile=-"]
