# App: agent loop + web UI. Has network (to reach the model), never sees sample bytes in the clear.
FROM python:3.13-slim

RUN pip install --no-cache-dir "openai>=1.60"

RUN useradd -u 10001 -m app \
 && mkdir -p /inbox /ipc /runs \
 && chown app:app /inbox /ipc /runs

COPY perseus /app/perseus
COPY skills /app/skills

ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER app
WORKDIR /app
EXPOSE 8765
CMD ["python3", "-m", "perseus.web"]
