FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FLASK_ENV=production PORT=10000
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py scorer.py extractor.py visitors.py gunicorn.conf.py ./
COPY templates ./templates
COPY static ./static
RUN useradd --create-home appuser
USER appuser
EXPOSE 10000
CMD ["gunicorn", "-c", "gunicorn.conf.py", "app:app"]
