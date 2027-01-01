FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY train.py .
RUN python -W error train.py && useradd -U -u 10001 shield && chown shield:shield instance
COPY app.py detection.py ./
COPY templates templates
COPY static static
USER shield
EXPOSE 8000
CMD ["sh","-c","exec gunicorn --bind 0.0.0.0:${PORT:-8000} --workers 1 --threads 4 'app:create_app()'"]
