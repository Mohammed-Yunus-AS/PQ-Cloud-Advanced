FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git build-essential && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir cmake ninja && pip install --no-cache-dir -r requirements.txt gunicorn
COPY scripts scripts
RUN ./scripts/install_liboqs.sh /opt/oqs
ENV OQS_INSTALL_PATH=/opt/oqs LD_LIBRARY_PATH=/opt/oqs/lib PQCLOUD_DATA=/data PQCLOUD_HTTPS=0
COPY . .
RUN pip install --no-cache-dir -r requirements-pq.txt
VOLUME /data
EXPOSE 8000
# Put a TLS-terminating proxy in front and set PQCLOUD_HTTPS=1 in production.
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "pqcloud.webapp:create_app()"]
