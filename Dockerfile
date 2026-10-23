FROM python:3.12-slim

LABEL maintainer="Argus Team" \
      description="Argus: Passive ARP Spoofing & MITM Detector"

WORKDIR /app

# Install minimal libpcap runtime if needed for raw packet capture
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 \
    libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Set permissions for non-root execution where capabilities are granted
# Note: Passive capture on Linux container requires --net=host and CAP_NET_RAW / CAP_NET_ADMIN
ENV PYTHONUNBUFFERED=1
ENV DB_PATH=/app/data/arp_monitor.db
ENV WEB_HOST=0.0.0.0
ENV WEB_PORT=5000

RUN mkdir -p /app/data

EXPOSE 5000

ENTRYPOINT ["python3", "main.py"]
CMD ["--web", "--host", "0.0.0.0", "--port", "5000"]
