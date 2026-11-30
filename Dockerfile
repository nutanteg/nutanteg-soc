FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NUTANTEG_DRY_RUN=true \
    NUTANTEG_HOST=0.0.0.0 \
    NUTANTEG_PORT=8000

WORKDIR /app

# Install system dependencies for Scapy packet capture and Linux firewall management
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    iptables \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/data

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
