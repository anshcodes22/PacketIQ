FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CAPTURE_MODE=remote

WORKDIR /app

# Install C++ build toolchain for packetiq_engine (used for offline PCAP/PCAPNG analysis)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    g++ \
    && rm -rf /var/lib/apt/lists/*

# Install Python backend dependencies
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

# Copy project source and build C++ DPI engine
COPY engine ./engine
COPY scripts/build_engine.sh ./scripts/build_engine.sh
RUN bash scripts/build_engine.sh

COPY backend ./backend
COPY ml ./ml
COPY models ./models

RUN mkdir -p /app/data/pcaps /app/data/reports

EXPOSE 8000

CMD ["sh", "-c", "uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
