#!/usr/bin/env bash
set -e

# ==============================================================================
# PacketIQ Full-Stack Startup Script
# Boots FastAPI Backend (port 8000) and Vite React Frontend (port 5173)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
if [ ! -f "${PYTHON_BIN}" ]; then
    PYTHON_BIN="python3"
fi

ENGINE_BIN="${ROOT_DIR}/engine/build/packetiq_engine"
if [ ! -f "${ENGINE_BIN}" ]; then
    echo "Engine binary not found. Building engine first..."
    bash "${ROOT_DIR}/scripts/build_engine.sh"
fi

# Ensure data directories exist
mkdir -p "${ROOT_DIR}/data/pcaps" "${ROOT_DIR}/data/reports"

echo "=========================================================="
echo " Starting PacketIQ – Real-Time AI Threat Detection System"
echo "=========================================================="
echo " Backend:  http://127.0.0.1:8000 (API & WebSockets)"
echo " Frontend: http://127.0.0.1:5173 (React UI Dashboard)"
echo " Documentation: http://127.0.0.1:8000/docs"
echo "=========================================================="

# Trap SIGINT and SIGTERM to kill background children cleanly
cleanup() {
    echo ""
    echo "Stopping PacketIQ services..."
    kill $(jobs -p) 2>/dev/null || true
    wait
    echo "PacketIQ stopped."
}
trap cleanup SIGINT SIGTERM EXIT

# Start Backend
cd "${ROOT_DIR}"
"${PYTHON_BIN}" -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --log-level info &
BACKEND_PID=$!

# Wait for backend to be ready
echo "Waiting for FastAPI backend to initialize..."
for i in {1..15}; do
    if curl -s http://127.0.0.1:8000/ > /dev/null 2>&1; then
        echo "✓ Backend is healthy!"
        break
    fi
    sleep 0.5
done

# Start Frontend
cd "${ROOT_DIR}/frontend"
npm run dev -- --host 0.0.0.0 --port 5173 &
FRONTEND_PID=$!

echo ""
echo "🚀 PacketIQ is running! Open your browser at:"
echo "   http://localhost:5173"
echo "Press Ctrl+C to terminate all services."
echo ""

wait
