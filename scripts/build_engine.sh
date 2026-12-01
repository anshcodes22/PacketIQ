#!/usr/bin/env bash
set -e

# ==============================================================================
# PacketIQ Engine Build Script
# Compiles the high-performance C++17 DPI Engine binary
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== Building PacketIQ C++17 DPI Engine ==="

# Check cmake availability
CMAKE_BIN=""
if command -v cmake &> /dev/null; then
    CMAKE_BIN="cmake"
elif [ -f "${ROOT_DIR}/.venv/bin/cmake" ]; then
    CMAKE_BIN="${ROOT_DIR}/.venv/bin/cmake"
else
    echo "ERROR: cmake is not installed. Please install cmake or run '.venv/bin/pip install cmake'"
    exit 1
fi

mkdir -p "${ROOT_DIR}/engine/build"
cd "${ROOT_DIR}/engine/build"

${CMAKE_BIN} .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc 2>/dev/null || echo 4)

ENGINE_BIN="${ROOT_DIR}/engine/build/packetiq_engine"
if [ -f "${ENGINE_BIN}" ]; then
    echo "✓ Build successful: ${ENGINE_BIN}"
    echo "Note: For non-root live AF_PACKET packet capture, grant permissions using:"
    echo "  sudo setcap cap_net_raw+ep \"${ENGINE_BIN}\""
else
    echo "ERROR: Engine binary not found after compilation."
    exit 1
fi
