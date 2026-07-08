#!/bin/bash
# FraudSafe launcher for macOS / Linux (parity with start.bat).
# Double-click in Finder, or run: ./start.command
cd "$(dirname "$0")"

echo ""
echo "  FraudSafe - starting up..."
echo ""

# Find a working Python 3
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
  echo "  Python 3 was not found."
  echo "  Install it from https://www.python.org/downloads/ and run this again."
  read -r -p "  Press Enter to close..."
  exit 1
fi

echo "  Using: $($PY --version 2>&1)"
echo "  Checking dependencies (first run may take a minute)..."
"$PY" -m pip install -q -r requirements.txt || {
  echo "  [X] Dependencies failed to install. Read the text above."
  read -r -p "  Press Enter to close..."
  exit 1
}

# This machine's LAN address, so a phone can reach the server
LANIP="$(ipconfig getifaddr en0 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}')"

# Open the browser once the server is ready
( for i in $(seq 1 40); do
    if curl -fsS "http://127.0.0.1:8000/api/health" >/dev/null 2>&1; then
      (open "http://127.0.0.1:8000" 2>/dev/null || xdg-open "http://127.0.0.1:8000" 2>/dev/null) ; exit 0
    fi
    sleep 1
  done ) &

echo ""
echo "  ====================================================="
echo "   FraudSafe is running.  Keep this window open."
echo ""
echo "   On THIS computer:    http://127.0.0.1:8000"
[ -n "$LANIP" ] && echo "   On your PHONE:       $LANIP:8000"
echo ""
echo "   Phone: install FraudSafe.apk, open it, and enter the"
echo "   PHONE address above. (Phone and computer on same Wi-Fi.)"
echo "   Close this window to stop the server."
echo "  ====================================================="
echo ""

exec "$PY" -m uvicorn backend.main:app --host 0.0.0.0 --port 8000
