#!/bin/bash

shopt -s nullglob

VENV_DIR="robotframework"
REQ_FILE="requirements.txt"

if [ ! -d "$VENV_DIR" ]; then
    echo "Virtual env '$VENV_DIR' not found. Creating..."

    python3 -m venv "$VENV_DIR"

    source "$VENV_DIR/bin/activate"

    if [ -f "$REQ_FILE" ]; then
        echo "Installing req from file $REQ_FILE..."
        pip install --upgrade pip > /dev/null
        pip install -r "$REQ_FILE"
    else
        echo "No $REQ_FILE found! Dependencies might be missing."
    fi
else
    echo "Found venv, activating..."
    source "$VENV_DIR/bin/activate"
fi

if ! command -v robot &> /dev/null; then
    echo "Robot framework not found. Exit."
    exit 1
fi

EXTERNAL_DOCKER=false

for arg in "$@"; do
  if [ "$arg" == "--external-docker" ]; then
    EXTERNAL_DOCKER=true
  fi
done

cleanup() {
    if [ "$EXTERNAL_DOCKER" = false ]; then
        echo "Cleaning up docker"
        docker compose down -v
        docker rm -f chord-pki-node6-1
    fi
}

trap cleanup EXIT

if [ "$EXTERNAL_DOCKER" = false ]; then
    docker compose up -d --build --wait
fi

cd ../scripts/ || return
./generate_enrollment_cert.sh node7
cd ../test/ || return

TIMESTAMP=$(date +%Y%m%d_%H%M%S)

robot --outputdir "out/${TIMESTAMP}_ring_startup.robot" ring_startup.robot

count=0

for file in *.robot; do
  if [ -f "$file" ]; then
    if [ "$file" != "ring_startup.robot" ]; then
      count=$((count+1))
      echo "Starting file $count: $file"

      OUTPUT_DIR="out/${TIMESTAMP}_${file%.robot}"

      robot --outputdir "$OUTPUT_DIR" "$file"
    fi
  fi
done

# venv deaktivieren
deactivate