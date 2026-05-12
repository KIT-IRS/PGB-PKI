#!/bin/bash

shopt -s nullglob

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT" || exit 1

if [ "$(uname -s)" = "Darwin" ] && [ -z "$DOCKER_HOST" ] && command -v docker > /dev/null 2>&1; then
    DOCKER_CONTEXT_HOST=$(docker context inspect --format '{{ (index .Endpoints "docker").Host }}' 2> /dev/null)

    if [ -n "$DOCKER_CONTEXT_HOST" ] && [ "$DOCKER_CONTEXT_HOST" != "unix:///var/run/docker.sock" ]; then
        export DOCKER_HOST="$DOCKER_CONTEXT_HOST"
        echo "Using Docker host from active Docker context: $DOCKER_HOST"
    fi
fi

# First setup python virtual environment
VENV_DIR="robotframework"
REQ_FILE="$SCRIPT_DIR/requirements.txt"

if [ ! -d "$VENV_DIR" ]; then
    echo "Virtual env '$VENV_DIR' not found. Creating..."

    # create new venv
    python3 -m venv "$VENV_DIR"

    # activate venv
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


# check if robot framework is working
if ! command -v robot &> /dev/null; then
    echo "Robot framework not found. Exit."
    exit 1
fi

# with this false, this script manages the docker instance
# set to true if you want to run docker externally (e.g. in a console window)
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
        docker rm -f chord-pki-node7-1
    fi
}

trap cleanup EXIT

# start docker using default compose file from project root
if [ "$EXTERNAL_DOCKER" = false ]; then
    docker compose up -d --build --wait
fi

"$REPO_ROOT/scripts/generate_enrollment_cert.sh" node7

TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# start ring startup first to ensure that the ring is up and running
robot --outputdir "$SCRIPT_DIR/out/${TIMESTAMP}_ring_startup.robot" "$SCRIPT_DIR/01_ring_startup.robot"

count=0

# next run every *.robot file
for file in "$SCRIPT_DIR"/*.robot; do
  if [ -f "$file" ]; then
    file_name="$(basename "$file")"
    if [ "$file_name" != "01_ring_startup.robot" ]; then
      count=$((count+1))
      echo "Starting file $count: $file_name"

      OUTPUT_DIR="$SCRIPT_DIR/out/${TIMESTAMP}_${file_name%.robot}"

      robot --outputdir "$OUTPUT_DIR" "$file"
    fi
  fi
done

# deactivate venv
deactivate
