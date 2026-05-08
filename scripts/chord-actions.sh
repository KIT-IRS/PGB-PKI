#!/usr/bin/env sh

set -u

SCRIPT_DIR=$(
  CDPATH= cd -- "$(dirname -- "$0")" && pwd
) || exit 1
REPO_ROOT=$(
  CDPATH= cd -- "$SCRIPT_DIR/.." && pwd
) || exit 1

run_join_node7_without_cert() {
  docker run -d \
    --name chord-pki-node7-1 \
    --network chord-pki_default \
    --network-alias node7 \
    --network-alias chord-ring-node \
    -e NODE_NAME=node7 \
    -e BIND_ADDR=0.0.0.0:7946 \
    -e ADV_ADDR=node7:7946 \
    -e JOIN_ADDR=node1:7946 \
    chord-pki-node1
}

run_docker_reset() {
  docker rm -f $(docker ps -aq)
}

run_join_node6_with_cert() {
  (
    cd "$REPO_ROOT" || exit 1
    docker run -d \
      --name chord-pki-node6-1 \
      --network chord-pki_default \
      --network-alias node6 \
      --network-alias chord-ring-node \
      -e NODE_NAME=node6 \
      -e BIND_ADDR=0.0.0.0:7946 \
      -e ADV_ADDR=node6:7946 \
      -e JOIN_ADDR=node1:7946 \
      -e USE_JOIN_CERT=true \
      -e JOIN_CERT_PATH=/etc/chord-pki/join/enrollment.crt \
      -e JOIN_KEY_PATH=/etc/chord-pki/join/enrollment.key \
      -e JOIN_ENTRY_ADDR=node1:8046 \
      -e JOIN_IDENTITY=node6 \
      -e JOIN_TOKEN_ID=token-node6-001 \
      -v "$REPO_ROOT/demo/join-materials/node6:/etc/chord-pki/join:ro" \
      chord-pki-node1
  )
}

run_join_node8_with_cert() {
  (
    cd "$REPO_ROOT" || exit 1
    docker run -d \
      --name chord-pki-node8-1 \
      --network chord-pki_default \
      --network-alias node8 \
      --network-alias chord-ring-node \
      -e NODE_NAME=node8 \
      -e BIND_ADDR=0.0.0.0:7946 \
      -e ADV_ADDR=node8:7946 \
      -e JOIN_ADDR=node1:7946 \
      -e USE_JOIN_CERT=true \
      -e JOIN_CERT_PATH=/etc/chord-pki/join/enrollment.crt \
      -e JOIN_KEY_PATH=/etc/chord-pki/join/enrollment.key \
      -e JOIN_ENTRY_ADDR=node1:8046 \
      -e JOIN_IDENTITY=node8 \
      -e JOIN_TOKEN_ID=token-node8-001 \
      -v "$REPO_ROOT/demo/join-materials/node8:/etc/chord-pki/join:ro" \
      chord-pki-node1
  )
}

run_start_keygen() {
  (
    cd "$REPO_ROOT" || exit 1
    docker compose kill -s SIGUSR1 node4
  )
}

run_start_reshare() {
  docker kill -s HUP chord-pki-node1-1
}

run_activate_reshare() {
  docker kill -s QUIT chord-pki-node1-1
}

print_menu() {
  echo "Choose an option:"
  echo "0) delete docker containers"
  echo "1) join node 7 without cert"
  echo "2) start keygen"
  echo "3) join node 6 with cert"
  echo "4) start reshare"
  echo "5) activate staged reshare"
  echo "6) join node 8 with cert"
}

print_usage() {
  echo "Usage: $0 [0-6]" >&2
  echo "Without argument start of interactive Menue." >&2
}

main() {
  if [ "$#" -gt 1 ]; then
    print_usage
    exit 1
  fi

  if [ "$#" -eq 1 ]; then
    choice=$1
  else
    print_menu
    printf "Auswahl [0-6]: "
    read -r choice
  fi

  case "$choice" in
    0)
      run_docker_reset
      ;;
    1)
      run_join_node7_without_cert
      ;;    
    2)
      run_start_keygen
      ;;
    3)
      run_join_node6_with_cert
      ;;
    4)
      run_start_reshare
      ;;
    5)
      run_activate_reshare
      ;;
    6)
      run_join_node8_with_cert
      ;;
    *)
      echo "Ungueltige Auswahl: $choice" >&2
      exit 1
      ;;
  esac
}

main "$@"
