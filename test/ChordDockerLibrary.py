import docker
import requests
import time
import os
import subprocess
from robot.api import logger

class ChordDockerLibrary:
    ROBOT_LIBRARY_SCOPE = 'SUITE'

    def __init__(self, prometheus_url="http://localhost:9091"):
        self.docker_client = docker.from_env()
        self.prom_url = prometheus_url

    def _get_project_root(self):
        current_file_path = os.path.abspath(__file__)
        current_dir = os.path.dirname(current_file_path)
        repo_root = os.path.dirname(current_dir)

        return repo_root

    # used only if run independently of the startup script
    def start_ring(self):
        subprocess.run(["docker", "compose", "up", "-d", "--build"], cwd=self._get_project_root(), check=True)
        time.sleep(15)

    # used only if run independently of the startup script
    def stop_ring(self):
        subprocess.run(["docker", "compose", "down", "-v"], cwd=self._get_project_root(), check=True)
        subprocess.run(["docker", "kill", "chord-pki-node7-1"], cwd=self._get_project_root(), check=True)

    def trigger_keygen(self, node_name):
        container = self.docker_client.containers.get(node_name)
        container.kill(signal="SIGUSR1")

    def trigger_reshare(self, node_name):
        container_name = f"chord-pki-{node_name}-1"
        subprocess.run(["docker", "kill", "-s", "HUP", container_name], check=True)

    def activate_reshare(self, node_name):
        container_name = f"chord-pki-{node_name}-1"
        subprocess.run(["docker", "kill", "-s", "QUIT", container_name], check=True)

    # TODO: not tested yet
    def simulate_node_failure(self, node_name):
        network = self.docker_client.networks.get("chord-pki_default")
        container = self.docker_client.containers.get(node_name)
        network.disconnect(container)

    # this checks prometheus for changes
    def wait_until_metric_matches(self, query, expected_value, timeout):
        timeout_time = time.time() + float(timeout)
        while time.time() < timeout_time:
            result = self._query_prometheus(query)
            if result and str(result) == str(expected_value):
                return True
            time.sleep(2)
        raise TimeoutError(f"{query} did not reach {expected_value} within timeout of {timeout}s.")

    def _query_prometheus(self, query):
        response = requests.get(f"{self.prom_url}/api/v1/query", params={'query': query})
        data = response.json()
        if data['status'] == 'success' and data['data']['result']:
            return data['data']['result'][0]['value'][1]
        return None

    def join_node_without_certificate(self, node_name):
        container_name = f"chord-pki-{node_name}-1"

        subprocess.run(["docker", "rm", "-f", container_name], stderr=subprocess.DEVNULL)

        cmd = [
            "docker", "run", "-d",
            "--name", container_name,
            "--network", "chord-pki_default",
            "--network-alias", node_name,
            "--network-alias", "chord-ring-node",
            "-e", f"NODE_NAME={node_name}",
            "-e", "BIND_ADDR=0.0.0.0:7946",
            "-e", f"ADV_ADDR={node_name}:7946",
            "-e", "JOIN_ADDR=node1:7946",
            "chord-pki-node1"
        ]

        subprocess.run(cmd, cwd=self._get_project_root(), check=True)

    def join_node_with_certificate(self, node_name, token_id):
        container_name = f"chord-pki-{node_name}-1"

        repo_root = self._get_project_root()
        host_volume_path = os.path.join(repo_root, "demo", "join-materials", node_name)

        if not os.path.isdir(host_volume_path):
            raise FileNotFoundError(f"Zertifikats-Ordner nicht gefunden: {host_volume_path}")

        subprocess.run(["docker", "rm", "-f", container_name], stderr=subprocess.DEVNULL)

        cmd = [
            "docker", "run", "-d",
            "--name", container_name,
            "--network", "chord-pki_default",
            "--network-alias", node_name,
            "--network-alias", "chord-ring-node",
            "-e", f"NODE_NAME={node_name}",
            "-e", "BIND_ADDR=0.0.0.0:7946",
            "-e", f"ADV_ADDR={node_name}:7946",
            "-e", "JOIN_ADDR=node1:7946",
            "-e", "USE_JOIN_CERT=true",
            "-e", "JOIN_CERT_PATH=/etc/chord-pki/join/enrollment.crt",
            "-e", "JOIN_KEY_PATH=/etc/chord-pki/join/enrollment.key",
            "-e", "JOIN_ENTRY_ADDR=node1:8046",
            "-e", f"JOIN_IDENTITY={node_name}",
            "-e", f"JOIN_TOKEN_ID={token_id}",
            "-v", f"{host_volume_path}:/etc/chord-pki/join:ro",
            "chord-pki-node1"
        ]

        print(f"Starte {node_name} mit Zertifikat...")
        print(f"-> Mounte Volume: {host_volume_path}")

        subprocess.run(cmd, check=True)

    def get_keyshare(self, node_name):
        query = f'chord_node_info{{node="{node_name}"}}'

        response = requests.get(f"{self.prom_url}/api/v1/query", params={'query': query})
        data = response.json()

        if data['status'] == 'success':
            results = data['data']['result']

            if len(results) > 0:
                labels = results[0]['metric']

                keyshare = labels.get('keyshare')

                return keyshare

        return None

    def wait_until_keyshare_changes(self, node_name, old_keyshare, timeout):
        timeout_time = time.time() + float(timeout)

        while time.time() < timeout_time:
            current_keyshare = self.get_keyshare(node_name)

            if current_keyshare is not None and current_keyshare != old_keyshare:
                return current_keyshare

            time.sleep(2)

        raise TimeoutError(f"Keyshare from {node_name} did not change within timeout of {timeout}s.")




