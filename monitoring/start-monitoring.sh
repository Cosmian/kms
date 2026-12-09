#!/usr/bin/env bash
set -euo pipefail

# ---- Clean previous stack ----
echo "Cleaning previous stack..."
docker compose down -v --remove-orphans 2>/dev/null || true

# ---- Set .env file ----
if [ ! -f .env ]; then
  if [ -f .env.example ]; then
    echo "Creating .env from .env.example"
    cp .env.example .env 2>/dev/null || true
  else
    echo "ERROR: .env file not found and no .env.example available"
    exit 1
  fi
fi

# ---- Load environment variables ----
echo "Loading configuration from .env"
set -a
source .env
set +a

# ---- Credentials are mandatory: no default password ships with the stack ----
required=(GRAFANA_ADMIN_PASSWORD)
[ "${KMS_MODE:-local}" = "local" ] && required+=(KMS_P12_PASSWORD)

# ---- Multi-region profiles (replication: PostgreSQL with Spock, galera: MySQL Galera) ----
multi=""
case ",${COMPOSE_PROFILES:-}," in
  *,replication,*) multi=replication ;;
esac
case ",${COMPOSE_PROFILES:-}," in
  *,galera,*)
    [ -z "$multi" ] || {
      echo "ERROR: choose one of the profiles replication and galera, not both" >&2
      exit 1
    }
    multi=galera
    ;;
esac
if [ -n "$multi" ]; then
  [ "${KMS_MODE:-local}" = "external" ] || {
    echo "ERROR: the $multi profile needs KMS_MODE=external (the KMS regions are not part of the stack)" >&2
    exit 1
  }
  # The extra scrape configs of the profile; the compose file mounts this path (see .env.example).
  export PROMSCRAPE_EXTRA="${PROMSCRAPE_EXTRA:-./scrape.d/${multi}.yml}"
  if [ "$multi" = replication ]; then
    required+=(PG_NODE_1_URI PG_NODE_2_URI PG_MONITOR_USER PG_MONITOR_PASSWORD)
  else
    required+=(GALERA_NODE_1_ADDR GALERA_NODE_2_ADDR MYSQL_MONITOR_USER MYSQL_MONITOR_PASSWORD)
  fi
fi
for v in "${required[@]}"; do
  [ -n "${!v:-}" ] || {
    echo "ERROR: $v must be set in .env" >&2
    exit 1
  }
done

# ---- Generate the demo TLS certificate (only the local KMS uses it) ----
if [ "${KMS_MODE:-local}" = "local" ]; then
  bash generate-demo-cert.sh
fi

# ---- Start docker compose ----
echo "Starting services with docker compose..."
docker compose up -d

# ---- Multi-region: reach the database nodes over the observability network ----
# A node that runs as a local container (for example the pgedge-1 / pgedge-2 or galera-1 / galera-2
# services of the repository's docker-compose.yml) joins the network of the exporters; a node on
# another host is reached as it is.
if [ -n "$multi" ]; then
  if [ "$multi" = replication ]; then
    nodes=("${PG_NODE_1_URI%%:*}" "${PG_NODE_2_URI%%:*}")
  else
    nodes=("${GALERA_NODE_1_ADDR%%:*}" "${GALERA_NODE_2_ADDR%%:*}")
  fi
  for node in "${nodes[@]}"; do
    if docker inspect "$node" >/dev/null 2>&1; then
      echo "Connecting container $node to the kms-observability network"
      docker network connect kms-observability "$node" 2>/dev/null || true
    fi
  done
fi

wait_for() {
  local name=$1
  local url=$2
  local timeout=${3:-60}

  echo "Waiting for $name..."

  for ((i = 0; i < timeout; i++)); do
    if curl -sf --insecure "$url" >/dev/null; then
      echo "$name is ready"
      return
    fi
    sleep 1
  done

  echo "ERROR: $name did not become ready"
  docker compose logs "$name" --tail=20
  exit 1
}

# ---- HEALTH CHECKS ----
wait_for "otel-collector" "http://localhost:8888/metrics"
wait_for "victoria-metrics" "http://localhost:8428/health"
wait_for "grafana" "http://localhost:3000/api/health"
if [ "$KMS_MODE" = "local" ]; then
  wait_for "kms" "https://localhost:9998/health"
fi
if [ -n "$multi" ]; then
  wait_for "vmalert" "http://localhost:8880/health"
  echo "Alerts: http://localhost:8880/vmalert/ (rules: alert-rules.yml, regions probed: kms-health-targets.yml)"
fi
