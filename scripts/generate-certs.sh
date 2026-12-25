#!/usr/bin/env bash
# Generate the self-signed certificates the lab needs, with Wazuh's official
# generator image. Output: config/wazuh_indexer_ssl_certs/ (not committed).
#
# Usage: ./scripts/generate-certs.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

CERTS=config/wazuh_indexer_ssl_certs
if [[ -e "$CERTS/root-ca.pem" ]]; then
  echo "Certificates already exist in $CERTS. Delete that folder to regenerate them."
  exit 0
fi

docker compose -f generate-indexer-certs.yml run --rm generator
echo "Done. Next: docker compose up -d"
