#!/bin/bash -l
set -euxo pipefail

mkdir -p .tmp
(
    cd .tmp
    rm -rf cve5-enriched
    mkdir cve5-enriched
    cve5_data_url=$(curl -X GET https://data.anchore.io/security/cve/enriched/json/v5/latest.json -H 'content-type: application/json' -H 'accept: application/json, */*;q=0.5' | jq -r .url)
    echo "downloading latest CVE5 data from ${cve5_data_url}"
    curl -f -L -o cve5-enriched/cve5.tar.zst -X GET "${cve5_data_url}"
    tar -C cve5-enriched -xvf cve5-enriched/cve5.tar.zst
    rm -rf cve5-enriched/cve5.tar.zst
    git -C "national-vulnerability-database" pull || git clone --depth 1 https://github.com/westonsteimel/national-vulnerability-database national-vulnerability-database
)
python scripts/generate.py