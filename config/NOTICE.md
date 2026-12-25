# Where these files come from

`certs.yml`, `wazuh_indexer/`, `wazuh_dashboard/`, `wazuh_manager/ossec.conf`, and `../generate-indexer-certs.yml` come from the official [wazuh-docker](https://github.com/wazuh/wazuh-docker/tree/v4.7.4/single-node) repository, version 4.7.4. They are copyright Wazuh, Inc. and licensed under GPLv2.

Only `ossec.conf` was changed: it also reads Suricata's `eve.json`, and it watches `/etc` and `/var/www/html/uploads` in real time.

The rules in `wazuh/rules/` and the Suricata files are part of this lab and use the repository's MIT license.
