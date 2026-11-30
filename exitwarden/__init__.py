"""exitwarden: deploys and manages a mihomo (Clash Meta) transparent proxy gateway on a Linux host.

Modules:
    parser      share links and subscriptions to node dictionaries, and nodes back to links
    config_gen  nodes, routing rules and settings to mihomo's config.yaml
    store       the persisted state (nodes, rules, settings) in /etc/exitwarden/state.json
    manager     the host side: the mihomo binary, systemd units, applying a config, status
    wizard      interactive command-line wizard for the first deployment
    webui       management panel: HTTP server, REST API, proxy to mihomo's controller API
    guard       kill switch watchdog (checks the exit node, opens and closes the gate)
    log         logging shared by the command line, the panel and the services
    yaml_lite   reader for the YAML that Clash subscriptions are written in
"""

__version__ = "0.2.0"
