"""exitwarden: deploys and manages a mihomo (Clash Meta) transparent proxy gateway on a Linux host.

Modules:
    parser        share links and subscriptions to node dictionaries, and nodes back to links
    values        lenient conversions of stored and received values
    yaml_out      the YAML writer for mihomo's config.yaml
    rules         routing rules as mihomo rule lines, the always-direct ranges, the rule presets
    proxies       nodes as entries of mihomo's proxies list
    settings      the table of settings: kinds, defaults, descriptions, cleaning, validation
    config_gen    nodes, routing rules and settings to mihomo's config.yaml
    store         the persisted state (nodes, rules, settings) in /etc/exitwarden/state.json
    paths         the fixed locations exitwarden uses on the host
    installed     the record of what exitwarden installed on the host, for uninstalling
    host          running commands and controlling services
    controller    mihomo's controller API
    net           outbound HTTP that cannot be pointed at the local network
    notify        alerts: the log, and the webhook when one is set
    mihomo        the mihomo binary and its config file, reloading mihomo, whether it is up
    subscription  fetching subscriptions, with their traffic and expiry figures
    killswitch    the kill switch outside the mihomo config: firewall table and watchdog unit
    backup        backup, restore, and taking over a pi-hy2 state
    deploy        the systemd units and the subscription timer, taking over from pi-hy2,
                  uninstalling, updating
    health        what can be observed about a deployment: conflicts, exit IP, self-test
    apply         rendering, checking and applying a config, one apply at a time
    configdiff    the difference between the config on disk and the one applying would write
    ruletest      which rule of the rendered config a connection matches, as mihomo decides it
    panelcert     the panel's self-signed certificate for HTTPS and its fingerprint
    nodecheck     checks of a node the panel adds or edits, per protocol
    wizard        interactive command-line wizard for the first deployment, and deploying
                  from a backup
    webui         management panel: HTTP(S) server, login and sessions, guard, static files,
                  routing table
    api_input     panel API: the request body and its fields, refused with the reason when malformed
    api_state     panel API: state, status, config preview and diff, rule tester, export, backup,
                  restore
    api_leak      panel API: the kill switch's pause and history, the leak self-test
    api_nodes     panel API: nodes, the selected exit, latency, subscriptions
    api_settings  panel API: routing rules, settings, panel access, webhook test
    api_ops       panel API: apply, controller secret, service, connections, traffic, logs,
                  self-test, restore defaults, uninstall
    guard         kill switch watchdog (checks the exit node, opens and closes the gate)
    log           logging shared by the command line, the panel and the services
    yaml_lite     reader for the YAML that Clash subscriptions are written in

The modules from paths to apply build on each other in the order listed: at its top, each
imports only those of them listed before it, and one listed after it inside the function that
needs it.
"""

__version__ = "0.4.0"
