// The settings form: which input holds which setting, and how values move between the two. Pure;
// importing this module touches nothing.

/**
 * Each entry is [input id, setting key, kind, default]. The kinds:
 *   mbps    number input; the setting is "<n> Mbps"; an empty or zero value gives the default
 *   int     number input; an empty or zero value gives the default
 *   int0    number input where 0 is a value of its own (mihomo's default); an empty value gives 0,
 *           and a setting the state lacks shows the default
 *   bool    checkbox; a setting the state lacks shows the default
 *   choice  select
 *   text    text input, trimmed when saved; an empty setting shows the default
 *   lines   textarea with one entry per line; blank lines are dropped
 *   checks  an element that holds a checkbox per value; the setting is the list of the values
 *           ticked, and a setting the state lacks shows the default
 */
export const SETTING_FIELDS = [
  ['set-up', 'default_up', 'mbps', 20],
  ['set-down', 'default_down', 'mbps', 100],
  ['set-port', 'mixed_port', 'int', 7890],
  ['set-autointerval', 'auto_interval', 'int', 300],
  ['set-autotol', 'auto_tolerance', 'int', 50],
  ['set-keepalive', 'keep_alive_interval', 'int0', 30],
  ['set-keepidle', 'keep_alive_idle', 'int0', 600],
  ['set-tcpconc', 'tcp_concurrent', 'bool', true],
  ['set-noudp', 'disable_proxy_udp', 'bool', false],
  ['set-stack', 'tun_stack', 'choice', 'system'],
  ['set-log', 'log_level', 'choice', 'warning'],
  ['set-ipv6', 'ipv6', 'bool', false],
  ['set-gateway', 'gateway_mode', 'bool', false],
  ['set-allowlan', 'allow_lan', 'bool', false],
  ['set-killswitch', 'kill_switch', 'bool', false],
  ['set-ksinterval', 'kill_switch_interval', 'int', 30],
  ['set-ksfirewall', 'kill_switch_firewall', 'bool', true],
  ['set-fakeip', 'fake_ip_range', 'text', '198.18.0.1/16'],
  ['set-dns', 'dns_nameservers', 'lines', []],
  ['set-dnscn', 'dns_china', 'lines', []],
  // An empty hijack list means no DNS hijacking, for a host that runs its own resolver (Pi-hole).
  ['set-hijack', 'tun_dns_hijack', 'lines', []],
  ['set-autoredirect', 'tun_auto_redirect', 'bool', true],
  ['set-respectrules', 'dns_respect_rules', 'bool', true],
  ['set-mirror', 'github_mirror', 'text', ''],
  ['set-ctrl', 'external_controller', 'text', ''],
  ['set-webhook', 'webhook_url', 'text', ''],
  ['set-cloudflared', 'cloudflared_coexist', 'bool', false],
  // Leak protection: the kill switch's options, then the fieldset 防泄漏
  ['set-ksfails', 'kill_switch_fails', 'int', 2],
  ['set-ksntp', 'kill_switch_allow_ntp', 'bool', true],
  ['set-ksurls', 'kill_switch_probe_urls', 'lines', []],
  ['set-ksfailover', 'kill_switch_failover', 'bool', false],
  ['set-ipv6guard', 'ipv6_guard', 'bool', true],
  ['set-udpfallback', 'udp_fallback', 'choice', 'front'],
  ['set-landomains', 'lan_domains', 'lines', []],
  ['set-landns', 'lan_dns', 'text', ''],
  ['set-fakeipfilter', 'fake_ip_filter', 'lines', []],
  ['set-hosts', 'hosts', 'lines', []],
  ['set-routeexclude', 'route_exclude', 'lines', []],
  ['set-exitipmin', 'exit_ip_check_minutes', 'int0', 10],
  ['set-exitipurl', 'exit_ip_url', 'text', 'https://api.ipify.org'],
  ['set-expectedexit', 'expected_exit', 'lines', []],
  ['set-stun', 'stun_server', 'text', 'stun.l.google.com:19302'],
  // Notifications
  ['set-webhook-format', 'webhook_format', 'choice', 'json'],
  ['set-webhook-events', 'webhook_events', 'checks', ['subscription', 'kill_switch', 'exit_ip', 'apply']],
  ['set-webhook-chat', 'webhook_chat_id', 'text', ''],
];

/** The non-blank lines of a textarea's text, trimmed. */
export function lines(text) {
  return String(text).split('\n').map((line) => line.trim()).filter(Boolean);
}

/**
 * What each input shows for `settings`, by input id: a boolean for a checkbox, otherwise the
 * input's value.
 */
export function settingsToForm(settings) {
  const form = {};
  for (const [id, key, kind, fallback] of SETTING_FIELDS) {
    const value = settings[key];
    if (kind === 'mbps') form[id] = parseInt(value, 10) || fallback;
    else if (kind === 'int0') form[id] = value ?? fallback;
    else if (kind === 'bool') form[id] = fallback ? value !== false : Boolean(value);
    else if (kind === 'lines') form[id] = (Array.isArray(value) ? value : []).join('\n');
    else if (kind === 'checks') form[id] = [...(Array.isArray(value) ? value : fallback)];
    else form[id] = value || fallback;
  }
  return form;
}

/**
 * The body for PUT /api/webui from the panel access form: `port`, `bind` and `password` as the
 * inputs hold them, `clear` for the tick that removes the password, `https` for the HTTPS box when
 * the form has one. The tick sends an empty password; otherwise a password is sent only when one
 * was typed, and the stored one stays.
 */
export function accessUpdate(form) {
  const body = { port: parseInt(form.port, 10) || 8088, bind: form.bind.trim() };
  if (form.clear) body.password = '';
  else if (form.password !== '') body.password = form.password;
  if (form.https !== undefined) body.https = Boolean(form.https);
  return body;
}

/** The panel's address on `hostname` (as location.hostname gives it) with the scheme and port. */
export function panelAddress(https, hostname, port) {
  const host = hostname.includes(':') && !hostname.startsWith('[') ? `[${hostname}]` : hostname;
  return `${https ? 'https' : 'http'}://${host}:${port}/`;
}

/**
 * The settings for PUT /api/settings from the inputs' values, by input id (a boolean for a
 * checkbox, otherwise the input's value).
 */
export function formToSettings(form) {
  const settings = {};
  for (const [id, key, kind, fallback] of SETTING_FIELDS) {
    const value = form[id];
    if (kind === 'mbps') settings[key] = (parseInt(value, 10) || fallback) + ' Mbps';
    else if (kind === 'int') settings[key] = parseInt(value, 10) || fallback;
    else if (kind === 'int0') settings[key] = parseInt(value, 10) || 0;
    else if (kind === 'bool') settings[key] = Boolean(value);
    else if (kind === 'text') settings[key] = String(value).trim();
    else if (kind === 'lines') settings[key] = lines(value);
    else if (kind === 'checks') settings[key] = [...value];
    else settings[key] = value;
  }
  return settings;
}
