// What the node dialogs ask for and what they send. Pure; importing this module touches nothing.

/**
 * The transports each protocol can be carried by, as the server renders them (proxies.TRANSPORTS):
 * h2 is HTTP/2, http is TCP with an HTTP header. A transport a protocol does not have would be
 * dialled as plain TCP and fail, so the edit dialog refuses it.
 */
export const TRANSPORTS = {
  vless: ['tcp', 'ws', 'httpupgrade', 'grpc', 'h2', 'http', 'xhttp'],
  vmess: ['tcp', 'ws', 'httpupgrade', 'grpc', 'h2', 'http'],
  trojan: ['tcp', 'ws', 'httpupgrade', 'grpc'],
};

const COMMON = [['name', '名称'], ['server', '服务器'], ['port', '端口', 'number']];
// The path and host are those of every transport that has them (ws, httpupgrade, h2, http, xhttp).
const transportFields = (type) => [['network', `传输(${TRANSPORTS[type].join('/')})`], ['ws_path', '路径(ws/h2/http 等)'],
  ['ws_host', 'Host(ws/h2/http 等)'], ['grpc_service_name', 'grpc 服务名']];
const ALPN = ['alpn', 'ALPN(逗号分隔,如 h3,h2)'];

/** The text fields of the edit dialog for each protocol, as [key, label, input type]. */
export const FIELDS_BY_TYPE = {
  hysteria2: [...COMMON, ['password', '密码'], ['sni', 'SNI'], ['ports', '端口跳跃(如 443-9000)'],
    ['obfs', '混淆(salamander/空)'], ['obfs_password', '混淆密码'], ['up', '上行(留空默认)'],
    ['down', '下行(留空默认)'], ALPN, ['fingerprint', '证书指纹(64位hex)'],
    ['pin_sha256', '公钥固定 pinSHA256(仅记录·mihomo 不强制)']],
  vless: [...COMMON, ['uuid', 'UUID'], ['sni', 'SNI'], ['flow', 'flow'], ['client_fingerprint', '指纹(chrome..)'],
    ['reality_pbk', 'reality 公钥'], ['reality_sid', 'reality shortId'], ALPN, ...transportFields('vless'),
    ['xhttp_mode', 'xhttp 模式(auto/packet-up/stream-up/stream-one)']],
  vmess: [...COMMON, ['uuid', 'UUID'], ['alter_id', 'alterId', 'number'], ['cipher', '加密(auto..)'],
    ['sni', 'SNI'], ALPN, ...transportFields('vmess')],
  trojan: [...COMMON, ['password', '密码'], ['sni', 'SNI'], ['client_fingerprint', '指纹'], ALPN,
    ...transportFields('trojan')],
  ss: [...COMMON, ['cipher', '加密方式'], ['password', '密码']],
  tuic: [...COMMON, ['uuid', 'UUID'], ['password', '密码'], ['sni', 'SNI'], ALPN,
    ['congestion', '拥塞控制(bbr)'], ['udp_relay_mode', 'UDP中继(native)']],
  http: [...COMMON, ['username', '用户名(可空)'], ['password', '密码(可空)'], ['sni', 'SNI(可空)']],
  socks5: [...COMMON, ['username', '用户名(可空)'], ['password', '密码(可空)']],
};

/** The fields of the edit dialog for a node of `type`; an unknown type gets those of hysteria2. */
export function fieldsFor(type) {
  return FIELDS_BY_TYPE[type] || FIELDS_BY_TYPE.hysteria2;
}

/** Protocols whose dialog has a TLS switch. */
export const TLS_TYPES = ['vless', 'vmess', 'trojan', 'http', 'socks5'];
/** Protocols that are chained exits: they dial out through a front node (dialer_proxy). */
export const CHAIN_TYPES = ['http', 'socks5'];
/**
 * Protocols with a UDP relay switch. hysteria2 and tuic carry UDP natively and have none; a
 * chained exit (http, socks5) never carries UDP, so it has none either.
 */
export const UDP_TYPES = ['vless', 'vmess', 'trojan', 'ss'];

/**
 * Whether the transport field's value is one the server renders for a node of `type` (an empty
 * value means tcp).
 */
export function transportSupported(type, value) {
  const transport = String(value).trim().toLowerCase();
  return transport === '' || (TRANSPORTS[type] || ['tcp']).includes(transport);
}

/**
 * The update for PUT /api/nodes/<id> from the edit dialog's text fields, given as [key, value]
 * pairs. Every field is sent, an empty one included, so that a field can be cleared; the server
 * has a default for an empty value. The port falls back to 443 and alterId to 0; ALPN is a
 * comma-separated list.
 */
export function nodePatch(fields) {
  const patch = {};
  for (const [key, value] of fields) {
    if (key === 'port') patch.port = parseInt(value, 10) || 443;
    else if (key === 'alter_id') patch.alter_id = parseInt(value, 10) || 0;
    else if (key === 'alpn') patch.alpn = value.split(',').map((x) => x.trim()).filter(Boolean);
    else patch[key] = value;
  }
  return patch;
}

/**
 * The node for POST /api/nodes from the chained-exit dialog. `form` holds the dialog's values:
 * type, name, server, port, username and password as strings, tls and skip as booleans, front as
 * the id of the front node. A missing name is the server's address; a missing port is 1080.
 */
export function chainNode(form) {
  const server = form.server.trim();
  return {
    type: form.type,
    name: form.name.trim() || server,
    server,
    port: parseInt(form.port, 10) || 1080,
    username: form.username.trim(),
    password: form.password,
    tls: form.tls,
    skip_cert_verify: form.skip,
    dialer_proxy: form.front,
  };
}
