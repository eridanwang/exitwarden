// The rule preview: the mihomo rule line that the server writes for a routing rule. It follows
// classify_rule and rule_to_mihomo in the server's config_gen.py, and the address syntax of
// Python's ipaddress module that they rely on, so that the "生成规则" column shows what saving and
// applying will produce. tests/web/rule_cases.json holds cases that both sides are tested
// against. Pure functions; importing this module touches nothing.

/** The rule types of the type select, as [value, label]. */
export const RULE_TYPES = [
  ['auto', '自动判别'], ['domain-suffix', '域名后缀'], ['domain', '精确域名'],
  ['domain-keyword', '关键词'], ['domain-wildcard', '通配符'], ['ip-cidr', 'IP段'],
  ['geoip', 'GEOIP'], ['geosite', 'GEOSITE'], ['process-name', '进程名'],
];

// The characters for which Python's str.isspace() is true: what str.strip() removes and what \s
// matches in the server's patterns. JavaScript's trim() and \s use a slightly different set.
const SPACE = '\\t\\n\\v\\f\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const OUTER_SPACE = new RegExp(`^[${SPACE}]+|[${SPACE}]+$`, 'g');
const ANY_SPACE = new RegExp(`[${SPACE}]`);

/** `value` as a string without leading and trailing whitespace, as Python's str.strip() gives it. */
export function strip(value) {
  return String(value == null ? '' : value).replace(OUTER_SPACE, '');
}

// ----------------------------------------------------------------- addresses, as ipaddress reads them

/**
 * The value of a dotted-quad IPv4 address, or null where ipaddress refuses it. Each of the four
 * octets has one to three ASCII digits, no leading zero and a value of at most 255.
 */
function ipv4Value(text) {
  const octets = text.split('.');
  if (octets.length !== 4) return null;
  let value = 0;
  for (const octet of octets) {
    if (!/^[0-9]{1,3}$/.test(octet) || (octet.length > 1 && octet[0] === '0')) return null;
    const n = Number(octet);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

const HEXTET = /^[0-9a-fA-F]{1,4}$/;

/**
 * Whether ipaddress accepts `text` as an IPv6 address. Its groups are split at ':'; an IPv4
 * address in the last group stands for two groups. One empty group between the ends ('::') stands
 * for one or more zero groups, and an empty first or last group is allowed only as part of it.
 * Without '::' there are exactly eight groups. Every group that is not empty has one to four hex
 * digits. A scope id (%eth0) is not accepted here: classifyRule removes it beforehand.
 */
function isIPv6(text) {
  const groups = text.split(':');
  if (groups.length < 3) return false;
  if (groups[groups.length - 1].includes('.')) {
    if (ipv4Value(groups.pop()) === null) return false;
    groups.push('0', '0');
  }
  if (groups.length > 9) return false;
  let gap = -1;
  for (let i = 1; i < groups.length - 1; i++) {
    if (groups[i] === '') {
      if (gap !== -1) return false;
      gap = i;
    }
  }
  let head = groups.length;     // groups before the gap
  let tail = 0;                 // groups after it
  if (gap !== -1) {
    head = gap;
    tail = groups.length - gap - 1;
    if (groups[0] === '') {
      head -= 1;
      if (head) return false;
    }
    if (groups[groups.length - 1] === '') {
      tail -= 1;
      if (tail) return false;
    }
    if (head + tail > 7) return false;
  } else if (groups.length !== 8) {
    return false;
  }
  return groups.slice(0, head).every((g) => HEXTET.test(g))
    && groups.slice(groups.length - tail).every((g) => HEXTET.test(g));
}

/** Whether `text` is a prefix length as ipaddress reads one: ASCII digits, at most `max`. */
function isPrefixLength(text, max) {
  return /^[0-9]+$/.test(text) && Number(text) <= max;
}

/**
 * Whether `text` is an IPv4 mask in dotted form, which ipaddress accepts after the '/' of an
 * IPv4 network: a netmask (ones, then zeros) or a hostmask (zeros, then ones).
 */
function isDottedMask(text) {
  const value = ipv4Value(text);
  if (value === null) return false;
  const bits = value.toString(2).padStart(32, '0');
  return /^1*0*$/.test(bits) || /^0*1*$/.test(bits);
}

/**
 * Whether the server's _is_ip_or_cidr accepts `text`: an IPv4 or IPv6 address, or, with a '/',
 * a network as ipaddress.ip_network(text, strict=False) reads it. Host bits may be set.
 */
export function isIpOrCidr(text) {
  if (!text.includes('/')) return ipv4Value(text) !== null || isIPv6(text);
  const parts = text.split('/');
  if (parts.length !== 2) return false;
  const [address, mask] = parts;
  if (ipv4Value(address) !== null) return isPrefixLength(mask, 32) || isDottedMask(mask);
  return isIPv6(address) && isPrefixLength(mask, 128);
}

/** An address with the prefix length that makes it a single-host network. */
function hostNetwork(address) {
  return address + (ipv4Value(address) !== null ? '/32' : '/128');
}

// ----------------------------------------------------------------- classification

const EXPLICIT_TYPES = new Map([
  ['domain', 'DOMAIN'], ['domain-suffix', 'DOMAIN-SUFFIX'], ['suffix', 'DOMAIN-SUFFIX'],
  ['domain-keyword', 'DOMAIN-KEYWORD'], ['keyword', 'DOMAIN-KEYWORD'],
  ['domain-wildcard', 'DOMAIN-WILDCARD'], ['wildcard', 'DOMAIN-WILDCARD'],
  ['ip-cidr', 'IP-CIDR'], ['ip', 'IP-CIDR'], ['geoip', 'GEOIP'], ['geosite', 'GEOSITE'],
  ['process-name', 'PROCESS-NAME'],
]);
const DOMAIN_KINDS = new Set(['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-WILDCARD']);

// An IPv6 literal in brackets, with an optional prefix. \p{Nd} is what Python's \d matches.
const BRACKETED = /^\[([0-9A-Fa-f:]+)\](\/\p{Nd}+)?$/u;

/**
 * The mihomo rule type and value that the server makes of a rule's value and type, as
 * {kind, value}. Where the server's classify_rule raises, {error} names the reason instead:
 * 'invalid' for a comma, or whitespace outside a process name (mihomo splits rule lines at
 * commas); 'ip' for an explicit IP type whose value is no address or network; 'empty' for a
 * domain type without a value. An unknown type is detected from the value, as with 'auto'.
 */
export function classifyRule(value, type) {
  let v = strip(value);
  const t = strip(type || 'auto').toLowerCase();
  if (v.includes(',') || (t !== 'process-name' && ANY_SPACE.test(v))) return { error: 'invalid' };
  const bracketed = BRACKETED.exec(v);
  if (bracketed) v = bracketed[1] + (bracketed[2] || '');
  // An IPv6 zone id (fe80::1%eth0) is dropped when what remains is an address, since mihomo
  // refuses it; a domain or keyword that contains '%' is left alone.
  if (v.includes('%')) {
    const unzoned = v.replace(/%[^/]+/g, '');
    if (isIpOrCidr(unzoned)) v = unzoned;
  }
  const kind = EXPLICIT_TYPES.get(t);
  if (kind === 'IP-CIDR') {
    if (!isIpOrCidr(v)) return { error: 'ip' };
    return { kind, value: v.includes('/') ? v : hostNetwork(v) };
  }
  if (kind) return DOMAIN_KINDS.has(kind) && !v ? { error: 'empty' } : { kind, value: v };

  if (isIpOrCidr(v)) return { kind: 'IP-CIDR', value: v.includes('/') ? v : hostNetwork(v) };
  // *.cn matches cn and its subdomains, as DOMAIN-SUFFIX,cn. With nothing after the prefix (*.)
  // or a wildcard left in it (*.*), the whole value is a DOMAIN-WILDCARD.
  if (v.startsWith('*.')) {
    const suffix = v.slice(2);
    if (suffix && !suffix.includes('*') && !suffix.includes('?')) {
      return { kind: 'DOMAIN-SUFFIX', value: suffix };
    }
    return { kind: 'DOMAIN-WILDCARD', value: v };
  }
  if (v.includes('*') || v.includes('?')) return { kind: 'DOMAIN-WILDCARD', value: v };
  if (v.startsWith('.')) return v.length > 1 ? { kind: 'DOMAIN-SUFFIX', value: v.slice(1) } : { error: 'empty' };
  if (!v) return { error: 'empty' };
  return { kind: v.includes('.') ? 'DOMAIN-SUFFIX' : 'DOMAIN-KEYWORD', value: v };
}

// ----------------------------------------------------------------- the preview line

const REFUSED = {
  invalid: '(非法取值 · 保存会被拒绝)',
  empty: '(非法取值 · 保存会被拒绝)',
  ip: '(非法 IP/CIDR · 保存会被拒绝)',
};
const MISSING_NODE = '(节点缺失·会被忽略)';
const POLICIES = new Set(['DIRECT', 'PROXY', 'REJECT']);

/**
 * The line shown in the "生成规则" column for `rule` ({value, type, policy, node}); '' while the
 * value is empty. A value that saving refuses shows a marker saying so. A rule that names a node
 * goes to that node, shown by the name in `nodes`; when the node does not exist the server leaves
 * the rule out, and the marker says that. The config itself uses each node's deduplicated
 * display name, which the config preview on the tools tab shows.
 */
export function previewRule(rule, nodes) {
  if (!strip(rule.value)) return '';
  const c = classifyRule(rule.value, rule.type);
  if (c.error) return REFUSED[c.error];
  const suffix = c.kind === 'IP-CIDR' ? ',no-resolve' : '';
  const policy = strip(rule.policy == null ? 'PROXY' : rule.policy).toUpperCase();
  if (policy === 'NODE' || rule.node) {
    const node = (nodes || []).find((n) => n.id === rule.node);
    return `${c.kind},${c.value},${node ? node.name : MISSING_NODE}${suffix}`;
  }
  return `${c.kind},${c.value},${POLICIES.has(policy) ? policy : 'PROXY'}${suffix}`;
}
