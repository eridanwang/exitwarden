// What the node dialogs and the settings form send (web/js/nodefields.js, web/js/settingfields.js).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { FIELDS_BY_TYPE, TRANSPORTS, chainNode, fieldsFor, nodePatch, transportSupported } from '../../web/js/nodefields.js';
import {
  SETTING_FIELDS, accessUpdate, formToSettings, lines, panelAddress, settingsToForm,
} from '../../web/js/settingfields.js';

test('the edit dialog has fields for every protocol, and those of hysteria2 otherwise', () => {
  for (const type of ['hysteria2', 'vless', 'vmess', 'trojan', 'ss', 'tuic', 'http', 'socks5']) {
    const keys = fieldsFor(type).map(([key]) => key);
    assert.deepEqual(keys.slice(0, 3), ['name', 'server', 'port'], type);
    assert.equal(new Set(keys).size, keys.length, type);
  }
  assert.equal(fieldsFor('wireguard'), FIELDS_BY_TYPE.hysteria2);
  assert.equal(fieldsFor(undefined), FIELDS_BY_TYPE.hysteria2);
});

test('only transports the server renders for the protocol are accepted', () => {
  for (const ok of ['', 'tcp', 'ws', 'grpc', 'httpupgrade', ' WS ', 'h2', 'http', 'xhttp']) {
    assert.ok(transportSupported('vless', ok), ok);
  }
  for (const ok of ['h2', 'http']) assert.ok(transportSupported('vmess', ok), ok);
  assert.ok(!transportSupported('vmess', 'xhttp'));
  for (const bad of ['h2', 'http', 'xhttp']) assert.ok(!transportSupported('trojan', bad), bad);
  for (const bad of ['quic', 'kcp', 'splithttp']) assert.ok(!transportSupported('vless', bad), bad);
  assert.ok(transportSupported('ss', '') && !transportSupported('ss', 'ws'));
  assert.deepEqual(TRANSPORTS.trojan, ['tcp', 'ws', 'httpupgrade', 'grpc']);
});

test('the transport fields of the edit dialog name what each protocol has', () => {
  const keys = (type) => fieldsFor(type).map(([key]) => key);
  assert.ok(keys('vless').includes('xhttp_mode'));
  assert.ok(!keys('vmess').includes('xhttp_mode'));
  assert.match(fieldsFor('trojan').find(([key]) => key === 'network')[1], /tcp\/ws\/httpupgrade\/grpc\)/);
});

test('the edit dialog sends every field, with numbers and ALPN converted', () => {
  assert.deepEqual(nodePatch([['name', 'A'], ['port', '8443'], ['alter_id', '2'], ['alpn', ' h3, ,h2 '], ['sni', '']]),
    { name: 'A', port: 8443, alter_id: 2, alpn: ['h3', 'h2'], sni: '' });
  assert.deepEqual(nodePatch([['port', ''], ['alter_id', 'x'], ['alpn', '']]), { port: 443, alter_id: 0, alpn: [] });
});

test('a chained exit is named after its server unless it has a name', () => {
  const form = { type: 'socks5', name: ' ', server: ' 198.51.100.7 ', port: '', username: ' u ', password: ' p ',
    tls: false, skip: true, front: 'n1' };
  assert.deepEqual(chainNode(form), { type: 'socks5', name: '198.51.100.7', server: '198.51.100.7', port: 1080,
    username: 'u', password: ' p ', tls: false, skip_cert_verify: true, dialer_proxy: 'n1' });
  assert.equal(chainNode({ ...form, name: 'Home', port: '8080' }).name, 'Home');
  assert.equal(chainNode({ ...form, port: '8080' }).port, 8080);
});

test('the settings form has one input per setting and no mux switch', () => {
  const ids = SETTING_FIELDS.map(([id]) => id);
  const keys = SETTING_FIELDS.map(([, key]) => key);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(new Set(keys).size, keys.length);
  assert.ok(!keys.includes('mux_enabled'));
  assert.ok(!('mux_enabled' in formToSettings(settingsToForm({ mux_enabled: true }))));
});

test('a state without settings shows the defaults', () => {
  const form = settingsToForm({});
  assert.equal(form['set-up'], 20);
  assert.equal(form['set-port'], 7890);
  assert.equal(form['set-keepalive'], 30);
  assert.equal(form['set-tcpconc'], true);
  assert.equal(form['set-ksfirewall'], true);
  assert.equal(form['set-autoredirect'], true);
  assert.equal(form['set-killswitch'], false);
  assert.equal(form['set-stack'], 'system');
  assert.equal(form['set-fakeip'], '198.18.0.1/16');
  assert.equal(form['set-dns'], '');
  assert.equal(form['set-respectrules'], true);
  assert.equal(form['set-ipv6guard'], true);
  assert.equal(form['set-ksntp'], true);
  assert.equal(form['set-ksfails'], 2);
  assert.equal(form['set-exitipmin'], 10);
  assert.equal(form['set-udpfallback'], 'front');
  assert.equal(form['set-stun'], 'stun.l.google.com:19302');
});

test('settings go into the form and come back as the server stores them', () => {
  const settings = {
    default_up: '50 Mbps', default_down: '300 Mbps', mixed_port: 7891, auto_interval: 600, auto_tolerance: 80,
    keep_alive_interval: 0, keep_alive_idle: 0, tcp_concurrent: false, disable_proxy_udp: true, tun_stack: 'gvisor',
    log_level: 'info', ipv6: true, gateway_mode: true, allow_lan: true, kill_switch: true, kill_switch_interval: 45,
    kill_switch_firewall: false, fake_ip_range: '198.18.0.1/16',
    dns_nameservers: ['https://1.1.1.1/dns-query', '8.8.8.8'], dns_china: ['223.5.5.5'], tun_dns_hijack: [],
    tun_auto_redirect: false, dns_respect_rules: true,
    github_mirror: 'https://mirror.example/', external_controller: '127.0.0.1:9090', webhook_url: '',
    cloudflared_coexist: true,
    kill_switch_fails: 3, kill_switch_allow_ntp: false, kill_switch_probe_urls: ['http://probe.example/204'],
    kill_switch_failover: true, ipv6_guard: false, udp_fallback: 'reject', lan_domains: ['lan', 'corp'],
    lan_dns: '192.168.1.1', fake_ip_filter: ['+.example.org'], hosts: ['nas.example=192.168.1.5'],
    route_exclude: ['10.8.0.0/16'], exit_ip_check_minutes: 0, exit_ip_url: 'http://ip.example/',
    expected_exit: ['203.0.113.0/24'], stun_server: 'stun.example:3478',
    webhook_format: 'telegram', webhook_events: ['kill_switch', 'apply'], webhook_chat_id: '-100123',
  };
  const form = settingsToForm(settings);
  assert.equal(form['set-up'], 50);
  assert.equal(form['set-keepalive'], 0);                  // 0 is a value of its own here
  assert.equal(form['set-dns'], 'https://1.1.1.1/dns-query\n8.8.8.8');
  assert.deepEqual(formToSettings(form), settings);
});

test('values typed into the form are cleaned up', () => {
  const form = settingsToForm({});
  Object.assign(form, {
    'set-up': '', 'set-port': '0', 'set-keepalive': '', 'set-ksinterval': 'abc',
    'set-fakeip': ' 10.0.0.1/16 ', 'set-dns': ' 1.1.1.1 \n\n  8.8.8.8\n', 'set-hijack': '\n',
  });
  const settings = formToSettings(form);
  assert.equal(settings.default_up, '20 Mbps');
  assert.equal(settings.mixed_port, 7890);
  assert.equal(settings.keep_alive_interval, 0);
  assert.equal(settings.kill_switch_interval, 30);
  assert.equal(settings.fake_ip_range, '10.0.0.1/16');
  assert.deepEqual(settings.dns_nameservers, ['1.1.1.1', '8.8.8.8']);
  assert.deepEqual(settings.tun_dns_hijack, []);
  assert.deepEqual(lines(' a \r\nb'), ['a', 'b']);
});

test('the panel access form sends a password only when one is typed or removed', () => {
  assert.deepEqual(accessUpdate({ port: '9000', bind: ' 0.0.0.0 ', password: '', clear: false }),
    { port: 9000, bind: '0.0.0.0' });
  assert.deepEqual(accessUpdate({ port: '', bind: '127.0.0.1', password: 'secret', clear: false }),
    { port: 8088, bind: '127.0.0.1', password: 'secret' });
  assert.deepEqual(accessUpdate({ port: '8088', bind: '127.0.0.1', password: 'typed', clear: true }),
    { port: 8088, bind: '127.0.0.1', password: '' });
  assert.deepEqual(accessUpdate({ port: '8088', bind: '0.0.0.0', password: '', clear: false, https: true }),
    { port: 8088, bind: '0.0.0.0', https: true });
});

test('the address of the panel follows the scheme, and an IPv6 host gets brackets', () => {
  assert.equal(panelAddress(true, '192.168.1.50', 8088), 'https://192.168.1.50:8088/');
  assert.equal(panelAddress(false, 'pi.local', 9000), 'http://pi.local:9000/');
  assert.equal(panelAddress(true, '[fd00::5]', 8088), 'https://[fd00::5]:8088/');
  assert.equal(panelAddress(true, 'fd00::5', 8088), 'https://[fd00::5]:8088/');
});

test('the events to notify are a group of checkboxes that defaults to every event', () => {
  const form = settingsToForm({});
  assert.deepEqual(form['set-webhook-events'], ['subscription', 'kill_switch', 'exit_ip', 'apply']);
  assert.deepEqual(formToSettings({ ...form, 'set-webhook-events': [] }).webhook_events, []);
  assert.equal(form['set-webhook-format'], 'json');
});
