// The rule preview (web/js/classify.js): the cases in rule_cases.json, which the server's
// classify_rule is tested against as well (tests/test_web_rule_cases.py), and the preview line.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { RULE_TYPES, classifyRule, isIpOrCidr, previewRule, strip } from '../../web/js/classify.js';

const cases = JSON.parse(readFileSync(new URL('./rule_cases.json', import.meta.url), 'utf8'));

const NODES = [{ id: 'n1', name: 'Tokyo-01' }];
const line = (value, type, policy, node) => previewRule({ value, type, policy, node }, NODES);

test('every shared case classifies as the server classifies it', () => {
  assert.ok(cases.length > 50);
  for (const c of cases) {
    const expected = c.error ? { error: c.error } : { kind: c.rule[0], value: c.rule[1] };
    const name = `${JSON.stringify(c.value)} as ${JSON.stringify(c.type)}`;
    assert.deepEqual(classifyRule(c.value, c.type), expected, name);
  }
});

test('every type of the type select is one the server knows, or auto', () => {
  const known = new Set(cases.filter((c) => c.rule).map((c) => String(c.type).trim().toLowerCase()));
  for (const [value] of RULE_TYPES) assert.ok(value === 'auto' || known.has(value), value);
});

test('strip removes what Python strip removes, and keeps a byte order mark', () => {
  assert.equal(strip('\u0085\u001c\u3000 x \t\n\u2028'), 'x');
  assert.equal(strip('\ufeffx'), '\ufeffx');
  assert.equal(strip(null), '');
  assert.equal(strip(42), '42');
});

test('addresses and networks follow ipaddress', () => {
  for (const ok of ['0.0.0.0', '255.255.255.255', '1.2.3.4/32', '::', '::1/128', 'a:b:c:d:e:f:1:2',
    '::ffff:255.255.255.255', '1.2.3.0/255.255.255.0']) assert.ok(isIpOrCidr(ok), ok);
  for (const bad of ['', '1.2.3.4/33', '1.2.3.04', '1.2.3.4 ', '::1/129', '1::2::3', ':1:2:3:4:5:6:7',
    '1:2:3:4:5:6:7:8/', '1.2.3.4/+8', '1.2.3.4/-0', 'fe80::1%eth0']) assert.ok(!isIpOrCidr(bad), bad);
});

test('the preview line names the policy, or the node of a NODE rule', () => {
  assert.equal(line('github.com', 'auto', 'DIRECT'), 'DOMAIN-SUFFIX,github.com,DIRECT');
  assert.equal(line('github.com', 'auto', 'reject'), 'DOMAIN-SUFFIX,github.com,REJECT');
  assert.equal(line('github.com', 'auto'), 'DOMAIN-SUFFIX,github.com,PROXY');
  // The server writes PROXY for a policy it does not know.
  assert.equal(line('github.com', 'auto', 'other'), 'DOMAIN-SUFFIX,github.com,PROXY');
  assert.equal(line('netflix.com', 'auto', 'NODE', 'n1'), 'DOMAIN-SUFFIX,netflix.com,Tokyo-01');
  // A rule that has a node goes to it whatever its policy, as on the server.
  assert.equal(line('netflix.com', 'auto', 'PROXY', 'n1'), 'DOMAIN-SUFFIX,netflix.com,Tokyo-01');
});

test('only an IP-CIDR line gets no-resolve', () => {
  assert.equal(line('1.2.3.4', 'auto', 'DIRECT'), 'IP-CIDR,1.2.3.4/32,DIRECT,no-resolve');
  assert.equal(line('10.0.0.0/8', 'ip-cidr', 'NODE', 'n1'), 'IP-CIDR,10.0.0.0/8,Tokyo-01,no-resolve');
  assert.equal(line('CN', 'geoip', 'DIRECT'), 'GEOIP,CN,DIRECT');
});

test('the preview says what saving refuses and what the server leaves out', () => {
  assert.equal(line('a,b', 'auto'), '(非法取值 · 保存会被拒绝)');
  assert.equal(line('.', 'auto'), '(非法取值 · 保存会被拒绝)');
  assert.equal(line('example.com', 'ip-cidr'), '(非法 IP/CIDR · 保存会被拒绝)');
  assert.equal(line('x.com', 'auto', 'NODE', 'gone'), 'DOMAIN-SUFFIX,x.com,(节点缺失·会被忽略)');
  assert.equal(line('x.com', 'auto', 'NODE', ''), 'DOMAIN-SUFFIX,x.com,(节点缺失·会被忽略)');
});

test('a rule without a value has no preview', () => {
  assert.equal(line('', 'auto'), '');
  assert.equal(line(' \u3000', 'geoip'), '');
  assert.equal(previewRule({ type: 'auto' }, NODES), '');
});
