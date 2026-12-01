// How the tools tab shows the config diff and the rule tester's answer. Pure; importing this module
// touches nothing.

/** The class of a line of a unified diff: diff-head, diff-hunk, diff-add, diff-del or diff-same. */
export function diffClass(line) {
  if (line.startsWith('+++') || line.startsWith('---')) return 'diff-head';
  if (line.startsWith('@@')) return 'diff-hunk';
  if (line.startsWith('+')) return 'diff-add';
  if (line.startsWith('-')) return 'diff-del';
  return 'diff-same';
}

/** The lines of a unified diff as [class, text] pairs; the newline that ends the text adds none. */
export function diffLines(text) {
  const all = String(text || '').split('\n');
  if (all[all.length - 1] === '') all.pop();
  return all.map((line) => [diffClass(line), line]);
}

// A step's result: [row class, icon, label]. A rule that is not evaluated could match first, so it
// is shown as a warning.
const STEPS = {
  match: ['ok', 'check', '命中'],
  'no match': ['skip', 'dash', '未命中'],
  passed: ['skip', 'dash', '跳过'],
  'not evaluated': ['warn', 'alert', '未评估'],
};

/** How a step of the rule tester is shown: [row class, icon name, label]. */
export function stepLook(result) {
  return STEPS[result] || ['warn', 'alert', String(result)];
}

/** The line that sums up a rule tester answer. */
export function ruleSummary(answer) {
  const found = answer.match;
  let text = found
    ? `最先命中 ${found.line}，策略 ${found.policy}${found.exit ? `（当前出口 ${found.exit}）` : ''}`
    : '没有规则命中，mihomo 将直连（DIRECT）';
  if ((answer.steps || []).some((step) => step.result === 'not evaluated')) {
    text += '；前面有未评估的规则，它可能先命中';
  }
  return text;
}
