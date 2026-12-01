// The panel's own names for the routing presets. Pure; importing this module touches nothing.

const LABELS = new Map([
  ['ads', { name: '广告拦截', desc: '拦截广告与追踪域名' }],
  ['streaming', { name: '流媒体走代理', desc: 'Netflix/YouTube/Disney 等强制走节点' }],
  ['google', { name: 'Google 走代理', desc: 'Google 全系走节点' }],
  ['telegram', { name: 'Telegram 走代理', desc: 'Telegram 域名与 IP 走节点' }],
  ['apple_cn', { name: 'Apple 国内直连', desc: 'Apple 中国区资源直连' }],
  ['cn_direct', { name: '大陆直连(IP+域名)', desc: '中国大陆 IP 与域名直连（比默认更全）' }],
]);

/**
 * The name and description shown for a preset of the backend's preset_catalog ({key, name,
 * desc}). A key the panel has no label for is shown with the backend's own name and description.
 */
export function presetLabel(preset) {
  return LABELS.get(preset.key) || { name: preset.name || preset.key || '', desc: preset.desc || '' };
}
