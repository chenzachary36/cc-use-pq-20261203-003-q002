import { applyStage } from '../changes/plan.js';
import { normalizeTopology } from '../policy/topology.js';

// 合成材料：一台逻辑终端 car-one 从旧接入网段 10.40.1.0/24 换到新网段 10.40.5.0/24；
// 交割后旧地址 10.40.1.21 被另一台终端 car-new 合法领用。全部标识均为合成数据。
export const OLD_ZONE = 'old-vehicle';
export const NEW_ZONE = 'new-vehicle';
export const OLD_ADDRESS = '10.40.1.21';
export const NEW_ADDRESS = '10.40.5.21';
export const DISPATCH_ADDRESS = '10.40.3.5';
export const BOOKING_ADDRESS = '10.40.2.9';
export const HANDOVER_ADDRESS = '10.40.4.8';
export const CUTOVER_AT = '2026-12-03T10:20:30.000Z';
export const CLAIM_FROM = '2026-12-03T11:00:00.000Z';
export const STORY_DAY = '2026-12-03';

export const migrationOperators = [
  { id: 'net-operator', role: 'network' },
  { id: 'security-reviewer', role: 'safety' },
  { id: 'field-observer', role: 'observer' }
];

// 原终端的承诺按逻辑端点 car-one 登记：端点编号跨快照不变，
// 因此它随 car-one 迁到新地址后承诺继续有效；新终端 car-new 不在任何承诺里。
export const migrationPromises = [
  { id: 'cart-dispatch', source: { endpoint: 'car-one' }, destination: { endpoint: 'dispatch' },
    protocol: 'tcp', port: 443, kind: 'required', reason: '同一逻辑终端换址后仍须到达调度入口' },
  { id: 'cart-clinic-isolated', source: { endpoint: 'car-one' }, destination: { endpoint: 'handover' },
    protocol: 'tcp', port: 443, kind: 'isolated', reason: '原终端在旧、新地址都不得触及交接网段' },
  { id: 'dispatch-handover', source: { endpoint: 'dispatch' }, destination: { endpoint: 'handover' },
    protocol: 'tcp', port: 443, kind: 'required', reason: '调度到接收站的既有承诺保持有效' },
  { id: 'booking-clinic-isolated', source: { endpoint: 'booking' }, destination: { zone: 'clinic' },
    protocol: 'tcp', port: 443, kind: 'isolated', reason: '公网预约侧与交接网段始终隔离' }
];

function rule(id, action, source, destination, extra = {}) {
  return { id, action, source, destination, protocol: 'tcp', ports: [443, 443], ...extra };
}

function zones() {
  return [
    { id: OLD_ZONE, network: '10.40.1.0/24', edge: 'radio' },
    { id: NEW_ZONE, network: '10.40.5.0/24', edge: 'radio' },
    { id: 'public', network: '10.40.2.0/24', edge: 'radio' },
    { id: 'operator', network: '10.40.3.0/24', edge: 'core' },
    { id: 'clinic', network: '10.40.4.0/24', edge: 'clinical-edge' }
  ];
}

function endpoints() {
  return [
    { id: 'car-one', zone: OLD_ZONE, address: OLD_ADDRESS },
    { id: 'booking', zone: 'public', address: BOOKING_ADDRESS },
    { id: 'dispatch', zone: 'operator', address: DISPATCH_ADDRESS },
    { id: 'handover', zone: 'clinic', address: HANDOVER_ADDRESS }
  ];
}

// S0 基线：防火墙同时预置旧地址与新地址的 /32 级许可和隔离规则，
// 使批准后的短暂并用在两个地址视图下都满足原承诺。
export function migrationTopology() {
  return normalizeTopology({
    zones: zones(),
    endpoints: endpoints(),
    devices: [
      {
        id: 'radio', active: true, peers: ['core'],
        routes: [{ network: '10.40.0.0/16', via: 'core', metric: 10 }],
        rules: [
          rule('cart-old-deny-clinic', 'deny', { network: `${OLD_ADDRESS}/32` }, { zone: 'clinic' }),
          rule('cart-old-allow-dispatch', 'allow', { network: `${OLD_ADDRESS}/32` }, { zone: 'operator' }, { track: true }),
          rule('cart-new-deny-clinic', 'deny', { network: `${NEW_ADDRESS}/32` }, { zone: 'clinic' }),
          rule('cart-new-allow-dispatch', 'allow', { network: `${NEW_ADDRESS}/32` }, { zone: 'operator' }, { track: true }),
          rule('booking-deny-clinic', 'deny', { zone: 'public' }, { zone: 'clinic' })
        ]
      },
      {
        id: 'core', active: true, peers: ['radio', 'clinical-edge'],
        routes: [
          { network: '10.40.1.0/24', via: 'radio', metric: 10 },
          { network: '10.40.2.0/24', via: 'radio', metric: 10 },
          { network: '10.40.5.0/24', via: 'radio', metric: 10 },
          { network: '10.40.4.0/24', via: 'clinical-edge', metric: 10 }
        ],
        rules: [
          rule('core-cart-old-dispatch', 'allow', { network: `${OLD_ADDRESS}/32` }, { zone: 'operator' }, { track: true }),
          rule('core-cart-new-dispatch', 'allow', { network: `${NEW_ADDRESS}/32` }, { zone: 'operator' }, { track: true }),
          rule('core-dispatch-clinic', 'allow', { zone: 'operator' }, { zone: 'clinic' }, { track: true })
        ]
      },
      {
        id: 'clinical-edge', active: true, peers: ['core'],
        routes: [{ network: '10.40.0.0/16', via: 'core', metric: 10 }],
        rules: [
          rule('edge-dispatch-clinic', 'allow', { zone: 'operator' }, { zone: 'clinic' }, { track: true })
        ]
      }
    ]
  });
}

// S1 交割快照：car-one 已落到新地址，旧地址上没有任何端点。
// 规则集合与 S0 相同（旧 /32 规则暂时保留但不再匹配任何端点）。
export function postHandoverTopology(base) {
  return applyStage(base, {
    id: 'confirm-cutover',
    reason: '确认终端在新网段完成连接',
    operations: [{ kind: 'move-endpoint', target: 'car-one', value: { zone: NEW_ZONE, address: NEW_ADDRESS } }]
  });
}

// S2 再分配快照：旧地址由新终端 car-new 合法领用；
// 同时删除原终端旧地址的 /32 许可与隔离规则，只保留 car-one 新地址的授权。
// car-new 没有任何针对调度的规则，首条匹配失败即默认阻断——不继承通行权。
export function reassignedTopology(postHandover) {
  const net = structuredClone(postHandover);
  net.endpoints.push({ id: 'car-new', zone: OLD_ZONE, address: OLD_ADDRESS });
  const radio = net.devices.find(device => device.id === 'radio');
  radio.rules = radio.rules.filter(item =>
    !['cart-old-deny-clinic', 'cart-old-allow-dispatch'].includes(item.id));
  const core = net.devices.find(device => device.id === 'core');
  core.rules = core.rules.filter(item => item.id !== 'core-cart-old-dispatch');
  return normalizeTopology(net);
}

// 晚到观察：提交发生在整个故事之后，但每条记录按其来源时间参与历史归属。
export function lateObservationSet() {
  return {
    observations: [
      { id: 'late-old-coexist', from: OLD_ADDRESS, to: DISPATCH_ADDRESS, protocol: 'tcp', port: 443,
        signal: 'delivered', observedAt: `${STORY_DAY}T10:05Z` },
      { id: 'late-new-coexist', from: NEW_ADDRESS, to: DISPATCH_ADDRESS, protocol: 'tcp', port: 443,
        signal: 'delivered', observedAt: `${STORY_DAY}T10:12:00.000Z` },
      { id: 'late-minute-cross', from: OLD_ADDRESS, to: DISPATCH_ADDRESS, protocol: 'tcp', port: 443,
        signal: 'delivered', observedAt: `${STORY_DAY}T10:20Z` },
      { id: 'late-release-gap', from: OLD_ADDRESS, to: DISPATCH_ADDRESS, protocol: 'tcp', port: 443,
        signal: 'delivered', observedAt: `${STORY_DAY}T10:25:00.000Z` },
      { id: 'late-after-reassign', from: OLD_ADDRESS, to: DISPATCH_ADDRESS, protocol: 'tcp', port: 443,
        signal: 'delivered', observedAt: `${STORY_DAY}T11:05Z` },
      { id: 'late-new-after-cutover', from: NEW_ADDRESS, to: DISPATCH_ADDRESS, protocol: 'tcp', port: 443,
        signal: 'delivered', observedAt: `${STORY_DAY}T10:30:00.000Z` },
      { id: 'late-new-terminal-clinic', from: OLD_ADDRESS, to: HANDOVER_ADDRESS, protocol: 'tcp', port: 443,
        signal: 'blocked', device: 'radio', observedAt: `${STORY_DAY}T11:10:00.000Z` }
    ]
  };
}

// 权利探针：若把新终端 car-new 也登记为调度承诺方，当前 S2 必须判失败，
// 证明旧地址再分配不继承原终端的通行权。
export function inheritanceProbeContracts() {
  return [
    ...migrationPromises,
    { id: 'probe-car-new-dispatch', source: { endpoint: 'car-new' },
      destination: { endpoint: 'dispatch' }, protocol: 'tcp', port: 443,
      kind: 'required', reason: '探针：新终端不得继承原终端调度通行权' }
  ];
}

export function transitionDocument(baseFingerprint) {
  return {
    id: 'migrate-car-one-07',
    terminal: 'car-one',
    base: baseFingerprint,
    reason: '车载终端更换接入网段，申请同一终端旧、新地址短暂并用后交割',
    oldAddress: OLD_ADDRESS,
    newAddress: NEW_ADDRESS,
    oldZone: OLD_ZONE,
    newZone: NEW_ZONE
  };
}

export function handoverDocument(topology) {
  return {
    cutoverAt: CUTOVER_AT,
    topology,
    reason: '现场确认 car-one 已通过新地址完成调度连接，旧地址释放'
  };
}

export function claimDocument(topology) {
  return {
    id: 'claim-car-new-old-address',
    address: OLD_ADDRESS,
    terminal: 'car-new',
    endpoint: 'car-new',
    from: CLAIM_FROM,
    transition: 'migrate-car-one-07',
    reason: '旧地址退役后合法分配给另一台合成终端 car-new',
    topology
  };
}
