import { contains, ip, prefix } from '../policy/address.js';
import { checkHash, date, description, digest, id, must, object } from '../policy/values.js';
import { normalizeTopology } from '../policy/topology.js';
import { lostCoverage } from '../verification/invariants.js';
import { review } from '../verification/review.js';
import { applyStage } from './plan.js';

// 过渡登记：一个逻辑终端（基线拓扑中的端点编号，跨快照保持同一 id）
// 经批准后在一段过渡期内同时使用旧地址与新地址。
export function normalizeTransition(raw) {
  object(raw, ['id', 'terminal', 'base', 'reason', 'oldAddress', 'newAddress'], ['oldZone', 'newZone']);
  const doc = {
    id: id(raw.id),
    terminal: id(raw.terminal),
    base: checkHash(raw.base),
    reason: description(raw.reason),
    oldAddress: raw.oldAddress,
    newAddress: raw.newAddress
  };
  ip(doc.oldAddress);
  ip(doc.newAddress);
  must(doc.oldAddress !== doc.newAddress, 'same_address', '旧地址与新地址不能相同');
  if (raw.oldZone !== undefined) doc.oldZone = id(raw.oldZone);
  if (raw.newZone !== undefined) doc.newZone = id(raw.newZone);
  return doc;
}

// 交割确认：安全交割点必须给到三位毫秒的精确瞬间，
// 这样观察员只到分钟的来源时间跨过它时才能被保守判为证据不足。
export function normalizeHandover(raw) {
  object(raw, ['cutoverAt', 'topology', 'reason']);
  const cutoverMillis = date(raw.cutoverAt);
  const topology = normalizeTopology(raw.topology);
  return { cutoverAt: raw.cutoverAt, cutoverMillis, topology, reason: description(raw.reason) };
}

// 旧地址再分配（新终端合法领用）。topology 与已登记 snapshot 二选一。
export function normalizeClaim(raw) {
  object(raw, ['id', 'address', 'terminal', 'endpoint', 'from', 'reason'],
    ['transition', 'topology', 'snapshot']);
  const doc = {
    id: id(raw.id),
    address: raw.address,
    terminal: id(raw.terminal),
    endpoint: id(raw.endpoint),
    from: raw.from,
    fromMillis: date(raw.from),
    reason: description(raw.reason)
  };
  ip(doc.address);
  if (raw.transition !== undefined) doc.transition = id(raw.transition);
  if (raw.snapshot !== undefined) doc.snapshot = checkHash(raw.snapshot);
  if (raw.topology !== undefined) doc.topology = normalizeTopology(raw.topology);
  return doc;
}

export function moveEndpointView(net, terminalId, zone, address) {
  return applyStage(net, {
    id: 'transition-address-view',
    reason: '换址过渡的新地址视图',
    operations: [{ kind: 'move-endpoint', target: terminalId, value: { zone, address } }]
  });
}

function failedRows(report, vanished) {
  return report.findings.filter(item => !item.pass).concat(vanished).map(item => ({
    contract: item.contract, kind: item.kind, outcome: item.outcome,
    flow: item.flow ?? null
  }));
}

// 纯预检：分别核对旧地址视图与新地址视图下，原承诺是否仍然成立，
// 并保留初始展开的关键组合，防止换址后覆盖静默缩小。
export function inspectTransition(baseRaw, promised, doc) {
  const base = normalizeTopology(baseRaw);
  must(digest(base) === doc.base, 'base_mismatch', '过渡引用的基线指纹与快照不符');
  const endpoints = new Map(base.endpoints.map(item => [item.id, item]));
  const zones = new Map(base.zones.map(item => [item.id, item]));
  const terminal = endpoints.get(doc.terminal);
  must(terminal, 'unknown_terminal', '过渡终端不是基线拓扑中已登记的端点');
  must(terminal.address === doc.oldAddress, 'address_mismatch',
    '登记的旧地址与该终端在基线中的绑定不一致');

  const newNumber = ip(doc.newAddress);
  const containing = base.zones.find(zone => contains(prefix(zone.network), newNumber));
  must(containing, 'new_address_outside_zone', '新地址不在任何已登记分区内');
  if (doc.newZone !== undefined) {
    must(zones.has(doc.newZone) && doc.newZone === containing.id, 'new_zone_mismatch',
      '声明的新分区与新地址所在分区不一致');
  }
  must(!base.endpoints.some(item => item.address === doc.newAddress), 'address_in_use',
    '新地址已被基线中的其他端点占用');
  if (doc.oldZone !== undefined) must(doc.oldZone === terminal.zone, 'old_zone_mismatch',
    '声明的旧分区与终端当前分区不一致');

  const initial = review(base, promised);
  const newView = moveEndpointView(base, doc.terminal, containing.id, doc.newAddress);
  const newReport = review(newView, promised);
  const vanishedNew = lostCoverage(initial, newReport);
  const oldPass = initial.pass;
  const newPass = newReport.pass && vanishedNew.length === 0;
  const oldFingerprint = digest(base);
  const newFingerprint = digest(newView);
  const candidate = digest({
    kind: 'transition-review', id: doc.id, base: doc.base,
    oldView: oldFingerprint, newView: newFingerprint
  });
  return {
    id: doc.id,
    base: doc.base,
    terminal: doc.terminal,
    oldAddress: doc.oldAddress,
    newAddress: doc.newAddress,
    oldZone: terminal.zone,
    newZone: containing.id,
    oldView: {
      fingerprint: oldFingerprint, pass: oldPass, counts: initial.counts,
      failures: failedRows(initial, [])
    },
    newView: {
      fingerprint: newFingerprint, pass: newPass, counts: newReport.counts,
      failures: failedRows(newReport, vanishedNew)
    },
    coexistPass: oldPass && newPass,
    candidate
  };
}

export function transitionViews(baseRaw, doc, review) {
  const base = normalizeTopology(baseRaw);
  const newView = moveEndpointView(base, doc.terminal, review.newZone, doc.newAddress);
  return { oldView: base, newView };
}

// 把已办理的过渡与领用记录折叠成地址占用时间线事实。
// 只有已批准的过渡才授权新地址；交割边界来自安全员/网管确认的精确交割点。
export function buildOwnershipFacts(transitions, claims) {
  const facts = [];
  for (const row of transitions) {
    const doc = row.document;
    const progress = row.progress;
    const approved = progress.status === 'approved' || progress.status === 'handed-over';
    facts.push({
      address: doc.oldAddress, owner: doc.terminal, endpoint: doc.terminal,
      kind: 'baseline', from: null, until: progress.handover?.cutoverMillis ?? null,
      source: doc.id, transition: doc.id, snapshot: doc.base
    });
    if (approved) {
      facts.push({
        address: doc.newAddress, owner: doc.terminal, endpoint: doc.terminal,
        kind: 'migrated', from: progress.approvedAtMillis ?? null, until: null,
        source: doc.id, transition: doc.id,
        snapshot: progress.handover?.snapshot ?? row.review?.newView?.fingerprint ?? null
      });
    }
  }
  for (const row of claims) {
    const doc = row.document;
    facts.push({
      address: doc.address, owner: doc.terminal, endpoint: doc.endpoint,
      kind: 'reassigned', from: doc.fromMillis, until: null,
      source: doc.id, claim: doc.id, transition: doc.transition ?? null,
      snapshot: doc.snapshot ?? null
    });
  }
  return facts;
}

export function publicTransition(row) {
  return { id: row.document.id, ...row.document, review: row.review, ...row.progress };
}

export function publicClaim(row) {
  return { ...row.document };
}

// 扫描留存快照，列出同一逻辑端点编号在各拓扑版本中的地址绑定。
export function terminalBindings(db, terminalId) {
  const rows = db.all('SELECT fingerprint,document FROM snapshots ORDER BY rowid');
  const bindings = [];
  for (const row of rows) {
    let net;
    try {
      net = normalizeTopology(JSON.parse(row.document));
    } catch {
      continue;
    }
    const endpoint = net.endpoints.find(item => item.id === terminalId);
    if (endpoint) {
      bindings.push({ fingerprint: row.fingerprint, zone: endpoint.zone, address: endpoint.address });
    }
  }
  return bindings;
}
