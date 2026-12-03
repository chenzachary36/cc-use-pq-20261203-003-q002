import { ip } from '../policy/address.js';
import { array, id, indexed, must, number, object, options, sourceTime } from '../policy/values.js';
import { normalizeTopology } from '../policy/topology.js';
import { review } from './review.js';

// 归属判定的三种业务结论：
//  old-device          采集时刻该地址仍由原终端的旧绑定占用（交割点之前）
//  continued-terminal  同一经批准的逻辑终端在过渡期间使用新地址（或交割后继续使用）
//  new-device          释放后的旧地址已由另一台新终端合法领用
//  insufficient        时间过粗跨过交割点、处于释放空档、地址无登记或证据冲突
export const ATTRIBUTIONS = ['old-device', 'continued-terminal', 'new-device', 'insufficient'];

const signals = ['delivered', 'blocked', 'no-response'];

function attributionRecord(raw) {
  object(raw, ['id', 'from', 'to', 'protocol', 'port', 'signal', 'observedAt'], ['device']);
  const stamp = sourceTime(raw.observedAt);
  const signal = options(raw.signal, signals);
  must((signal === 'blocked') === (raw.device !== undefined), 'incomplete_observation',
    '只有确定记录到显式阻断时才填写观察节点');
  // 历史归属按采集时的实际地址判定：记录里必须是 IPv4 字面量，
  // 不接受端点编号——端点与地址的当前绑定正是不能替历史选择的东西。
  const from = ip(raw.from);
  const to = ip(raw.to);
  return {
    id: id(raw.id),
    from: raw.from,
    to: raw.to,
    fromNumber: from,
    toNumber: to,
    protocol: options(raw.protocol, ['tcp', 'udp']),
    port: number(raw.port, 1, 65535),
    signal,
    observedAt: raw.observedAt,
    time: stamp,
    device: raw.device === undefined ? null : id(raw.device)
  };
}

export function normalizeAttributionSet(raw) {
  object(raw, ['observations'], ['from', 'until']);
  let window = null;
  if (raw.from !== undefined || raw.until !== undefined) {
    must(raw.from !== undefined && raw.until !== undefined, 'bad_observation_window',
      '观察窗口需要同时给出 from 与 until');
    const from = sourceTime(raw.from);
    const until = sourceTime(raw.until);
    must(until.start >= from.start && until.start - from.start <= 48 * 3600 * 1000,
      'bad_observation_window', '观察窗口最多 48 小时');
    window = { from: raw.from, until: raw.until, start: from.start, end: until.end };
  }
  const observations = array(raw.observations, 500, attributionRecord, 1);
  indexed(observations);
  if (window) {
    for (const record of observations) {
      must(record.time.start >= window.start && record.time.start < window.end,
        'observation_outside_window', '观察记录不在登记时段内');
    }
  }
  return { window, observations };
}

// 由已登记的过渡与领用事实构造地址占用区间。区间为半开 [from, until)，
// null 表示早于记录起点或尚未结束。
export function buildTimeline(facts) {
  const byAddress = new Map();
  for (const fact of facts) {
    must(typeof fact.address === 'string', 'bad_ownership_fact', '归属事实缺少地址');
    if (!byAddress.has(fact.address)) byAddress.set(fact.address, []);
    byAddress.get(fact.address).push(fact);
  }
  for (const intervals of byAddress.values()) {
    intervals.sort((a, b) => (a.from ?? -Infinity) - (b.from ?? -Infinity)
      || (a.until ?? Infinity) - (b.until ?? Infinity));
  }
  return byAddress;
}

function iso(millis) {
  return millis === null || millis === undefined ? null : new Date(millis).toISOString();
}

function intervalView(fact) {
  return {
    owner: fact.owner, endpoint: fact.endpoint ?? fact.owner, kind: fact.kind,
    source: fact.source ?? null, transition: fact.transition ?? null, claim: fact.claim ?? null,
    from: iso(fact.from), until: iso(fact.until), snapshot: fact.snapshot ?? null
  };
}

function boundariesInBucket(intervals, bucket) {
  const boundaries = [];
  const seen = new Set();
  for (const fact of intervals) {
    const push = (at, change) => {
      if (at === null || at === undefined) return;
      if (at >= bucket.start && at < bucket.end && !seen.has(at + change.kind)) {
        seen.add(at + change.kind);
        boundaries.push({ at: iso(at), millis: at, ...change });
      }
    };
    push(fact.until, { kind: 'release', boundary: fact.kind === 'baseline' ? 'handover' : 'interval_end',
      address: fact.address, owner: fact.owner, source: fact.source });
    push(fact.from, { kind: 'claim', boundary: fact.kind, address: fact.address,
      owner: fact.owner, source: fact.source });
  }
  return boundaries.sort((a, b) => a.millis - b.millis);
}

function overlapping(intervals, bucket) {
  return intervals.filter(fact => {
    const start = fact.from ?? -Infinity;
    const end = fact.until ?? Infinity;
    return start < bucket.end && end > bucket.start;
  }).map(intervalView);
}

function ownerVerdict(kind) {
  if (kind === 'baseline') return 'old-device';
  if (kind === 'migrated') return 'continued-terminal';
  if (kind === 'reassigned') return 'new-device';
  return 'insufficient';
}

// 纯归属判定：只使用采集时间与登记的占用时间线，不读取“当前拓扑登记”。
export function attributeRecord(record, timeline) {
  const bucket = record.time;
  const intervals = timeline.get(record.from) ?? [];
  const base = {
    observation: record.id, address: record.from, to: record.to,
    protocol: record.protocol, port: record.port, signal: record.signal,
    observedAt: record.observedAt, timePrecision: bucket.precision,
    bucket: [iso(bucket.start), iso(bucket.end)]
  };

  const boundaries = boundariesInBucket(intervals, bucket);
  if (bucket.precision !== 'millis' && boundaries.length > 0) {
    const handover = boundaries.find(item => item.boundary === 'handover');
    return {
      ...base, attribution: 'insufficient', chosen: null,
      reason: handover ? 'minute_crosses_handover' : 'coarse_time_crosses_boundary',
      message: '来源时间只到分钟/秒且覆盖归属交割边界，不能凭当前登记替历史选择一方',
      boundaries, candidates: overlapping(intervals, bucket), ownership: null, commitment: null
    };
  }

  const at = bucket.start;
  const fact = intervals.find(item => (item.from ?? -Infinity) <= at && (item.until ?? Infinity) > at);
  if (!fact) {
    const released = intervals.some(item => item.until !== null && item.until <= at);
    const claimed = intervals.some(item => item.from !== null && item.from <= at);
    return {
      ...base, attribution: 'insufficient', chosen: null,
      reason: released && !claimed ? 'ownership_gap' : 'ownership_unknown',
      message: released && !claimed ? '地址已释放但尚未登记新终端领用，采集时刻归属无记录'
        : '该地址在采集时刻没有可核对的归属记录',
      boundaries, candidates: overlapping(intervals, bucket), ownership: null, commitment: null
    };
  }

  return {
    ...base, attribution: ownerVerdict(fact.kind), chosen: fact.owner,
    reason: 'ownership_interval_match',
    boundaries, candidates: overlapping(intervals, bucket),
    ownership: intervalView(fact), commitment: null
  };
}

function tuple(endpointFrom, endpointTo, record) {
  return [endpointFrom, endpointTo, record.protocol, record.port].join('/');
}

function classifyAgainst(record, key, predictions) {
  if (!predictions || predictions.length === 0) {
    return { status: 'outside_contract', evidence: [] };
  }
  if (record.signal === 'no-response') return { status: 'inconclusive', evidence: [] };
  const relevant = [];
  for (const item of predictions) {
    const expected = item.forward.result;
    let agrees = false;
    if (record.signal === 'delivered') {
      agrees = expected === 'delivered' && item.outcome !== 'return_failed';
    } else {
      agrees = expected === 'blocked' && item.forward.at === record.device;
    }
    relevant.push({ contract: item.contract, kind: item.kind, outcome: item.outcome,
      agrees, at: item.forward.at });
  }
  return { status: relevant.every(entry => entry.agrees) ? 'confirmed' : 'drift', evidence: relevant };
}

// 高层入口：归属之后，用归属区间对应的历史快照核对该通信记录与承诺预测。
// 证据不足的记录不选择任何快照，避免用当前登记倒推历史。
export function attributeEvidenceReport(raw, deps) {
  const set = normalizeAttributionSet(raw);
  const timeline = buildTimeline(deps.facts ?? []);
  const reviewCache = new Map();
  const byFlowCache = new Map();

  function predictionsFor(snapshot, record, ownership) {
    if (!snapshot || !deps.loadTopology || !deps.promised) return null;
    if (!reviewCache.has(snapshot)) {
      const net = normalizeTopology(deps.loadTopology(snapshot));
      reviewCache.set(snapshot, review(net, deps.promised));
      const byFlow = new Map();
      for (const entry of reviewCache.get(snapshot).findings) {
        if (!entry.flow) continue;
        const key = tuple(entry.flow.from, entry.flow.to, entry.flow);
        if (!byFlow.has(key)) byFlow.set(key, []);
        byFlow.get(key).push(entry);
      }
      byFlowCache.set(snapshot, byFlow);
    }
    const net = normalizeTopology(deps.loadTopology(snapshot));
    const src = net.endpoints.find(item => item.address === record.from);
    const dst = net.endpoints.find(item => item.address === record.to);
    if (!src || !dst) return { key: null, predictions: [] };
    const key = tuple(src.id, dst.id, record);
    return { key, predictions: byFlowCache.get(snapshot).get(key) ?? [] };
  }

  const results = set.observations.map(record => {
    const result = attributeRecord(record, timeline);
    if (result.attribution === 'insufficient' || !result.ownership?.snapshot) {
      result.commitment = result.attribution === 'insufficient'
        ? { status: 'unresolved', reason: result.reason } : { status: 'unresolved', reason: 'no_snapshot' };
      return result;
    }
    const linked = predictionsFor(result.ownership.snapshot, record, result.ownership);
    if (!linked || !linked.key) {
      result.commitment = { status: 'endpoint_unresolved', snapshot: result.ownership.snapshot };
      return result;
    }
    result.flow = linked.key;
    result.commitment = { snapshot: result.ownership.snapshot, flow: linked.key,
      ...classifyAgainst(record, linked.key, linked.predictions) };
    return result;
  });

  const counts = { 'old-device': 0, 'continued-terminal': 0, 'new-device': 0, insufficient: 0 };
  const commitmentState = new Map();
  for (const result of results) {
    counts[result.attribution] += 1;
    const commit = result.commitment;
    if (commit?.evidence) {
      for (const entry of commit.evidence) {
        const current = commitmentState.get(entry.contract) ?? { contract: entry.contract, kind: entry.kind,
          confirmed: 0, drift: 0, inconclusive: 0, outside: 0 };
        if (commit.status === 'confirmed') current.confirmed += 1;
        else if (commit.status === 'drift') current.drift += 1;
        else if (commit.status === 'inconclusive') current.inconclusive += 1;
        else current.outside += 1;
        commitmentState.set(entry.contract, current);
      }
    }
  }

  const timelineView = [...timeline.entries()].map(([address, intervals]) =>
    ({ address, intervals: intervals.map(intervalView) }));

  return {
    window: set.window ? [set.window.from, set.window.until] : null,
    timeline: timelineView,
    results,
    counts,
    commitments: [...commitmentState.values()].map(item => ({
      ...item,
      state: item.drift > 0 ? 'drift' : item.confirmed > 0 ? 'supported'
        : item.inconclusive > 0 ? 'inconclusive' : 'unobserved'
    }))
  };
}
