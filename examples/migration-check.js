import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../policy/values.js';
import {
  CUTOVER_AT,
  CLAIM_FROM,
  NEW_ADDRESS,
  OLD_ADDRESS,
  claimDocument,
  handoverDocument,
  inheritanceProbeContracts,
  lateObservationSet,
  migrationOperators,
  migrationPromises,
  migrationTopology,
  postHandoverTopology,
  reassignedTopology,
  transitionDocument
} from './migration-scenario.js';

// 用公开 CLI 走完：登记过渡 -> 安全员批准 -> 确认交割 -> 旧地址再分配
// -> 晚到观察归属 -> 现有 status/inspect/evidence/terminal/history/verify 客户端核对。
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const folder = mkdtempSync(join(tmpdir(), 'migration-check-'));
const db = join(folder, 'migration.sqlite');

function run(args, expectedStatus = 0) {
  const proc = spawnSync(process.execPath, [join(root, 'bin', 'review.js'), ...args], {
    encoding: 'utf-8', cwd: root
  });
  assert.equal(proc.status, expectedStatus,
    `命令失败 ${args.join(' ')}\nstatus=${proc.status}\nstderr=${proc.stderr}\nstdout=${proc.stdout}`);
  return JSON.parse(proc.stdout);
}

const command = (...args) => run(args, 0);
function material(name, value) {
  const path = join(folder, name);
  writeFileSync(path, JSON.stringify(value), { mode: 0o600 });
  return path;
}

const narrative = [];
function note(text) {
  narrative.push(text);
  console.log('• ' + text);
}

try {
  const net0 = migrationTopology();
  const fp0 = digest(net0);
  const initialized = command('initialize', db, material('init.json', {
    topology: net0, contracts: migrationPromises, operators: migrationOperators
  }));
  assert.equal(initialized.current, fp0);
  note(`基线快照 ${fp0.slice(0, 12)}…：car-one 绑定旧地址 ${OLD_ADDRESS}`);

  // 1) 网管登记过渡
  const transition = transitionDocument(fp0);
  const registered = command('transition', db, 'net-operator', material('transition.json', transition));
  assert.equal(registered.status, 'proposed');
  assert.equal(registered.review.coexistPass, true);
  assert.equal(registered.review.oldView.fingerprint, fp0);
  const s1 = postHandoverTopology(net0);
  const fp1 = digest(s1);
  assert.equal(registered.review.newView.fingerprint, fp1, '新地址视图应与交割快照同指纹');
  note(`过渡 ${transition.id} 已登记：旧/新地址视图预检均满足原承诺，审查指纹 ${registered.review.candidate.slice(0, 12)}…`);

  // 2) 安全审查员批准（携带预检指纹）
  const approved = command('approve-transition', db, 'security-reviewer', transition.id, registered.review.candidate);
  assert.equal(approved.status, 'approved');
  assert.equal(approved.approver, 'security-reviewer');
  note('安全审查员已批准：过渡期内仅 car-one 可按旧、新地址继续履行原承诺');

  // 3) 网管确认交割（精确交割点 + 交割后完整快照）
  const handover = command('handover', db, 'net-operator', transition.id,
    material('handover.json', handoverDocument(s1)));
  assert.equal(handover.status, 'handed-over');
  assert.equal(handover.handoverReview.pass, true);
  assert.equal(handover.handoverReview.snapshot, fp1);
  assert.equal(handover.handover.cutoverAt, CUTOVER_AT);
  note(`交割已确认于 ${CUTOVER_AT}：car-one 位于 ${NEW_ADDRESS}，旧地址 ${OLD_ADDRESS} 释放`);

  // 4) 旧地址被另一台终端合法领用（附再分配后快照与规则收敛）
  const s2 = reassignedTopology(s1);
  const fp2 = digest(s2);
  const claim = command('assign-address', db, 'net-operator', material('claim.json', claimDocument(s2)));
  assert.equal(claim.id, 'claim-car-new-old-address');
  assert.equal(claim.snapshot, fp2);
  assert.equal(claim.transition, transition.id);
  assert.equal(claim.from, CLAIM_FROM);
  note(`旧地址 ${OLD_ADDRESS} 于 ${CLAIM_FROM} 由新终端 car-new 领用；原终端旧地址 /32 授权规则已撤除`);

  // 5) 晚到观察批量归属（提交晚于故事，时间以来源时间为准）
  const attributed = command('attribute', db, material('late.json', lateObservationSet()));
  const byId = Object.fromEntries(attributed.results.map(row => [row.observation, row]));
  const expectedVerdicts = {
    'late-old-coexist': 'old-device',
    'late-new-coexist': 'continued-terminal',
    'late-minute-cross': 'insufficient',
    'late-release-gap': 'insufficient',
    'late-after-reassign': 'new-device',
    'late-new-after-cutover': 'continued-terminal',
    'late-new-terminal-clinic': 'new-device'
  };
  for (const [id, verdict] of Object.entries(expectedVerdicts)) {
    assert.equal(byId[id].attribution, verdict, `${id} 应为 ${verdict}，实际 ${byId[id].attribution}`);
  }
  const cross = byId['late-minute-cross'];
  assert.equal(cross.reason, 'minute_crosses_handover');
  assert.equal(cross.chosen, null);
  assert.ok(cross.boundaries.some(boundary => boundary.boundary === 'handover' && boundary.at === CUTOVER_AT));
  assert.ok(!cross.candidates.some(candidate => candidate.owner === 'car-new'),
    '分钟跨交割点时不得把当前领用方 car-new 选为历史归属');
  assert.equal(byId['late-release-gap'].reason, 'ownership_gap');
  assert.equal(byId['late-old-coexist'].commitment.status, 'confirmed');
  assert.equal(byId['late-new-coexist'].commitment.status, 'confirmed');
  assert.equal(byId['late-new-after-cutover'].commitment.status, 'confirmed');
  assert.equal(byId['late-after-reassign'].commitment.status, 'outside_contract');
  note('晚到观察归属：旧并用期=旧设备，新地址=同一逻辑终端延续，10:20 分钟记录跨交割点=证据不足，'
    + '释放空档=证据不足，11:05 后旧地址=新设备 car-new');

  // 6) 现有按快照查询的客户端仍按各自快照回答
  const status = command('status', db);
  assert.equal(status.current, fp0);
  assert.equal(status.active, null);
  const inspect0 = command('inspect', db);
  assert.equal(inspect0.fingerprint, fp0);
  assert.equal(inspect0.report.pass, true);
  assert.equal(inspect0.report.counts.checked, 4);
  const inspect1 = command('inspect', db, fp1);
  const inspect2 = command('inspect', db, fp2);
  assert.equal(inspect1.report.pass, true);
  assert.equal(inspect2.report.pass, true);
  note(`现有 inspect 客户端：默认仍看基线 ${fp0.slice(0, 12)}…（4 条承诺组合全部通过）；`
    + `交割快照 ${fp1.slice(0, 12)}… 与再分配快照 ${fp2.slice(0, 12)}… 也均可查且通过`);

  const window = { from: '2026-12-03T09:00:00.000Z', until: '2026-12-03T12:00:00.000Z' };
  const evidenceOld = command('evidence', db, material('evidence-old.json', {
    snapshot: fp0, ...window,
    observations: [{ id: 'ev-old', from: 'car-one', to: 'dispatch', protocol: 'tcp', port: 443,
      signal: 'delivered', observedAt: '2026-12-03T10:05:00.000Z' }]
  }));
  assert.equal(evidenceOld.results[0].status, 'confirmed');
  const evidenceNew = command('evidence', db, material('evidence-new.json', {
    snapshot: fp2, ...window,
    observations: [{ id: 'ev-new', from: 'car-one', to: 'dispatch', protocol: 'tcp', port: 443,
      signal: 'delivered', observedAt: '2026-12-03T10:30:00.000Z' }]
  }));
  assert.equal(evidenceNew.results[0].status, 'confirmed');
  note('现有 evidence 客户端按快照核对：S0 中 car-one 旧地址、S2 中 car-one 新地址的调度记录均 confirmed');

  // 7) 按逻辑终端查询连续历史
  const historyOne = command('terminal', db, 'car-one');
  const oneBindings = new Map(historyOne.bindings.map(item => [item.fingerprint, item.address]));
  assert.equal(oneBindings.get(fp0), OLD_ADDRESS);
  assert.equal(oneBindings.get(fp1), NEW_ADDRESS);
  assert.equal(oneBindings.get(fp2), NEW_ADDRESS);
  assert.equal(historyOne.transitions.length, 1);
  assert.equal(historyOne.transitions[0].status, 'handed-over');
  assert.equal(historyOne.claims.length, 0);
  const historyNew = command('terminal', db, 'car-new');
  assert.deepEqual(historyNew.bindings, [{ fingerprint: fp2, zone: 'old-vehicle', address: OLD_ADDRESS }]);
  assert.equal(historyNew.claims[0].id, 'claim-car-new-old-address');
  note('terminal 查询：car-one 的绑定链 旧地址(S0) → 新地址(S1/S2) 连续可查；car-new 仅在 S2 领用旧地址');

  const list = command('transitions', db);
  assert.equal(list.transitions.length, 1);
  assert.equal(list.claims.length, 1);
  const verified = command('verify', db);
  assert.equal(verified.passed, true, JSON.stringify(verified.issues));
  assert.equal(verified.through, 5);
  assert.deepEqual(verified.issues, []);
  note(`verify 账簿与聚合一致：${verified.through} 条事件哈希连续，过渡/领用投影无异常`);

  // 8) 承诺有效性与“不继承通行权”探针
  const s2File = material('s2.json', s2);
  const healthyCheck = run(['check', s2File, material('promises.json', migrationPromises)], 0);
  assert.equal(healthyCheck.report.pass, true);
  const probe = run(['check', s2File, material('probe-promises.json', inheritanceProbeContracts())], 2);
  assert.equal(probe.report.pass, false);
  const probeFinding = probe.report.findings.find(item => item.contract === 'probe-car-new-dispatch');
  assert.ok(probeFinding, '探针承诺必须出现在检查结果中');
  assert.equal(probeFinding.outcome, 'forward_failed');
  assert.equal(probeFinding.forward.result, 'blocked');
  assert.equal(probeFinding.forward.at, 'radio');
  const stillValid = inspect2.report.findings
    .filter(item => item.pass)
    .map(item => ({ contract: item.contract, kind: item.kind, outcome: item.outcome,
      flow: item.flow ? `${item.flow.from}->${item.flow.to}:${item.flow.port}` : null }));
  note('S2 上原 4 条承诺仍全部有效；权利探针证明 car-new→dispatch 在 radio 被默认阻断，未继承 car-one 通行权');

  const summary = {
    scenario: '地址短暂并用 → 旧地址再分配 → 晚到观察相遇',
    fingerprints: { baseline: fp0, handover: fp1, reassigned: fp2 },
    cutoverAt: CUTOVER_AT,
    claimFrom: CLAIM_FROM,
    verdicts: Object.fromEntries(Object.entries(byId).map(([id, row]) => [id, {
      attribution: row.attribution, reason: row.reason ?? null, chosen: row.chosen
    }])),
    attributionCounts: attributed.counts,
    commitmentsStillValid: stillValid,
    inheritanceProbe: { contract: 'probe-car-new-dispatch', outcome: probeFinding.outcome,
      result: probeFinding.forward.result, at: probeFinding.forward.at },
    clients: {
      statusCurrent: status.current, statusActive: status.active,
      inspectDefaultChecked: inspect0.report.counts.checked,
      evidenceOld: evidenceOld.results[0].status, evidenceNew: evidenceNew.results[0].status,
      terminalCarOne: historyOne.bindings, terminalCarNew: historyNew.bindings,
      ledgerThrough: verified.through, verifyPassed: verified.passed
    },
    narrative
  };
  console.log('\n===== 合成材料核对结果 =====');
  console.log(JSON.stringify(summary, null, 2));
} finally {
  rmSync(folder, { recursive: true, force: true });
}
