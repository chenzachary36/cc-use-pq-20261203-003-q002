import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { openReview } from '../changes/session.js';
import { database } from '../changes/store.js';
import { digest } from '../policy/values.js';
import { attributeEvidenceReport } from '../verification/attribution.js';
import * as story from '../examples/migration-scenario.js';

const CLOCK = '2026-12-03T09:00:00.000Z';
const error = code => exception => exception.code === code;

function setup(t, clock = CLOCK) {
  const dir = mkdtempSync(join(tmpdir(), 'migration-tests-'));
  const file = join(dir, 'review.sqlite');
  const topology = story.migrationTopology();
  const api = openReview(file, () => clock);
  const original = api.initialize({ topology, contracts: story.migrationPromises, operators: story.migrationOperators });
  t.after(() => {
    api.close();
    rmSync(dir, { force: true, recursive: true });
  });
  return { dir, file, topology, fp0: original.current, api };
}

function fullStory(f, { clock } = {}) {
  const api = f.api;
  const net0 = f.topology;
  const transition = story.transitionDocument(f.fp0);
  const registered = api.registerTransition('net-operator', transition);
  assert.equal(registered.review.coexistPass, true);
  const s1 = story.postHandoverTopology(net0);
  const fp1 = digest(s1);
  assert.equal(registered.review.newView.fingerprint, fp1);
  const approved = api.approveTransition('security-reviewer', transition.id, registered.review.candidate);
  assert.equal(approved.status, 'approved');
  const handover = api.confirmHandover('net-operator', transition.id, story.handoverDocument(s1));
  assert.equal(handover.status, 'handed-over');
  assert.equal(handover.handoverReview.snapshot, fp1);
  const s2 = story.reassignedTopology(s1);
  const fp2 = digest(s2);
  const claim = api.assignAddress('net-operator', story.claimDocument(s2));
  assert.equal(claim.snapshot, fp2);
  return { transition, registered, approved, handover, s1, fp1, s2, fp2, claim };
}

test('分阶段换址全流程：登记、批准、交割、再分配与账簿核对', t => {
  const f = setup(t);
  const { transition, fp1, fp2 } = fullStory(f);

  const report = f.api.attributeEvidence(story.lateObservationSet());
  const byId = Object.fromEntries(report.results.map(row => [row.observation, row]));
  assert.equal(byId['late-old-coexist'].attribution, 'old-device');
  assert.equal(byId['late-old-coexist'].chosen, 'car-one');
  assert.equal(byId['late-old-coexist'].commitment.status, 'confirmed');
  assert.equal(byId['late-new-coexist'].attribution, 'continued-terminal');
  assert.equal(byId['late-new-coexist'].chosen, 'car-one');
  assert.equal(byId['late-new-coexist'].commitment.status, 'confirmed');
  assert.equal(byId['late-minute-cross'].attribution, 'insufficient');
  assert.equal(byId['late-minute-cross'].reason, 'minute_crosses_handover');
  assert.equal(byId['late-minute-cross'].chosen, null);
  assert.ok(byId['late-minute-cross'].boundaries.some(b => b.at === story.CUTOVER_AT));
  assert.ok(!byId['late-minute-cross'].candidates.some(c => c.owner === 'car-new'));
  assert.equal(byId['late-release-gap'].attribution, 'insufficient');
  assert.equal(byId['late-release-gap'].reason, 'ownership_gap');
  assert.equal(byId['late-after-reassign'].attribution, 'new-device');
  assert.equal(byId['late-after-reassign'].chosen, 'car-new');
  assert.equal(byId['late-new-after-cutover'].attribution, 'continued-terminal');
  assert.equal(byId['late-new-terminal-clinic'].attribution, 'new-device');
  assert.deepEqual(report.counts, { 'old-device': 1, 'continued-terminal': 2, 'new-device': 2, insufficient: 2 });

  const one = f.api.terminalHistory('car-one');
  assert.deepEqual(one.bindings.map(b => [b.fingerprint, b.address]), [
    [f.fp0, story.OLD_ADDRESS], [fp1, story.NEW_ADDRESS], [fp2, story.NEW_ADDRESS]
  ]);
  assert.equal(one.transitions[0].status, 'handed-over');
  assert.equal(one.transitions[0].id, transition.id);
  assert.deepEqual(one.claims, []);
  const fresh = f.api.terminalHistory('car-new');
  assert.deepEqual(fresh.bindings, [{ fingerprint: fp2, zone: story.OLD_ZONE, address: story.OLD_ADDRESS }]);
  assert.equal(fresh.claims[0].terminal, 'car-new');

  const list = f.api.transitionStatus();
  assert.equal(list.transitions.length, 1);
  assert.equal(list.claims.length, 1);
  assert.equal(f.api.transitionStatus(transition.id).transition.status, 'handed-over');
  assert.deepEqual(f.api.verifyRecords().issues, []);
  assert.equal(f.api.verifyRecords().through, 5);

  // 别名 API 与规范方法指向同一能力面。
  assert.equal(f.api.attribution(story.lateObservationSet()).counts.insufficient, 2);
  assert.equal(f.api.terminal('car-one').terminal, 'car-one');
  // 既有 evidence 入口收到地址式记录时自动路由到时间归属引擎。
  const viaEvidence = f.api.compareEvidence(story.lateObservationSet());
  assert.equal(viaEvidence.counts['new-device'], 2);
  assert.equal(viaEvidence.results.find(r => r.observation === 'late-minute-cross').chosen, null);
});

test('角色、审查指纹与状态机在每个关口拒绝越权和跳步', t => {
  const f = setup(t);
  const doc = story.transitionDocument(f.fp0);
  assert.throws(() => f.api.registerTransition('security-reviewer', doc), error('unauthorized_role'));
  assert.throws(() => f.api.registerTransition('field-observer', doc), error('unauthorized_role'));
  const registered = f.api.registerTransition('net-operator', doc);
  assert.throws(() => f.api.approveTransition('net-operator', doc.id, registered.review.candidate),
    error('unauthorized_role'));
  assert.throws(() => f.api.approveTransition('security-reviewer', doc.id, 'a'.repeat(64)),
    error('candidate_mismatch'));
  assert.equal(f.api.transitionStatus(doc.id).transition.status, 'proposed');

  // 未批准不能交割。
  const s1 = story.postHandoverTopology(f.topology);
  assert.throws(() => f.api.confirmHandover('net-operator', doc.id, story.handoverDocument(s1)),
    error('transition_not_approved'));

  f.api.approveTransition('security-reviewer', doc.id, registered.review.candidate);
  // 交割快照必须把终端放到批准的新地址，且旧地址释放。
  const wrongPlace = structuredClone(s1);
  wrongPlace.endpoints.find(e => e.id === 'car-one').address = story.OLD_ADDRESS;
  wrongPlace.endpoints.find(e => e.id === 'car-one').zone = story.OLD_ZONE;
  assert.throws(() => f.api.confirmHandover('net-operator', doc.id, story.handoverDocument(wrongPlace)),
    error('handover_topology_mismatch'));
  const stillBound = structuredClone(s1);
  stillBound.endpoints.push({ id: 'car-hold', zone: story.OLD_ZONE, address: story.OLD_ADDRESS });
  assert.throws(() => f.api.confirmHandover('net-operator', doc.id, story.handoverDocument(stillBound)),
    error('old_address_still_bound'));

  f.api.confirmHandover('net-operator', doc.id, story.handoverDocument(s1));
  const s2 = story.reassignedTopology(s1);
  // 领用生效早于交割点被拒绝。
  const earlyClaim = story.claimDocument(s2);
  earlyClaim.from = '2026-12-03T09:30:00.000Z';
  assert.throws(() => f.api.assignAddress('net-operator', earlyClaim), error('claim_before_cutover'));
  // 没有释放记录的地址不能登记领用。
  const orphanClaim = {
    id: 'claim-booking', address: story.BOOKING_ADDRESS, terminal: 'car-other', endpoint: 'booking',
    from: story.CLAIM_FROM, reason: '尝试领用未释放地址', topology: f.topology
  };
  assert.throws(() => f.api.assignAddress('net-operator', orphanClaim), error('address_not_released'));
  // 正常领用幂等返回同一记录。
  const claimDoc = story.claimDocument(s2);
  const first = f.api.assignAddress('net-operator', claimDoc);
  const again = f.api.assignAddress('net-operator', claimDoc);
  assert.deepEqual(again, first);
  assert.deepEqual(f.api.verifyRecords().issues, []);
});

test('旧/新地址视图任一不满足承诺时过渡不能批准', t => {
  const dir = mkdtempSync(join(tmpdir(), 'migration-unsafe-'));
  const file = join(dir, 'review.sqlite');
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const unsafeNet = story.migrationTopology();
  for (const device of unsafeNet.devices) {
    device.rules = device.rules.filter(rule => !rule.id.includes('cart-new-'));
  }
  const api = openReview(file, () => CLOCK);
  t.after(() => api.close());
  api.initialize({ topology: unsafeNet, contracts: story.migrationPromises, operators: story.migrationOperators });
  const doc = story.transitionDocument(digest(unsafeNet));
  const registered = api.registerTransition('net-operator', doc);
  assert.equal(registered.review.oldView.pass, true);
  assert.equal(registered.review.newView.pass, false);
  assert.equal(registered.review.coexistPass, false);
  assert.throws(() => api.approveTransition('security-reviewer', doc.id, registered.review.candidate),
    error('unsafe_transition'));
  assert.equal(api.transitionStatus(doc.id).transition.status, 'proposed');
});

test('分钟粒度时间跨过交割边界时拒绝替历史选择归属方', () => {
  const facts = [
    { address: '10.0.0.1', owner: 'original-car', endpoint: 'original-car', kind: 'baseline',
      from: null, until: Date.parse('2026-12-03T10:20:00.000Z'), source: 'tr-1', snapshot: null },
    { address: '10.0.0.1', owner: 'replacement-car', endpoint: 'replacement-car', kind: 'reassigned',
      from: Date.parse('2026-12-03T10:20:00.000Z'), until: null, source: 'cl-1', snapshot: null }
  ];
  const run = (id, observedAt) => attributeEvidenceReport({
    observations: [{ id, from: '10.0.0.1', to: '10.0.0.2', protocol: 'tcp',
      port: 443, signal: 'delivered', observedAt }]
  }, { facts, promised: null, loadTopology: null });
  const crossing = run('r-cross', '2026-12-03T10:20Z').results[0];
  assert.equal(crossing.attribution, 'insufficient');
  assert.equal(crossing.reason, 'minute_crosses_handover');
  assert.equal(crossing.chosen, null);
  const before = run('r-before', '2026-12-03T10:19Z').results[0];
  assert.equal(before.attribution, 'old-device');
  assert.equal(before.chosen, 'original-car');
  const exact = run('r-exact', '2026-12-03T10:20:00.000Z').results[0];
  assert.equal(exact.attribution, 'new-device');
  assert.equal(exact.chosen, 'replacement-car');
  const afterMinute = run('r-after', '2026-12-03T10:21Z').results[0];
  assert.equal(afterMinute.attribution, 'new-device');
  assert.equal(afterMinute.chosen, 'replacement-car');
});

test('CLI 别名命令完成登记与批准，terminal-history 可查', t => {
  const dir = mkdtempSync(join(tmpdir(), 'migration-cli-'));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const db = join(dir, 'cli.sqlite');
  const write = (name, value) => {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(value), { mode: 0o600 });
    return path;
  };
  const cli = (args) => {
    const proc = spawnSync(process.execPath, [join(import.meta.dirname, '..', 'bin', 'review.js'), ...args],
      { encoding: 'utf-8' });
    assert.equal(proc.status, 0, proc.stderr);
    return JSON.parse(proc.stdout);
  };
  const net = story.migrationTopology();
  cli(['initialize', db, write('init.json', { topology: net, contracts: story.migrationPromises, operators: story.migrationOperators })]);
  const fp0 = digest(net);
  const registered = cli(['migrate', db, 'net-operator', write('tr.json', story.transitionDocument(fp0))]);
  assert.equal(registered.status, 'proposed');
  const approved = cli(['approve-migration', db, 'security-reviewer', registered.id, registered.review.candidate]);
  assert.equal(approved.status, 'approved');
  const s1 = story.postHandoverTopology(net);
  const handed = cli(['confirm-handover', db, 'net-operator', registered.id, write('ho.json', story.handoverDocument(s1))]);
  assert.equal(handed.status, 'handed-over');
  const s2 = story.reassignedTopology(s1);
  const claimed = cli(['claim-address', db, 'net-operator', write('cl.json', story.claimDocument(s2))]);
  assert.equal(claimed.id, 'claim-car-new-old-address');
  const terminal = cli(['terminal-history', db, 'car-one']);
  assert.equal(terminal.transitions[0].status, 'handed-over');
  const attributed = cli(['attribution', db, write('attr.json', story.lateObservationSet())]);
  assert.equal(attributed.counts.insufficient, 2);
  const verified = cli(['verify', db]);
  assert.equal(verified.passed, true);
});

test('记录库从 v1 基线平滑迁移到带过渡表的 v2', t => {
  const dir = mkdtempSync(join(tmpdir(), 'migration-dbver-'));
  const file = join(dir, 'old.sqlite');
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const legacy = new DatabaseSync(file);
  legacy.exec(`
    CREATE TABLE workspace (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), identity TEXT NOT NULL, state TEXT NOT NULL) STRICT;
    CREATE TABLE snapshots (fingerprint TEXT PRIMARY KEY, document TEXT NOT NULL) STRICT;
    CREATE TABLE plans (id TEXT PRIMARY KEY, document TEXT NOT NULL, preflight TEXT NOT NULL, progress TEXT NOT NULL) STRICT;
    CREATE TABLE events (sequence INTEGER PRIMARY KEY, previous TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, body TEXT NOT NULL) STRICT;
    PRAGMA user_version=1;
  `);
  legacy.close();
  const db = database(file);
  try {
    const tables = db.all("SELECT name FROM sqlite_master WHERE type='table'").map(row => row.name);
    assert.ok(tables.includes('transitions'));
    assert.ok(tables.includes('address_claims'));
    const version = db.first('PRAGMA user_version').user_version;
    assert.equal(version, 2);
  } finally {
    db.close();
  }
});
