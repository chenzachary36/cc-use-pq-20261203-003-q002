import { contracts } from '../policy/contracts.js';
import { normalizeTopology } from '../policy/topology.js';
import { array, checkHash, date, description, digest, id, indexed, must, number, object, options, ordered } from '../policy/values.js';
import { review } from '../verification/review.js';
import { compareObservations } from '../verification/observations.js';
import { attributeEvidenceReport } from '../verification/attribution.js';
import { verifyHistory } from './verification.js';
import { restorationReport } from './recovery.js';
import { lostCoverage } from '../verification/invariants.js';
import { append, ledger } from './history.js';
import { applyStage, inspectPlan, normalizePlan } from './plan.js';
import {
  buildOwnershipFacts,
  inspectTransition,
  normalizeClaim,
  normalizeHandover,
  normalizeTransition,
  publicClaim,
  publicTransition,
  terminalBindings,
  transitionViews
} from './transition.js';
import {
  allClaims,
  allTransitions,
  database,
  fetchClaim,
  fetchPlan,
  fetchTransition,
  insertClaim,
  insertPlan,
  insertTransition,
  patchWorkspace,
  snapshot,
  updatePlan,
  updateTransition,
  workspace
} from './store.js';

function member(raw) {
  object(raw, ['id', 'role']);
  return { id: id(raw.id), role: options(raw.role, ['network', 'safety', 'observer']) };
}

function role(instance, actor, expected) {
  const handle = id(actor);
  const found = instance.operators.find(item => item.id === handle);
  must(found?.role === expected, 'unauthorized_role', '操作者未登记该职责');
  return handle;
}

function record(db, fingerprint, net) {
  db.execute('INSERT OR IGNORE INTO snapshots (fingerprint,document) VALUES (?,?)',
    fingerprint, JSON.stringify(net));
}

function loadSnapshot(db, key) {
  const found = snapshot(db, key);
  must(digest(found) === key, 'snapshot_integrity', '快照与登记指纹不符');
  return found;
}

function needPlan(db, name) {
  const plan = fetchPlan(db, id(name));
  must(plan, 'unknown_plan', '没有该变更');
  return plan;
}

function needTransition(db, name) {
  const transition = fetchTransition(db, id(name));
  must(transition, 'unknown_transition', '没有该换址过渡登记');
  return transition;
}

function publicPlan(plan) {
  return { id: plan.document.id, requested: plan.document, review: plan.preflight, ...plan.progress };
}

export function openReview(file, clock = () => new Date().toISOString()) {
  const db = database(file);
  function time() {
    const at = clock();
    date(at);
    return at;
  }
  function writeEvent(kind, detail) {
    return append(db, { kind, at: time(), ...detail });
  }
  const api = {
    initialize(raw) {
      object(raw, ['topology', 'contracts', 'operators']);
      const net = normalizeTopology(raw.topology);
      const promised = contracts(raw.contracts);
      const operators = ordered(array(raw.operators, 100, member, 3));
      indexed(operators);
      must(['network', 'safety', 'observer'].every(name => operators.some(op => op.role === name)),
        'missing_operator_role', '变更、审查和观察需要各自登记');
      const current = digest(net);
      const identity = digest({ current, promised, operators });
      const preflight = review(net, promised);
      must(preflight.pass, 'unsafe_baseline', '初始基线没有满足通信和隔离承诺');
      return db.write(() => {
        const row = db.first('SELECT identity FROM workspace WHERE singleton=1');
        if (row) {
          must(row.identity === identity, 'already_initialized', '该记录库已绑定其他基线');
          return { current: workspace(db).current, replayed: true };
        }
        const state = { current, active: null, promised, operators };
        db.execute('INSERT INTO workspace VALUES (1,?,?)', identity, JSON.stringify(state));
        record(db, current, net);
        writeEvent('initialized', { fingerprint: current, obligations: digest(promised) });
        return { current, replayed: false };
      });
    },
    register(operator, input) {
      const document = normalizePlan(input);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'network');
        const found = fetchPlan(db, document.id);
        if (found) {
          must(digest(found.document) === digest(document) && found.progress.author === actor,
            'duplicate_plan', '该变更编号已用于其他方案');
          return publicPlan(found);
        }
        must(instance.current === document.base, 'base_mismatch', '变更引用了过期基线');
        const net = loadSnapshot(db, instance.current);
        const preflight = inspectPlan(net, instance.promised, document);
        const progress = { author: actor, status: 'proposed', approver: null, cursor: 0, observations: [] };
        insertPlan(db, { document, preflight, progress });
        writeEvent('proposed', { plan: document.id, actor, base: document.base, digest: digest(document) });
        return publicPlan({ document, preflight, progress });
      });
    },
    approve(operator, name, finalHash) {
      const fingerprint = checkHash(finalHash);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const plan = needPlan(db, name);
        const { progress, preflight, document } = plan;
        must(fingerprint === preflight.candidate, 'candidate_mismatch', '审查对象并非本阶段方案');
        if (progress.approver === actor) {
          return publicPlan(plan);
        }
        must(progress.status === 'proposed' && !instance.active && document.base === instance.current,
          'approval_unavailable', '基线已变化、有其他在途方案或此方案已办理');
        must(preflight.allStagesPass, 'unsafe_stage', '有中间阶段不满足通信或隔离承诺');
        progress.approver = actor;
        progress.status = 'approved';
        updatePlan(db, plan);
        patchWorkspace(db, instance, { active: document.id });
        writeEvent('approved', { plan: document.id, actor, fingerprint });
        return publicPlan(plan);
      });
    },
    observe(operator, name, input) {
      object(input, ['step', 'topology']);
      const observed = normalizeTopology(input.topology);
      const hash = digest(observed);
      const step = number(input.step, 1, 24);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'observer');
        const plan = needPlan(db, name);
        const { progress, preflight, document } = plan;
        const prior = progress.observations.find(item => item.step === step);
        if (prior) {
          must(prior.hash === hash && prior.actor === actor, 'observation_conflict', '该阶段已有不同观察');
          return publicPlan(plan);
        }
        must(instance.active === name && ['approved', 'observing'].includes(progress.status)
          && step === progress.cursor + 1 && step <= document.stages.length,
        'unexpected_step', '当前不能登记此阶段');
        const expected = preflight.stages[step - 1];
        const predicted = applyStage(loadSnapshot(db, instance.current), document.stages[step - 1]);
        must(digest(predicted) === expected.after && expected.before === instance.current,
          'stage_integrity', '当前阶段的预计拓扑与审批证据不一致');
        const report = review(observed, instance.promised);
        const accepted = report.pass && hash === expected.after;
        progress.observations.push({ step, hash, actor, expected: expected.after, accepted,
          failures: report.findings.filter(item => !item.pass) });
        record(db, hash, observed);
        if (!accepted) {
          progress.status = 'halted';
        } else {
          progress.cursor = step;
          progress.status = step === document.stages.length ? 'completed' : 'observing';
          patchWorkspace(db, instance, { current: hash, active: progress.status === 'completed' ? null : name });
        }
        updatePlan(db, plan);
        writeEvent(accepted ? 'observed' : 'halted', { plan: name, step, actor, expected: expected.after, actual: hash });
        return publicPlan(plan);
      });
    },
    reconcile(operator, name, input) {
      object(input, ['topology', 'reason']);
      const observed = normalizeTopology(input.topology);
      const descriptionText = description(input.reason);
      const fingerprint = digest(observed);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const plan = needPlan(db, name);
        must(instance.active === name && plan.progress.status === 'halted',
          'no_halted_change', '只有暂停中的当前变更可以恢复基线');
        must(instance.current === fingerprint, 'restore_required', '现场观察尚未回到最后认可的基线');
        const report = review(observed, instance.promised);
        must(report.pass, 'unsafe_restoration', '恢复后的拓扑没有满足安全承诺');
        plan.progress.status = 'reconciled';
        updatePlan(db, plan);
        patchWorkspace(db, instance, { active: null });
        writeEvent('reconciled', { plan: name, actor, fingerprint, reason: descriptionText });
        return publicPlan(plan);
      });
    },
    status(name) {
      return db.read(() => {
        const instance = workspace(db);
        return { current: instance.current, active: instance.active,
          plan: name === undefined ? null : publicPlan(needPlan(db, name)) };
      });
    },
    inspect(name) {
      return db.read(() => {
        const instance = workspace(db);
        const key = name === undefined ? instance.current : checkHash(name);
        return { fingerprint: key, report: review(loadSnapshot(db, key), instance.promised) };
      });
    },
    previewRestoration(name) {
      return db.read(() => {
        const instance = workspace(db);
        const plan = needPlan(db, name);
        must(instance.active === name && plan.progress.status === 'halted',
          'no_halted_change', '没有可核对的暂停方案');
        const observed = plan.progress.observations.at(-1);
        return restorationReport(loadSnapshot(db, instance.current), loadSnapshot(db, observed.hash), instance.promised);
      });
    },
    compareEvidence(raw) {
      return db.read(() => {
        const instance = workspace(db);
        // 地址字面量记录且不带快照的观察清单属于分阶段换址的时间归属证据，
        // 自动走采集时刻归属引擎；传统端点+快照清单保持原核对路径。
        const addressBased = raw && typeof raw === 'object' && raw.snapshot === undefined
          && Array.isArray(raw.observations)
          && raw.observations.some(item => item && typeof item.from === 'string'
            && /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(item.from));
        if (addressBased) {
          const facts = buildOwnershipFacts(allTransitions(db), allClaims(db));
          return attributeEvidenceReport(raw, {
            facts, promised: instance.promised, loadTopology: key => snapshot(db, key)
          });
        }
        object(raw, ['snapshot', 'from', 'until', 'observations']);
        const fingerprint = checkHash(raw.snapshot);
        return compareObservations(loadSnapshot(db, fingerprint), instance.promised, raw);
      });
    },
    registerTransition(operator, raw) {
      const document = normalizeTransition(raw);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'network');
        const found = fetchTransition(db, document.id);
        if (found) {
          must(digest(found.document) === digest(document) && found.progress.author === actor,
            'duplicate_transition', '该过渡编号已用于其他登记');
          return publicTransition(found);
        }
        const base = loadSnapshot(db, document.base);
        const review = inspectTransition(base, instance.promised, document);
        const { oldView, newView } = transitionViews(base, document, review);
        record(db, review.oldView.fingerprint, oldView);
        record(db, review.newView.fingerprint, newView);
        const progress = { author: actor, status: 'proposed', approver: null,
          approvedAt: null, approvedAtMillis: null, handover: null };
        const row = { document, review, progress };
        insertTransition(db, row);
        writeEvent('transition_proposed', { transition: document.id, actor, base: document.base,
          digest: digest(document), candidate: review.candidate });
        return publicTransition(row);
      });
    },
    approveTransition(operator, name, candidateHash) {
      const fingerprint = candidateHash === undefined || candidateHash === null
        ? null : checkHash(candidateHash);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const row = needTransition(db, name);
        const { document, review, progress } = row;
        if (progress.approver === actor) {
          return publicTransition(row);
        }
        must(progress.status === 'proposed', 'transition_unavailable', '过渡已办理或不在待批准状态');
        must(review.coexistPass, 'unsafe_transition', '旧地址或新地址视图未全部满足原有承诺');
        if (fingerprint !== null) {
          must(fingerprint === review.candidate, 'candidate_mismatch', '审查对象并非本次过渡预检');
        }
        const busy = allTransitions(db).some(item =>
          item.document.terminal === document.terminal && item.document.id !== document.id
          && item.progress.status === 'approved');
        must(!busy, 'transition_conflict', '同一逻辑终端已有在途（已批准未交割）过渡');
        const at = time();
        progress.approver = actor;
        progress.status = 'approved';
        progress.approvedAt = at;
        progress.approvedAtMillis = date(at);
        updateTransition(db, row);
        writeEvent('transition_approved', { transition: document.id, actor, candidate: review.candidate });
        return publicTransition(row);
      });
    },
    confirmHandover(operator, name, raw) {
      const input = normalizeHandover(raw);
      const fingerprint = digest(input.topology);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'network');
        const row = needTransition(db, name);
        const { document, review: transitionReview, progress } = row;
        must(progress.status === 'approved', 'transition_not_approved', '只有已批准的过渡可以确认交割');
        const net = input.topology;
        const terminal = net.endpoints.find(item => item.id === document.terminal);
        must(terminal, 'handover_terminal_missing', '交割快照中找不到该逻辑终端');
        must(terminal.address === document.newAddress && terminal.zone === transitionReview.newZone,
          'handover_topology_mismatch', '交割快照中终端未落到批准的新地址与新分区');
        must(!net.endpoints.some(item => item.address === document.oldAddress),
          'old_address_still_bound', '交割确认时旧地址仍被端点占用，尚未释放');
        const report = review(net, instance.promised);
        const initial = review(loadSnapshot(db, document.base), instance.promised);
        const vanished = lostCoverage(initial, report);
        must(report.pass && vanished.length === 0, 'unsafe_handover',
          '交割后的拓扑没有继续满足原有通信与隔离承诺');
        record(db, fingerprint, net);
        progress.status = 'handed-over';
        progress.handover = {
          actor, cutoverAt: input.cutoverAt, cutoverMillis: input.cutoverMillis,
          snapshot: fingerprint, reason: input.reason
        };
        updateTransition(db, row);
        writeEvent('handover_confirmed', {
          transition: document.id, actor, cutoverAt: input.cutoverAt,
          cutoverMillis: input.cutoverMillis, snapshot: fingerprint, reason: input.reason
        });
        return { ...publicTransition(row), handoverReview: {
          snapshot: fingerprint, pass: report.pass, counts: report.counts, vanished: vanished.length
        } };
      });
    },
    assignAddress(operator, raw) {
      const input = normalizeClaim(raw);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'network');
        const duplicate = fetchClaim(db, input.id);
        if (duplicate) {
          must(duplicate.document.actor === actor, 'duplicate_claim', '该地址领用编号已用于其他登记');
          return publicClaim(duplicate);
        }
        let net;
        let fingerprint;
        if (input.topology) {
          net = input.topology;
          fingerprint = digest(net);
        } else {
          must(input.snapshot, 'missing_field', '领用登记需要 topology 或已登记 snapshot');
          fingerprint = input.snapshot;
          net = loadSnapshot(db, fingerprint);
        }
        const rows = allTransitions(db);
        let linked;
        if (input.transition !== undefined) {
          const row = needTransition(db, input.transition);
          must(row.document.oldAddress === input.address, 'claim_address_mismatch',
            '领用地址不是该过渡释放的旧地址');
          must(row.progress.status === 'handed-over', 'address_not_released',
            '过渡尚未确认交割，旧地址不能登记领用');
          must(input.fromMillis >= row.progress.handover.cutoverMillis, 'claim_before_cutover',
            '领用生效时间不能早于交割点');
          linked = row;
        } else {
          linked = rows.find(row => row.document.oldAddress === input.address
            && row.progress.status === 'handed-over'
            && input.fromMillis >= row.progress.handover.cutoverMillis);
          must(linked, 'address_not_released', '该地址没有已确认交割的释放记录，不能登记领用');
        }
        const endpoint = net.endpoints.find(item => item.id === input.endpoint);
        must(endpoint, 'claim_endpoint_missing', '领用快照中找不到新终端端点');
        must(endpoint.address === input.address, 'claim_address_mismatch', '领用快照中新终端未绑定该地址');
        must(!net.endpoints.some(item =>
          item.id === linked.document.terminal && item.address === input.address),
        'original_terminal_still_at_old', '原终端仍占用旧地址，不能登记新终端领用');
        const report = review(net, instance.promised);
        const initial = review(loadSnapshot(db, linked.document.base), instance.promised);
        const vanished = lostCoverage(initial, report);
        must(report.pass && vanished.length === 0, 'unsafe_claim_topology',
          '领用后的拓扑破坏了原有承诺；新终端不会继承原终端的通行权');
        record(db, fingerprint, net);
        const document = {
          id: input.id, address: input.address, terminal: input.terminal, endpoint: input.endpoint,
          from: input.from, fromMillis: input.fromMillis, reason: input.reason,
          transition: linked.document.id, snapshot: fingerprint, actor
        };
        insertClaim(db, { document });
        writeEvent('address_assigned', {
          claim: document.id, actor, address: document.address, terminal: document.terminal,
          endpoint: document.endpoint, from: document.from, fromMillis: document.fromMillis,
          snapshot: fingerprint, transition: document.transition, digest: digest(document)
        });
        return publicClaim({ document });
      });
    },
    transitionStatus(name) {
      return db.read(() => {
        if (name === undefined || name === null) {
          return { transitions: allTransitions(db).map(publicTransition),
            claims: allClaims(db).map(publicClaim) };
        }
        const row = needTransition(db, name);
        return { transition: publicTransition(row),
          claims: allClaims(db).filter(item => item.document.transition === name).map(publicClaim) };
      });
    },
    terminalHistory(terminal) {
      const handle = id(terminal);
      return db.read(() => ({
        terminal: handle,
        bindings: terminalBindings(db, handle),
        transitions: allTransitions(db).filter(row => row.document.terminal === handle).map(publicTransition),
        claims: allClaims(db)
          .filter(row => row.document.terminal === handle || row.document.endpoint === handle)
          .map(publicClaim)
      }));
    },
    attributeEvidence(raw) {
      return db.read(() => {
        const instance = workspace(db);
        const facts = buildOwnershipFacts(allTransitions(db), allClaims(db));
        return attributeEvidenceReport(raw, {
          facts,
          promised: instance.promised,
          loadTopology: key => snapshot(db, key)
        });
      });
    },
    verifyRecords(maximum) {
      return db.read(() => verifyHistory(db, maximum));
    },
    history(cursor) {
      return db.read(() => ledger(db, cursor));
    },
    close() {
      db.close();
    }
  };
  Object.assign(api, {
    registerMigration: api.registerTransition,
    registerTransitionRecord: api.registerTransition,
    migrate: api.registerTransition,
    migration: api.registerTransition,
    approveMigration: api.approveTransition,
    approveTransitionRecord: api.approveTransition,
    confirmCutover: api.confirmHandover,
    confirmHandoverRecord: api.confirmHandover,
    cutover: api.confirmHandover,
    claimAddress: api.assignAddress,
    reassignAddress: api.assignAddress,
    assignAddressClaim: api.assignAddress,
    terminal: api.terminalHistory,
    terminals: api.terminalHistory,
    terminalHistoryById: api.terminalHistory,
    attribute: api.attributeEvidence,
    attributeObservations: api.attributeEvidence,
    attribution: api.attributeEvidence,
    migrationEvidence: api.attributeEvidence,
    transitions: api.transitionStatus,
    listTransitions: api.transitionStatus,
    listClaims() {
      return db.read(() => allClaims(db).map(publicClaim));
    }
  });
  return api;
}
