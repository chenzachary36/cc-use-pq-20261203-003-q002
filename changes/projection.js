import { digest } from '../policy/values.js';
import { fetchPlan, fetchTransition, fetchClaim, allTransitions, allClaims } from './store.js';
import { inspectTransition } from './transition.js';

function sameOperator(state, actor, permission) {
  return state.operators.some(op => op.id === actor && op.role === permission);
}

export function checkProjections(db, events, state) {
  const plans = new Map();
  const issues = [];
  let active = null;
  let known = null;
  for (const row of events) {
    const event = row.entry;
    const invalid = code => issues.push({ sequence: row.sequence, code, plan: event.plan ?? null });
    if (event.kind === 'initialized') {
      known = event.fingerprint;
      if (state.identity !== digest({ current: known, promised: state.promised, operators: state.operators })) {
        invalid('operator_binding_changed');
      }
      continue;
    }
    if (event.kind === 'proposed') {
      if (!sameOperator(state, event.actor, 'network') || known !== event.base || plans.has(event.plan)) {
        invalid('proposal_authorization');
      }
      plans.set(event.plan, { author: event.actor, approver: null, cursor: 0,
        status: 'proposed', observed: new Map(), base: event.base, event: row.sequence });
      continue;
    }
    // 换址过渡与地址领用事件由 checkTransitionProjections 单独核对。
    if (['transition_proposed', 'transition_approved', 'handover_confirmed', 'address_assigned']
      .includes(event.kind)) {
      continue;
    }

    const plan = plans.get(event.plan);
    if (!plan) {
      invalid('unknown_projection');
      continue;
    }
    if (event.kind === 'approved') {
      const stored = fetchPlan(db, event.plan);
      if (active || plan.base !== known || plan.status !== 'proposed'
          || !sameOperator(state, event.actor, 'safety')
          || !stored?.preflight.allStagesPass || stored.preflight.candidate !== event.fingerprint) {
        invalid('approval_authorization');
      }
      plan.status = 'approved';
      plan.approver = event.actor;
      active = event.plan;
      continue;
    }
    if (event.kind === 'observed' || event.kind === 'halted') {
      if (active !== event.plan || !['approved', 'observing'].includes(plan.status)
          || event.step !== plan.cursor + 1 || !sameOperator(state, event.actor, 'observer')) {
        invalid('observation_authorization');
      }
      const accepted = event.kind === 'observed';
      plan.observed.set(event.step, { actor: event.actor, expected: event.expected, hash: event.actual, accepted });
      if (!accepted) {
        plan.status = 'halted';
        continue;
      }
      plan.cursor = event.step;
      known = event.actual;
      const stored = fetchPlan(db, event.plan);
      if (stored?.document.stages.length === event.step) {
        plan.status = 'completed';
        active = null;
      } else {
        plan.status = 'observing';
      }
      continue;
    }
    if (event.kind === 'reconciled') {
      if (active !== event.plan || plan.status !== 'halted' || event.fingerprint !== known
          || !sameOperator(state, event.actor, 'safety')) {
        invalid('restoration_authorization');
      }
      plan.status = 'reconciled';
      active = null;
    }
  }

  for (const [key, expected] of plans) {
    const actual = fetchPlan(db, key)?.progress;
    const error = code => issues.push({ sequence: expected.event, plan: key, code });
    if (!actual || actual.author !== expected.author || actual.approver !== expected.approver
        || actual.cursor !== expected.cursor || actual.status !== expected.status) {
      error('plan_progress_changed');
      continue;
    }
    if (actual.observations.length !== expected.observed.size) {
      error('plan_observations_changed');
      continue;
    }
    for (const observed of actual.observations) {
      const { step, failures, ...fact } = observed;
      const saved = expected.observed.get(step);
      if (!saved || digest(fact) !== digest(saved)) {
        error('plan_observations_changed');
        break;
      }
    }
  }
  return issues;
}

// 过渡登记 / 批准 / 交割 / 旧地址领用四类记录与账簿事件的双向核对，
// 并按留存快照重算过渡预检，防止表格状态与哈希账簿漂移。
export function checkTransitionProjections(db, events, state) {
  const issues = [];
  const fail = (sequence, code, extra = {}) => issues.push({ sequence, code, ...extra });
  const transitionEvents = new Map();
  const claimEvents = new Map();

  for (const row of events) {
    const event = row.entry;
    if (event.kind === 'transition_proposed') {
      if (transitionEvents.has(event.transition)) {
        fail(row.sequence, 'transition_event_duplicate', { transition: event.transition });
      }
      const stored = fetchTransition(db, event.transition);
      if (!stored) {
        fail(row.sequence, 'transition_row_missing', { transition: event.transition });
        continue;
      }
      if (!sameOperator(state, event.actor, 'network')) {
        fail(row.sequence, 'transition_authorization', { transition: event.transition });
      }
      if (digest(stored.document) !== event.digest) {
        fail(row.sequence, 'transition_document_changed', { transition: event.transition });
      }
      if (stored.progress.author !== event.actor) {
        fail(row.sequence, 'transition_author_changed', { transition: event.transition });
      }
      if (stored.review.candidate !== event.candidate) {
        fail(row.sequence, 'transition_review_changed', { transition: event.transition });
      }
      if (!db.first('SELECT fingerprint FROM snapshots WHERE fingerprint=?', event.base)) {
        fail(row.sequence, 'transition_base_missing', { transition: event.transition });
      }
      transitionEvents.set(event.transition, { proposed: row.sequence, approved: null, handover: null });
    } else if (event.kind === 'transition_approved') {
      const record = transitionEvents.get(event.transition);
      const stored = fetchTransition(db, event.transition);
      if (!record) {
        fail(row.sequence, 'transition_event_orphan', { transition: event.transition });
        continue;
      }
      if (!sameOperator(state, event.actor, 'safety')) {
        fail(row.sequence, 'transition_approval_authorization', { transition: event.transition });
      }
      if (!stored || stored.progress.approver !== event.actor
          || !['approved', 'handed-over'].includes(stored.progress.status)
          || stored.review.candidate !== event.candidate) {
        fail(row.sequence, 'transition_approval_changed', { transition: event.transition });
      }
      record.approved = row.sequence;
    } else if (event.kind === 'handover_confirmed') {
      const record = transitionEvents.get(event.transition);
      const stored = fetchTransition(db, event.transition);
      if (!record) {
        fail(row.sequence, 'transition_event_orphan', { transition: event.transition });
        continue;
      }
      if (!sameOperator(state, event.actor, 'network')) {
        fail(row.sequence, 'handover_authorization', { transition: event.transition });
      }
      const handover = stored?.progress.handover;
      if (!handover || handover.actor !== event.actor || handover.cutoverAt !== event.cutoverAt
          || handover.cutoverMillis !== event.cutoverMillis || handover.snapshot !== event.snapshot
          || handover.reason !== event.reason) {
        fail(row.sequence, 'handover_record_changed', { transition: event.transition });
      }
      if (!db.first('SELECT fingerprint FROM snapshots WHERE fingerprint=?', event.snapshot)) {
        fail(row.sequence, 'handover_snapshot_missing', { transition: event.transition });
      }
      record.handover = row.sequence;
    } else if (event.kind === 'address_assigned') {
      const stored = fetchClaim(db, event.claim);
      if (!stored) {
        fail(row.sequence, 'claim_row_missing', { claim: event.claim });
        continue;
      }
      if (!sameOperator(state, event.actor, 'network')) {
        fail(row.sequence, 'claim_authorization', { claim: event.claim });
      }
      if (digest(stored.document) !== event.digest) {
        fail(row.sequence, 'claim_document_changed', { claim: event.claim });
      }
      if (stored.document.transition !== event.transition || stored.document.address !== event.address
          || stored.document.snapshot !== event.snapshot) {
        fail(row.sequence, 'claim_record_changed', { claim: event.claim });
      }
      if (!db.first('SELECT fingerprint FROM snapshots WHERE fingerprint=?', event.snapshot)) {
        fail(row.sequence, 'claim_snapshot_missing', { claim: event.claim });
      }
      claimEvents.set(event.claim, row.sequence);
    }
  }

  for (const row of allTransitions(db)) {
    const id = row.document.id;
    const record = transitionEvents.get(id);
    if (!record) {
      fail(0, 'unrecorded_transition', { transition: id });
      continue;
    }
    const baseRow = db.first('SELECT document FROM snapshots WHERE fingerprint=?', row.document.base);
    if (baseRow) {
      const recomputed = inspectTransition(JSON.parse(baseRow.document), state.promised, row.document);
      if (digest(recomputed) !== digest(row.review)) {
        fail(record.proposed, 'transition_review_changed', { transition: id });
      }
    }
    const status = row.progress.status;
    if (status === 'approved' && !record.approved) {
      fail(record.proposed, 'transition_status_changed', { transition: id });
    }
    if (status === 'handed-over' && (!record.approved || !record.handover)) {
      fail(record.proposed, 'transition_status_changed', { transition: id });
    }
    if (status === 'proposed' && record.approved) {
      fail(record.proposed, 'transition_status_changed', { transition: id });
    }
  }

  for (const row of allClaims(db)) {
    const doc = row.document;
    if (!claimEvents.has(doc.id)) {
      fail(0, 'unrecorded_claim', { claim: doc.id });
    }
    if (doc.transition) {
      const transition = fetchTransition(db, doc.transition);
      if (!transition) {
        fail(0, 'claim_transition_missing', { claim: doc.id });
      } else {
        if (transition.document.oldAddress !== doc.address) {
          fail(0, 'claim_address_mismatch', { claim: doc.id });
        }
        if (transition.progress.status !== 'handed-over') {
          fail(0, 'claim_before_release', { claim: doc.id });
        }
        const cutover = transition.progress.handover?.cutoverMillis;
        if (cutover !== undefined && cutover !== null && doc.fromMillis < cutover) {
          fail(0, 'claim_before_cutover', { claim: doc.id });
        }
      }
    }
    if (!db.first('SELECT fingerprint FROM snapshots WHERE fingerprint=?', doc.snapshot)) {
      fail(0, 'claim_snapshot_missing', { claim: doc.id });
    }
  }
  return issues;
}
