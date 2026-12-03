// 兼容入口：换址过渡工作流的实现位于 ./transition.js，
// 这里以 migration 命名再导出，便于按任务域名称引用。
export * from './transition.js';
export { attributeEvidenceReport, attributeRecord, buildTimeline, normalizeAttributionSet, ATTRIBUTIONS }
  from '../verification/attribution.js';
