export type AttentionReason =
  | 'finding'
  | 'unapproved'
  | 'assessment-failed'
  | 'assessment-stale'
  | 'assessment-incomplete';

type AttentionAsset = {
  attention: boolean;
  approval_status: string;
  assessment_status: string;
  assessment_incomplete?: boolean;
  findings: readonly unknown[];
  findings_truncated: boolean;
  finding_needs_review?: boolean;
  root_status: string | null;
};

export function attentionReasons(asset: AttentionAsset, group: 'apps' | 'components' | 'skills', local: boolean): AttentionReason[] {
  const reasons: AttentionReason[] = [];
  const hasFinding = asset.findings.length > 0 || asset.findings_truncated;
  const findingNeedsReview = !local && group === 'skills'
    ? asset.finding_needs_review ?? (hasFinding && asset.attention)
    : hasFinding;
  if (findingNeedsReview) reasons.push('finding');
  if (!local && asset.approval_status === 'unapproved') reasons.push('unapproved');

  if (asset.assessment_status === 'failed') reasons.push('assessment-failed');
  if (asset.assessment_status === 'stale') reasons.push('assessment-stale');

  // Older responses combine collection and assessment gaps. A successful
  // local skill check is also partial by design.
  const assessmentIncomplete = asset.assessment_incomplete
    ?? (asset.root_status === 'ok' && (!local || group !== 'skills' || (!hasFinding && asset.attention)));
  if (asset.assessment_status === 'partial' && assessmentIncomplete) reasons.push('assessment-incomplete');
  return reasons;
}
