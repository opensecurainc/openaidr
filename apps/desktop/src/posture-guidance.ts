import type { AttentionReason } from './posture-attention';

const categories = {
  apps: { asset: 'app', dashboard: 'AI Apps' },
  components: { asset: 'component', dashboard: 'AI Supply Chain' },
  skills: { asset: 'skill', dashboard: 'AI Skills' },
};

export function attentionGuidance(reason: AttentionReason, group: keyof typeof categories, local: boolean) {
  const { asset, dashboard } = categories[group];
  switch (reason) {
    case 'finding':
      if (group === 'components') return {
        label: 'Review advisories',
        nextStep: local
          ? 'Check the advisories for this version and update or replace the component if affected.'
          : 'Review the advisories in AI Supply Chain and ask IT which update to use.',
      };
      return {
        label: 'Review findings',
        nextStep: local
          ? `Verify the findings before using this ${asset}. Update or remove it if affected.`
          : `Review findings in the dashboard under ${dashboard} before use.`,
      };
    case 'unapproved':
      return {
        label: 'No organization approval',
        nextStep: `Ask IT if you can use this ${asset}.`,
      };
    case 'assessment-failed':
      return {
        label: 'Assessment failed',
        nextStep: local
          ? 'Check Automatic checks and Credit details on Posture Overview.'
          : 'Ask IT to check why the assessment failed.',
      };
    case 'assessment-stale':
      return {
        label: 'Assessment out of date',
        nextStep: local
          ? 'Check Automatic checks on Posture Overview for a newer assessment.'
          : 'Ask IT for an assessment of the current version.',
      };
    case 'assessment-incomplete':
      return {
        label: 'Assessment incomplete',
        nextStep: local
          ? group === 'skills'
            ? 'Check Review coverage in Installation details and inspect any missed files.'
            : `Review the ${asset} directly before relying on this assessment.`
          : 'Ask IT to check what the assessment missed.',
      };
  }
}
