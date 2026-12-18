export const DISPLAY_AGENTS = {
  codex:{name:'Codex',product:'codex-cli'},
  claude:{name:'Claude Code',product:'claude-code'},
  hermes:{name:'Hermes Agent',product:'hermes-agent'},
  workbuddy:{name:'WorkBuddy',product:'workbuddy'},
  kiro:{name:'Kiro',product:'kiro'},
  grok:{name:'Grok Build',product:'grok-build'},
  copilot:{name:'GitHub Copilot',product:'github-copilot'},
  cursor:{name:'Cursor',product:'cursor'},
  antigravity:{name:'Antigravity',product:'antigravity'},
  opencode:{name:'OpenCode',product:'opencode'},
  gemini:{name:'Gemini CLI',product:'gemini-cli'},
  cowork:{name:'Claude Cowork',product:'cowork'},
};
export type DisplayAgent = keyof typeof DISPLAY_AGENTS;
export type AgentPresence = 'installed'|'data_only'|'absent';
export type PresenceStatus = {agent_presence?:Partial<Record<DisplayAgent,AgentPresence>>};
export function presenceMessage(presence:AgentPresence|undefined) {
  return presence === 'data_only' ? 'App not found. Local data or logs remain.'
    : presence === 'installed' ? 'Installed on this device'
    : presence === 'absent' ? 'App not found.' : 'Detected on this device';
}
export function setIconPresence(image:HTMLImageElement, presence:AgentPresence|undefined) {
  image.classList.toggle('agent-data-only',presence === 'data_only');
  image.classList.toggle('agent-absent',presence === 'absent');
}
export function agentForProduct(product:string|null):DisplayAgent|undefined {
  const aliases:Record<string,DisplayAgent> = {codex:'codex',claude_code:'claude',copilot:'copilot','copilot-cli':'copilot',hermes:'hermes','kiro-cli':'kiro'};
  if (!product) return;
  if (Object.hasOwn(aliases,product)) return aliases[product];
  return (Object.keys(DISPLAY_AGENTS) as DisplayAgent[]).find(agent => DISPLAY_AGENTS[agent].product === product);
}
