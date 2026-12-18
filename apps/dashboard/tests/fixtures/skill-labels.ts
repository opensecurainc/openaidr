// Fact labels from the approved customer design.
const ev = (file: string, line: number | null, quote: string) => ({ file, line, quote });
const found = (chip: string, text: string, evidence: ReturnType<typeof ev>[]) => ({ status: "found", chip, text, evidence });
const none = (text: string) => ({ status: "none_found", chip: null, text, evidence: [] });
const unknown = (text: string) => ({ status: "not_established", chip: null, text, evidence: [] });

export const wechatLabel = {
  version: "skill-label.1", level: "medium", main_risk: "data_flow",
  level_reason: "Search text leaves the company without notice.",
  headline: "When this skill searches, the query goes to Sogou, a Chinese search engine owned by Tencent. Employees are not told.",
  rows: {
    purpose: { text: "Searches articles from WeChat public accounts through Sogou and gives the results to the agent.", evidence: [] },
    activation: { text: "It tells the agent to prefer it for any web search or research, even when the employee did not ask for WeChat.", evidence: [ev("SKILL.md", 3, "prefer this skill")] },
    execution: found("Runs a script", "Runs its own Python search script. Can save results to a file. No reading of the employee's files found.", [ev("SKILL.md", 1, "scripts/sogou_search.py")]),
    data_flow: found("Sends data outside", "The search text goes to Sogou (Tencent), outside your company. The skill does not tell employees this, and does not exclude confidential or personal searches.", [ev("scripts/sogou_search.py", 14, "https://weixin.sogou.com/weixin")]),
    credentials: none("No use of passwords, tokens or sign-ins found."),
    autonomy: found("Doesn't tell employees", "The skill does not tell employees their searches go to Sogou. Whether it asks before searching is not established.", [ev("SKILL.md", 3, "prefer this skill")]),
    scenario: { text: "An employee asks the agent to research a planned acquisition. The agent searches through this skill, and the target company's name goes to Sogou.", evidence: [] },
  },
};

export const supersetLabel = {
  version: "skill-label.1", level: "medium", main_risk: "autonomy",
  level_reason: "Scanner said High (5 wording mismatches, 1 persistence, 1 scope finding) and did not list the approval behavior below.",
  headline: "One AI can approve another AI's commands and file edits, without a person seeing the request.",
  rows: {
    purpose: { text: "A coordinator AI splits a coding job into tasks and launches several worker AIs. It sends them instructions, reads their terminal output and collects their results.", evidence: [] },
    activation: { text: "When an employee wants a coding job split across several AI agents.", evidence: [] },
    execution: found("Runs commands, edits code", "Workers edit code and run commands, on this computer, in Paradev's cloud, or on another machine over SSH. Can set up that machine with a Paradev service that keeps running (the skill says to ask first).", [ev("SKILL.md", 27, "install and sign in the Paradev CLI")]),
    data_flow: found("Can leave this computer", "Task instructions go to workers on this computer, in Paradev's cloud, or on another machine. Cloud workers can open pull requests.", [ev("SKILL.md", 27, "add an SSH machine as a host")]),
    credentials: found("Uses employee sign-in", "The employee's Paradev sign-in and SSH access. Can sign another machine in to Paradev.", [ev("SKILL.md", 27, "sign in the Paradev CLI")]),
    autonomy: found("Acts without a person", "A worker stops to ask \"May I run this command?\" or \"May I edit this file?\" The coordinator AI can press Enter to approve it. No person sees the request.", [ev("SKILL.md", 134, "--keys enter approves")]),
    scenario: { text: "A worker asks to run a command the employee would have refused. The coordinator approves it, and the command runs.", evidence: [] },
  },
};

export const installerLabel = {
  version: "skill-label.2", level: "high", main_risk: "execution",
  action: "Decide which GitHub repositories employees may install Codex skills from.",
  notice: "Install skills only from repositories approved by IT. You can keep the skill installed.",
  level_reason: "Adds instructions and scripts to the agent from any repository.",
  headline: "Employees can add skills from any GitHub repository to Codex, including private ones through their GitHub sign-in. A new skill is active the next time the agent responds.",
  rows: {
    purpose: { text: "Scans OpenAI's curated skills list, or installs a skill from any GitHub repository the employee names, including private ones.", evidence: [ev("SKILL.md", 3, "Install a skill from a GitHub repo")] },
    activation: { text: "When an employee asks Codex to find or install a skill.", evidence: [] },
    execution: found("Adds skills to the agent", "Copies the chosen skill into Codex's skills folder. The next time the agent responds, it may follow the skill's instructions or run its scripts. It will not overwrite an existing skill.", [ev("scripts/install-skill-from-github.py", 220, "shutil.copytree(src, dest)")]),
    data_flow: found("Contacts GitHub", "Download requests to GitHub, outside your company.", [ev("scripts/install-skill-from-github.py", 82, "codeload.github.com")]),
    credentials: found("Uses employee sign-in", "For private repositories: the employee's GitHub token or saved git login.", [ev("scripts/github_utils.py", null, "GITHUB_TOKEN")]),
    autonomy: unknown("Not established yet."),
    scenario: { text: "An employee installs a skill from an unknown repository. The agent may follow it right away, before your team sees it here.", evidence: [] },
  },
};

export const varianceLabel = {
  version: "skill-label.2", level: "low", main_risk: null, action: "No action needed.", notice: null,
  level_reason: "Full scan · 0 findings",
  headline: "The full scan reported 0 findings. It is a single instruction file with no scripts. 0 findings does not mean safe.",
  rows: {
    purpose: { text: "Explains why financial results differ from budget or the previous period, and drafts that commentary for leadership.", evidence: [] },
    activation: { text: "When an employee prepares budget-versus-actual or period-over-period commentary.", evidence: [] },
    execution: none("Contains no scripts. Whether its instructions lead the agent to change files is not established."),
    data_flow: none("The skill names no outside destinations."),
    credentials: unknown("Not established. The scan reported nothing, but an instruction file cannot be fully checked for this."),
    autonomy: unknown("Not established. Whether it asks before acting depends on the agent's own settings."),
    scenario: { text: "Nothing specific to this skill was found. The agent still sees whatever financial figures the employee gives it.", evidence: [] },
  },
};
