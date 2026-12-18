# Data handling

[Back to the overview](../README.md)

What leaves a machine that runs OpenAIDR, what the dashboard server keeps, and
what the OpenSecura Intelligence service receives and retains. This page
describes the software's behavior; it is not a legal privacy policy.

## What the sensor collects

The sensor on each enrolled device collects coding agent activity through two
inputs, installed agent hooks and native OpenTelemetry exports, and sends it to
the OpenAIDR server the device is enrolled with. Retained fields depend on the
agent and on the capture controls below.

| Information | Hooks | Native OpenTelemetry |
| --- | --- | --- |
| User prompts | Prompt text | Length only by default; optional text for Claude Code |
| Assistant responses | Final message text | Off by default |
| Tool activity | Inputs, result text, commands, paths, URLs | Tool metadata and allowed detail fields |
| Session context | Session id, working directory, model, device, OS user | Session, service, host, model, account |
| Usage and cost | Not collected | Tokens, costs, timings, metrics |
| Policy decisions | Backend decision at supported hook boundaries | The agent's own decision records |

The sensor also reports device identity on enrollment and every heartbeat (the
hardware serial number and UUID, the OS installation id, and how they were
read), inventories of installed AI applications, MCP servers, plugins, and
skills, and configuration posture findings about agent settings files. Posture
checks report file paths and matching rule ids, never credential values.

### Antigravity CLI accounting

The sensor reads completed CLI responses from the standard transcript under
`~/.gemini/antigravity-cli/brain`. It uses the recorded model and token counts
to estimate usage. Free and API-key connections keep this accounting local.

With organization enrollment, the sensor first confirms the current enrollment
with the workspace. It can then send up to 30 local calendar days of usage,
starting no earlier than that enrollment. Each record contains a hashed response
ID, timestamp, model, input, output and cache token counts, and an estimated
cost and price date when available. The accounting request excludes transcript
content and file paths. The workspace counts retries once.

To stop delivery, disable telemetry or add `antigravity` to
`telemetry.disabled_agents`. Update the workspace server first. If the server
cannot accept reports, unconfirmed records stay eligible until they expire.

### Transcript history on enrolled devices

On a self-hosted server, importing pre-installation history, recovering
activity from sensor downtime, and scoring imported history are separate
choices. All start off. An IT admin can enable them in
[Agent history and recovery](guide.md#agent-history-and-recovery). These
controls apply only to enrolled devices. Local Usage can still read supported
usage records to calculate totals on your device.

History import includes home folder paths and supported transcript activity.
Downtime recovery covers at most seven days after an enabled sensor stops.
It requires fresh permission after restart. Both honor capture settings and
redaction. Recovered activity is marked **Recovered** on the Evidence timeline.
Findings from recovery can send alerts if received within a day. Importing
pre-installation history does not send alerts. Scoring sends imported
actions and context to the configured Guardrail service. Turning off an
option does not remove data already received.

## Controls before anything leaves the machine

| Setting | Default | Effect |
| --- | --- | --- |
| `capture.prompt_text` | on | Prompt text in hook and transcript events |
| `capture.response_text` | on | Response text in hook and transcript events |
| `capture.tool_input`, `capture.tool_output` | on | Tool inputs and outputs |
| `capture.max_text_bytes` | 16384 | Upper bound on retained text per field |
| `capture.redact` | on | Secret redaction before an event is queued |
| `telemetry.capture_prompts` | off | Prompt and response content in OpenTelemetry exports |
| `telemetry.capture_tool_details` | on | Tool argument and output fields in OpenTelemetry exports |

The server sends the tenant's capture settings at enrollment and on every
heartbeat. A device can disable a field locally but cannot enable one the
tenant disabled, and cannot turn redaction off when the tenant requires it.
Secret redaction uses the patterns in `packages/common` and runs on the device
before the event enters the delivery queue; the native receiver always applies
it and removes raw API bodies. Transcript collectors are opt-in. Fields that
capture disables are sent as metadata-only records, never as altered content.

The dashboard server repeats credential masking on incoming events and telemetry
exports. This protects records sent by older sensors. It also checks readable
rejected events and masks session evidence before investigation. Pattern matching
can miss secrets. Invalid wire bytes are retained as received.

### Masking older records

Back up the database first. In the server environment, set the database and
tenant configuration for the workspace you intend to update. Run
`python -m openaidr.server.credential_cleanup preview` to see the tenant, rule
version, affected row counts and plan digest. Check them before proceeding.

To apply the plan, run
`python -m openaidr.server.credential_cleanup execute --sha256 DIGEST --request-id UUID`
with the preview digest and a new UUID. The command commits in batches and
records counts in the audit log. Changes are irreversible. After a restore,
preview and apply again if necessary.

The command covers event bodies and search fields, telemetry exports, readable
rejected events and exports, and rule finding titles and summaries. It leaves
sealed snapshots, hook checks, review evidence and investigation records intact.

## Where model prices come from

When cost processing is enabled, the dashboard server requests a public price
catalog from `https://api.opensecura.ai/v1/pricing/models`. The request can
include the previous catalog's ETag. It contains no tenant ID, authentication
key, model names, prompts or token counts. The service sees the source IP
address and the time of the request. The server keeps a local copy and checks
for updated prices daily. When a refresh fails, it keeps the previous rates
and retries in an hour.

When telemetry is enabled, the sensor checks the same catalog for local
estimates. Only an HTTP 401 response triggers a fallback to GitHub. The sensor
asks `api.github.com` for the latest commit that changed the LiteLLM price
file. For a new revision, it fetches that file from `raw.githubusercontent.com`
at the specified commit. These requests use your proxy settings. GitHub can
see the source IP address and request time. The requests contain no device
credentials, model names, prompts or usage counts. The sensor keeps rates on
disk for offline use.

For a local estimate, the desktop can apply prices from the first direct
download to earlier calls with matching models and sufficient usage data.
Usage shows how many estimates use these rates. Prices at the time of the
calls may have differed. This estimate leaves recorded costs, workspace
reports, and gaps between known pricing periods unchanged.

## What the dashboard server keeps

The server you run stores the delivered events, inventories, posture findings,
guardrail decisions, usage and cost records, audit logs, and user accounts in
its PostgreSQL database. Retention is configured under **Administration >
Settings**. The server can request public prices without an Intelligence
connection. It sends evidence to the Intelligence service only when a connection
is configured. New local workspaces configure a free connection automatically.
Existing workspaces keep their configured connection.

### Sign-ins and account access

**Administration > Audit Logs > Sign-ins** shows successful and failed
password sign-ins. Records include the time, outcome, account when known,
and the source address and browser when available. Failed attempts can
include the submitted email address if it looks like an email. The audit
record omits the password. Each server process records up to five failures
per minute per source and account. Further failures are counted in the next
recorded failure for that source and account.

**Administration > Users and Roles** lets IT Admins disable, enable or remove
another account. Disabling preserves roles and blocks access on the next
request. Removal deletes the account and withdraws pending invitations for
that email. To restore access after removal, send a new invitation. The audit
log keeps past actions, invitation approvals, role and status changes, and
revoked dashboard MCP access. These records can identify removed users.

## What the OpenSecura Intelligence service receives

With a connection configured, the server calls the Intelligence service for
model-backed capabilities: guardrail assessments of prompts, tool calls, and
results, detection investigations, URL reputation, package vulnerability
lookups, application research, skill assessment, and the Overview, session,
and assistant summaries. Each request carries the content the capability
needs, after the capture controls and redaction above have been applied, and
the workspace's tenant id. Free enrollment also sends random installation and
device IDs and an enrollment secret. The service stores a hash of the secret,
not its original value.

- Request contents are not stored by the service.
- Account and request metadata is retained for accounting and abuse monitoring:
  installation and device identity, the source IP address, timestamps, the
  capability called, and usage and cost records. Request content is excluded.
- Guardrails fail open. If the service is unreachable, slow, or out of
  allowance, the action is allowed and the app shows that guardrails are
  inactive. Native agent permissions and sandboxes still apply.

The free usage allowance and its caps are described in the
[open source plan](open-source-plan.md). A privacy policy from OpenSecura
will state the legal terms for the service; until it is published, this page
is the authoritative description of the software's behavior.
