# pi-security

English | [한국어](README-ko.md)

pi-security is an extension for the [pi](https://github.com/earendil-works/pi) coding agent that runs security reviews. You request a review with `/security-review`. The agent you are talking to agrees the scope and the network access rules with you. A separate planner then takes over: it works in short rounds, each starting from the review record, and runs up to 8 separate agents (workers) in parallel to find and verify vulnerabilities (findings). When the review ends pi-security writes a report with evidence and reproduction steps.

## 1. Requirements

| Item | Requirement |
|---|---|
| Operating system | macOS or Linux |
| pi | 1.5 or later |
| Node.js | 22.19 or later |
| pi extensions | [pi-subagents](https://github.com/nicobailon/pi-subagents) 0.90 or later |
| Sandbox tools | On Linux: `bubblewrap`, `socat`, `ripgrep` |
| Optional | Web search for workers needs [pi-web-access](https://www.npmjs.com/package/pi-web-access). Binary analysis needs IDA Pro 9.4 or later, [uv](https://github.com/astral-sh/uv), and [ida-mcp](https://github.com/HexRaysSA/ida-mcp). |

## 2. Installation

```bash
pi install npm:pi-subagents

cd /path/to/pi-security
npm install
pi install /path/to/pi-security
```

`npm install` also builds the extension and sets up what it needs:

- patches the sandbox runtime;
- downloads headless Chromium for workers and Chromium with a window for logins (skip with `PI_SECURITY_SKIP_BROWSER=1`);
- on Linux, lists the steps that need root and runs them with sudo after you confirm: the sandbox tools (`bubblewrap`, `socat`, `ripgrep`) through apt-get, the dedicated bubblewrap of `scripts/setup-ubuntu-bwrap.sh` on Ubuntu 24.04 or later, and the system libraries of the browser. sudo asks for the password itself.

Without a terminal (CI, background installs) or with `PI_SECURITY_SKIP_SUDO=1`, the root steps are printed instead of run. `PI_SECURITY_AUTO_SUDO=1` runs them without the confirmation. Run `npm run setup` to repeat the setup, or run the steps by hand:

```bash
sudo apt-get install bubblewrap socat ripgrep
sudo sh scripts/setup-ubuntu-bwrap.sh    # Ubuntu 24.04 or later
npm run setup-browser -- --login         # add --with-deps on Linux for the system libraries
```

## 3. Quick start

Start pi in the directory that holds the review target and write your request after `/security-review`.

```text
/security-review Review the source code in this directory for authentication and access control issues. No server is running.
```

```text
/security-review Review the API running at http://localhost:8080. Its source code is in this directory. Test accounts are alice/alice123 and bob/bob123. Do not send DELETE requests. The service on localhost:9000 is out of scope.
```

After you enter the request:

1. **Scope:** Your session shows a draft of the targets and goals as a question. Approve it, or type what to change.
2. **Rules:** A dialog shows the proposed network access rules. No network connection is allowed until you approve them.
3. **Review:** The planner and the workers do the review in the background, and the status line at the bottom of the screen shows progress. Your session stays free: ask it about progress or results at any time, or tell it what to change. It records your direction for the planner, which follows it from its next round. When the planner needs a decision from you (for example to give up a goal, or to allow more network access), a dialog asks you.
4. **Report:** When every goal is finished, the report is written to `.pi-security/runs/<run number>/report.md`.

## 4. Commands and shortcut

| Command | What it does |
|---|---|
| `/security-review <request>` | Starts a new review (a run). A directory can have one run in progress at a time. |
| `/security-review pause` | Pauses the run in progress. |
| `/security-review resume [message]` | Continues a paused run, or a run that stopped because pi exited. A message is kept as a direction for the planner. |
| `/security-review stop` | Stops the run. You choose whether to keep or delete its results. |
| `/security-review continue [message]` | Reopens a run that has ended and gives it further instructions. A completed run requires a message. |
| `/security-review report` | Collects the findings of completed runs into `./security-review.md`. |
| `/security-review runs` | Opens the list of runs in this directory. You can delete runs there. |
| `/security-review web [open \| stop]` | Starts, opens, or stops the web UI, which shows the review record in a browser. |

The web UI needs no access key: it listens on all network interfaces (`0.0.0.0`) and opens at `http://<IP>:<port>/`, from this machine or from another host. The port is fixed per directory (47100–47899), and the addresses appear in pi and at the bottom of the control panel. Only IP addresses are served, not host names. Questions the run asks you (scope, rules of engagement, decisions, logins) open in a window on the page as well as in pi; the first answer, from either place, is taken. Anyone who can reach the port can read the review records, which may contain tokens or credentials, and can answer those questions (approve rules included), and the traffic is not encrypted, so use it on trusted networks only and stop it with `/security-review web stop` when you do not need it.

`ctrl+]` opens the control panel. It shows the plan, tasks, findings, and rules, and lets you switch individual rules on and off.

## 5. Rules of engagement

The rules decide which network access is allowed during a run. You state your restrictions in plain language in the request, and your session turns them into rules for you to approve. Keep the following in mind when you write them.

- **Only allowed connections go through.** Every shell command of your session and the workers runs in a sandbox (the planner has no shell), and a connection that no allow rule matches is blocked. When both an allow rule and a deny rule match, the connection is blocked.
- **Some restrictions are enforced and some are not.** The sandbox enforces restrictions on hosts, ports, HTTP methods, and paths. Requirements such as a request rate limit or "do not lock accounts" become advisories, which the agents receive only as instructions.
- **Restricting methods or paths constrains the whole run.** To judge single requests, the sandbox has to decrypt HTTPS traffic. With even one such rule, WebSocket, gRPC, database clients, and Java HTTP clients stop working for every host.
- **Programs that bypass the proxy cannot connect.** Only HTTP clients, `ssh`, `scp`, `sftp`, and `pisec-connect HOST PORT` connect according to the rules. Programs such as `nc` and `nmap`, and all UDP and ICMP traffic, are blocked whatever the rules say.
- **Some features run outside the sandbox.** These are the IDAPython code that workers run in IDA, the web search tools, and on macOS the browser window where you log in yourself. The browser and IDA are used only in runs where you approved their rules (`browser.use`, `ida.use`).

## 6. Results and stored files

| Path | Contents |
|---|---|
| `.pi-security/runs/<run number>/report.md` | The report of one run, written when the run ends or is stopped. |
| `./security-review.md` | The consolidated report written by `/security-review report`. It covers completed runs only and merges duplicate findings. |
| `.pi-security/security.db` | The record of every run. Later runs reuse the facts and findings of earlier ones. |

pi-security creates a `.gitignore` in `.pi-security/` so the directory is not committed. Records and reports can contain tokens and account credentials as they were observed, so check them before sharing.

## 7. Configuration

Settings are read from `~/.pi/agent/pi-security.json` (all projects), then `<project>/.pi/pi-security.json` (projects that pi trusts), then the file named by the `PI_SECURITY_CONFIG` environment variable. A later file overrides an earlier one. Every setting is optional.

| Setting | Default | Description |
|---|---|---|
| `workerModel` | pi-subagents default | Model for workers. |
| `plannerModel` | Session model | Model for the planner's rounds, as `"provider/model"`. |
| `plannerThinking` | Session level | Thinking level for the planner's rounds, for example `"low"`. |
| `workerThinking` | pi-subagents default | Thinking level for workers, for example `"low"`. |
| `reportModel` | Session model | Model that writes the consolidated report, as `"provider/model"`. |
| `maxWorkers` | `8` | Number of workers that run at the same time (1 to 8). |
| `outputLanguage` | `"auto"` | Language of records and reports. `"auto"` follows the language of the request. |
| `sandbox` | `true` | `false` starts new runs without the sandbox and without asking. See below. |

### Turning off the sandbox

```json
{ "sandbox": false }
```

With `"sandbox": false`, new runs start without the sandbox, and pi-security shows a warning when each run starts. Shell commands of your session and the workers, and the workers' browser, are then not restricted by the approved rules: the rules reach the agents only as instructions. Runs that started with the sandbox keep it when they are resumed. Use this setting only when the sandbox cannot run on your machine and you accept that the rules are not enforced.

## 8. Troubleshooting

- **A "Sandbox unavailable" warning appears.** The sandbox test failed when the run started. On Linux, check the tools and the Ubuntu setup in section 2. If you continue without the sandbox, the rules are not enforced.
- **A new run does not start and pi reports "run #N is still active".** The previous run has not ended. Continue it with `/security-review resume` or stop it with `/security-review stop`.
- **A worker keeps getting blocked.** Open the Constraints tab of the control panel to see which rule blocked it. If the access is needed, tell your session; it proposes new rules for you to approve.
