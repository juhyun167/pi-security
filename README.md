# pi-security

English | [한국어](README-ko.md)

pi-security is an extension for the [pi](https://github.com/earendil-works/pi) coding agent that runs security reviews. You request a review with `/security-review`. The agent you are talking to agrees the scope and the network access rules with you. A separate planner then takes over: it works in short rounds, each starting from the review record, and runs up to 32 separate agents (workers) in parallel to find and verify vulnerabilities (findings). When the review ends pi-security writes a report with evidence and reproduction steps.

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

**Workers that share one target.** The planner marks every intent with what it can run beside (`target_use`), and pi-security starts the intents accordingly. The planner judges this from the record. When there is one instance of the target (one VM, one test server) and a wrong guess is costly, say in the request how cautious it should be:

| Use | Meaning | Starts |
|---|---|---|
| `none` | Sends the target nothing (reading code, analyzing binaries, building tools). | Always. |
| `shared` | Tests the target and leaves it as it found it. | While no exclusive intent runs. |
| `exclusive` | May stop, crash, block, or reconfigure the target, or needs the target undisturbed for its result to mean anything. | When no shared or exclusive intent runs. |

A shared intent queued behind an exclusive one that waits is held back too, so the exclusive intent is not kept waiting forever. The control panel and the web UI mark these intents "Exclusive" or "Shared" (an intent that does not touch the target is not marked), and say of a queued intent which intents it waits for. In the web UI's Work card, pointing at an exclusive intent shows the time it had the target to itself. Intents recorded before this mark existed count as shared. This orders the work; it does not restrain a worker: a worker in a `none` or `shared` intent is told not to disturb the target, and nothing stops it if it does.

## 4. Commands and shortcut

| Command | What it does |
|---|---|
| `/security-review <request>` | Starts a new review (a run). A directory can have one run in progress at a time. |
| `/security-review pause` | Pauses the run in progress. |
| `/security-review pause in 4h30m` | Schedules the pause: the run pauses by itself after that time. `pause at 18:30` names the time of day, and `pause cancel` removes the schedule. The web UI sets the same schedule with a slider. |
| `/security-review resume [message]` | Continues a paused run, or a run that stopped because pi exited. A message is kept as a direction for the planner. |
| `/security-review stop` | Stops the run. You choose whether to keep or delete its results. |
| `/security-review auto [on \| off]` | Switches auto mode for the run in progress (or, without one, for the next run), or says which it is. See below. |
| `/security-review continue [message]` | Reopens a run that has ended and gives it further instructions. A completed run requires a message. |
| `/security-review report` | Collects the findings of completed runs into `./security-review.md`. |
| `/security-review runs` | Opens the list of runs in this directory. You can delete runs there. |
| `/security-review web [open \| stop]` | Starts, opens, or stops the web UI, which shows the review record in a browser. |

The web UI needs no access key: it listens on all network interfaces (`0.0.0.0`) and opens at `http://<IP>:<port>/`, from this machine or from another host. The port is fixed per directory (47100–47899), and the addresses appear in pi and at the bottom of the control panel. Only IP addresses are served, not host names. Questions the run asks you (scope, rules of engagement, decisions, logins) open in a window on the page as well as in pi; the first answer, from either place, is taken. Anyone who can reach the port can read the review records, which may contain tokens or credentials, and can answer those questions (approve rules included), and the traffic is not encrypted, so use it on trusted networks only and stop it with `/security-review web stop` when you do not need it.

**Auto mode** keeps a run going while you are away. It is off unless you set `"autoMode": true` or enter `/security-review auto on`, which also works in the middle of a run. You still confirm the scope and the first rules of a run yourself. After that:

- A question (new rules, a decision the planner asks for, what a continued run adds) waits 30 seconds for you, in pi and in the web UI. If nobody answers, a reviewer model answers in your place by what you wrote: your request, the confirmed scope, and your later directions. It approves rule changes unless they cross a limit you stated in so many words, and it keeps a goal unless the records show the goal is technically out of reach.
- A login nobody answers within 30 seconds counts as not possible for now, and is not asked for again until you answer something or type a message.
- A run paused by a model API failure is resumed by itself after 1, 2, 5, 10, and 15 minutes, up to six times; a refused key or an empty balance is not retried. `/security-review pause` while it waits keeps the run paused until you resume it.
- Every automatic decision is recorded with its reason and listed in the run's report. No fixed list of forbidden changes backs the reviewer: write the limits that matter to you into the request (for example "only staging.example.com; production must not be touched"). There is no cost limit either.

`ctrl+\` opens the control panel (setting `panelShortcut`). It shows the plan, tasks, findings, and rules, and lets you switch individual rules on and off.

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

When the scope allows testing the target, a finding is `confirmed` only with a proof of concept saved in `.pi-security/runs/<run number>/intents/`. Without one it is recorded as `likely`.

pi-security creates a `.gitignore` in `.pi-security/` so the directory is not committed. Records and reports can contain tokens and account credentials as they were observed, so check them before sharing.

## 7. Configuration

Settings are read from `~/.pi/agent/pi-security.json` (all projects), then `<project>/.pi/pi-security.json` (projects that pi trusts), then the file named by the `PI_SECURITY_CONFIG` environment variable. A later file overrides an earlier one. Every setting is optional.

Settings are read again when pi starts and when a run is resumed or continued, so you can pause a run, change the file, and resume it. A resumed run uses the new settings: workers started from then on use the new worker settings, and a paused worker that was launched with other settings is replaced by a new worker, which reads what was already recorded. `autoMode`, `sandbox`, and `outputLanguage` apply to the run itself only when the file changed them since the run last read them, so `/security-review auto on|off` for a run stays as you set it. If the file turns the sandbox on and it cannot start, the run stays paused. `panelShortcut` and `webPort` take effect after `/reload`.

| Setting | Default | Description |
|---|---|---|
| `workerModel` | pi-subagents default | Model for workers. |
| `plannerModel` | Session model | Model for the planner's rounds, as `"provider/model"`. |
| `plannerThinking` | Session level | Thinking level for the planner's rounds, for example `"low"`. |
| `workerThinking` | pi-subagents default | Thinking level for workers, for example `"low"`. |
| `reportModel` | Session model | Model that writes the consolidated report, as `"provider/model"`. |
| `maxWorkers` | `32` | Number of workers that run at the same time (1 to 32). |
| `workerTimeoutMinutes` | `120` | Minutes after which a worker is stopped (5 to 240). A worker that settles its intent earlier ends earlier. An intent that needs the target to itself can hold it for this long. |
| `workerWrapUpMinutes` | `3` | Minutes before a worker's time limit (`workerTimeoutMinutes`) at which it is told to record what it has and to finish (0 to 30, at most half of the limit). From then on tools that take long are refused. `0` turns it off. |
| `outputLanguage` | `"auto"` | Language of records and reports. `"auto"` follows the language of the request. |
| `sandbox` | `true` | `false` starts new runs without the sandbox and without asking. See below. |
| `autoMode` | `false` | `true` starts new runs in auto mode (section 4). `/security-review auto on\|off` switches it for a run. |
| `autoModeWaitSeconds` | `30` | Auto mode: how long a question waits for you before it is answered automatically (5 to 3600). |
| `autoModeModel` | Session model | Auto mode: model of the reviewer that answers in your place, as `"provider/model"`. When pi does not know it, the session's model answers, and pi-security says so when auto mode starts. |
| `autoModeThinking` | `"medium"` | Auto mode: thinking level of the reviewer, for example `"high"`. Clamped to what the model supports. |

### Turning off the sandbox

```json
{ "sandbox": false }
```

With `"sandbox": false`, new runs start without the sandbox, and pi-security shows a warning when each run starts. Shell commands of your session and the workers, and the workers' browser, are then not restricted by the approved rules: the rules reach the agents only as instructions. A paused run follows a change of this setting when it is resumed. Use this setting only when the sandbox cannot run on your machine and you accept that the rules are not enforced.

## 8. Troubleshooting

- **A "Sandbox unavailable" warning appears.** The sandbox test failed when the run started. On Linux, check the tools and the Ubuntu setup in section 2. If you continue without the sandbox, the rules are not enforced.
- **A new run does not start and pi reports "run #N is still active".** The previous run has not ended. Continue it with `/security-review resume` or stop it with `/security-review stop`.
- **pi reports that the model declined a request.** The model, or its provider's safety filter, refused what one worker asked. Only that intent fails: the other workers go on, and the planner decides whether another method can settle it. If this happens often, set `workerModel` to a model you may use for security work, then pause and resume the run.
- **A worker keeps getting blocked.** Open the Constraints tab of the control panel to see which rule blocked it. If the access is needed, tell your session; it proposes new rules for you to approve.
