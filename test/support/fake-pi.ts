// A minimal stand-in for the pi ExtensionAPI and pi-subagents, enough to drive SecurityReviewController
// in-process: hooks, tools, commands, the event bus with pi-subagents RPC, and pi's MCP tool behavior
// (tools appear asynchronously after registration; unregistered tools stay listed as "hidden").
import { randomUUID } from "node:crypto";

type Fn = (...args: any[]) => any;

export interface SentMessage {
	message: { customType: string; content: string; details?: any };
	options: any;
}

export class FakePi {
	handlers = new Map<string, Fn[]>();
	listeners = new Map<string, Set<Fn>>();
	commands = new Map<string, any>();
	tools = new Map<string, any>();
	toolInfo = new Map<string, { name: string; exposure: string; sourceInfo?: { path: string } }>();
	/** Runtime agent definitions registered with the fake pi-subagents, by name. */
	agentDefinitions = new Map<string, any>();
	sent: SentMessage[] = [];
	userMessages: string[] = [];
	mcpRegistrations = 0;
	mcpUnregistrations = 0;
	/** Planner MCP tool names the fake server offers once connected. */
	mcpToolNames: string[] = [];
	mcpConnectDelayMs = 30;
	rpcCalls: Array<{ method: string; params: any }> = [];
	/** Every planner round requested (pi-subagents delegation requests), in order. */
	delegations: any[] = [];
	openDelegations = new Map<string, any>();
	cancelledDelegations: string[] = [];
	/** When set, every planner round fails at once with this error. */
	delegationFail: string | undefined;
	/** What pi-subagents saw of the model API in a round that fails (delegationFail). */
	delegationDiagnostics: { errorCount: number } | undefined = { errorCount: 1 };
	rpcFail = new Set<string>();
	/** Runtime agent names whose registration fails. */
	agentFail = new Set<string>();

	constructor(baseTools: string[] = ["read", "bash", "grep", "find", "ls", "edit", "write", "ask_user_question"]) {
		for (const name of baseTools) this.toolInfo.set(name, { name, exposure: "direct" });
		this.events.on("pi-subagents:runtime-agent-register:v1", (req: any) => {
			if (!this.agentFail.has(req.name)) this.agentDefinitions.set(req.name, req.definition);
			req.result = this.agentFail.has(req.name) ? { ok: false, error: new Error(`${req.name} refused by fake`) } : { ok: true, registration: { dispose() {} } };
		});
		// pi-subagents' delegation, which runs planner rounds: a request is taken at once and stays in
		// progress until the test ends it (endRound) or pi-security cancels it.
		this.events.on("prompt-template:subagent:request", (req: any) => {
			this.delegations.push(req);
			if (this.delegationFail) {
				queueMicrotask(() => this.events.emit("prompt-template:subagent:response", { requestId: req.requestId, ownerRunId: req.ownerRunId, nodeId: req.nodeId, status: "failed", error: this.delegationFail, ...(this.delegationDiagnostics ? { providerDiagnostics: this.delegationDiagnostics } : {}) }));
				return;
			}
			this.openDelegations.set(req.requestId, req);
			this.events.emit("prompt-template:subagent:started", { requestId: req.requestId, ownerRunId: req.ownerRunId, nodeId: req.nodeId });
		});
		this.events.on("prompt-template:subagent:cancel", (req: any) => {
			if (!this.openDelegations.delete(req.requestId)) return;
			this.cancelledDelegations.push(req.requestId);
			queueMicrotask(() => this.events.emit("prompt-template:subagent:response", { requestId: req.requestId, ownerRunId: req.ownerRunId, nodeId: req.nodeId, status: "cancelled", error: "Request aborted" }));
		});
		this.events.on("subagents:rpc:v1:request", (req: any) => {
			this.rpcCalls.push({ method: req.method, params: req.params });
			queueMicrotask(() => this.events.emit(`subagents:rpc:v1:reply:${req.requestId}`, this.rpcReply(req.method, req.params)));
		});
	}

	private rpcReply(method: string, params: any): any {
		if (this.rpcFail.has(method)) return { success: false, error: { code: "execution_failed", message: `${method} refused by fake` } };
		switch (method) {
			case "ping":
				return { success: true, data: { methods: ["ping", "spawn", "status", "steer", "stop", "resume"] } };
			case "spawn":
			case "resume": {
				const runId = randomUUID();
				return { success: true, data: { details: { runId, asyncDir: `/tmp/fake-async/${runId}` } } };
			}
			case "steer":
				return { success: true, data: { details: { deliveryStatus: "delivered" } } };
			default:
				return { success: true, data: { details: { state: "running" } } };
		}
	}

	events = {
		on: (name: string, fn: Fn) => {
			if (!this.listeners.has(name)) this.listeners.set(name, new Set());
			this.listeners.get(name)!.add(fn);
			return () => this.listeners.get(name)?.delete(fn);
		},
		emit: (name: string, payload: unknown) => {
			for (const fn of [...(this.listeners.get(name) ?? [])]) fn(payload);
		},
	};

	on(name: string, fn: Fn): void {
		if (!this.handlers.has(name)) this.handlers.set(name, []);
		this.handlers.get(name)!.push(fn);
	}

	async fire(name: string, event: any = {}, ctx: any = undefined): Promise<any> {
		let result: any;
		for (const fn of this.handlers.get(name) ?? []) result = (await fn(event, ctx)) ?? result;
		return result;
	}

	registerCommand(name: string, def: any): void {
		this.commands.set(name, def);
	}
	registerTool(def: any): void {
		this.tools.set(def.name, def);
		this.toolInfo.set(def.name, { name: def.name, exposure: def.exposure ?? "direct" });
	}
	shortcuts = new Map<string, unknown>();
	registerShortcut(key: string, options: unknown): void {
		this.shortcuts.set(key, options);
	}
	registerMessageRenderer(): void {}
	getThinkingLevel(): string {
		return "low";
	}

	registerMcpServer(_name: string, _config: unknown): void {
		this.mcpRegistrations++;
		setTimeout(() => {
			for (const name of this.mcpToolNames) this.toolInfo.set(name, { name, exposure: "direct" });
		}, this.mcpConnectDelayMs);
	}
	unregisterMcpServer(): void {
		this.mcpUnregistrations++;
		for (const name of this.mcpToolNames) this.toolInfo.set(name, { name, exposure: "hidden" });
	}
	/** Simulate tools left behind by an earlier registration in the same pi process. */
	seedHiddenMcpTools(): void {
		for (const name of this.mcpToolNames) this.toolInfo.set(name, { name, exposure: "hidden" });
	}

	getAllTools() {
		return [...this.toolInfo.values()];
	}
	/** Tools declared to the model, as the last setActiveTools call left them. */
	activeTools: string[] = ["read", "bash", "edit", "write"];
	getActiveTools() {
		return [...this.activeTools];
	}
	setActiveTools(names: string[]): void {
		this.activeTools = names.filter((n) => this.toolInfo.has(n) && this.toolInfo.get(n)!.exposure !== "hidden");
	}

	sendMessage(message: any, options: any): boolean {
		this.sent.push({ message, options });
		return true;
	}
	sendUserMessage(text: string): void {
		this.userMessages.push(text);
	}

	/** The planner round in progress, if any. */
	openRound(): any {
		return [...this.openDelegations.values()].at(-1);
	}
	/** End the planner round in progress as pi-subagents would report it. */
	endRound(response: Record<string, unknown> = {}): boolean {
		const req = this.openRound();
		if (!req) return false;
		this.openDelegations.delete(req.requestId);
		this.events.emit("prompt-template:subagent:response", {
			requestId: req.requestId,
			ownerRunId: req.ownerRunId,
			nodeId: req.nodeId,
			status: "completed",
			model: "fake/model",
			...response,
		});
		return true;
	}
	/** The round messages sent to the planner so far. */
	rounds(): string[] {
		return this.delegations.map((d) => String(d.task));
	}
}

/** Stand-in for the sandbox runtime: records commands, never touches the OS sandbox. */
export class FakeSandbox {
	startError: string | undefined;
	selfTestResult: string | undefined;
	started = 0;
	judge: ((host: string, port: number | undefined) => Promise<{ allowed: boolean; reason: string }>) | undefined;
	upstream: unknown;
	execs: Array<{ command: string; fs: unknown; inspect: boolean }> = [];
	refuse: string[] = [];
	/** Mode of the fake proxy; exec switches it to what the policy asks for, like the real sandbox. */
	inspect = false;
	requestJudge: ((request: any) => Promise<{ allowed: boolean; reason: string }>) | undefined;
	options: any;
	async start(judge: any, upstream?: unknown, options?: any): Promise<void> {
		if (this.startError) throw new Error(this.startError);
		this.judge = judge;
		this.upstream = upstream;
		this.options = options;
		this.requestJudge = options?.requestJudge;
		this.started++;
	}
	inspecting(): boolean {
		return this.inspect;
	}
	setJudge(judge: any): void {
		this.judge = judge;
	}
	async selfTest(): Promise<string | undefined> {
		return this.selfTestResult;
	}
	async exec(command: string, _cwd: string, fs: unknown, options: any, _run?: unknown, inspect = false): Promise<{ exitCode: number; refused: string[] }> {
		this.inspect = inspect;
		this.execs.push({ command, fs, inspect });
		options.onData(Buffer.from(`ran: ${command}\n`));
		return { exitCode: 0, refused: this.refuse };
	}
	observe(): { hosts(): unknown[]; stop(): void } {
		return { hosts: () => [], stop() {} };
	}
	async stop(): Promise<void> {}
}

export function fakeCtx(cwd: string, extra: Record<string, unknown> = {}) {
	const notes: string[] = [];
	let aborted = 0;
	const ctx: any = {
		cwd,
		mode: "tui",
		hasUI: true,
		sessionManager: { getSessionId: () => "session-1" },
		isProjectTrusted: () => false,
		ui: {
			notify: (m: string) => notes.push(m),
			setStatus: () => {},
			theme: undefined,
			confirm: async () => true,
			select: async (_title: string, options: string[]) => options[0],
			input: async () => "",
			// pi-security's own dialog (src/ui/dialog.ts) is built and driven with keys, as a user would. The
			// answer comes from confirm, select, and input above, so tests set those as for pi's dialogs.
			// Other custom components (the control panel) are not opened.
			custom: async (factory: any, options: any) => {
				if (!options?.blocked) return undefined;
				let result: unknown;
				const dialog = await factory({ requestRender: () => {}, terminal: { rows: 40 } }, { fg: (_c: unknown, s: string) => s, bold: (s: string) => s }, undefined, (r: unknown) => {
					result = r;
				});
				const spec = dialog.spec as { title: string; body: string; question?: string; choices: string[]; cancel?: number; feedback?: { choice: number; prompt: string } };
				ctx.dialogs.push(dialog.render(100).join("\n"));
				const text = [spec.body, spec.question].filter(Boolean).join("\n\n");
				const yesNo = spec.choices.length === 2 && spec.choices[0] === "Yes";
				const index = yesNo ? ((await ctx.ui.confirm(spec.title, text)) ? 0 : 1) : spec.choices.indexOf(await ctx.ui.select(spec.title, spec.choices));
				if (index < 0) dialog.handleInput("\u001b");
				else {
					dialog.handleInput(String(index + 1));
					dialog.handleInput("\r");
					if (spec.feedback?.choice === index) {
						for (const ch of String((await ctx.ui.input(spec.feedback.prompt, "")) ?? "")) dialog.handleInput(ch);
						dialog.handleInput("\r");
					}
				}
				return result;
			},
		},
		/** Every pi-security dialog shown, as rendered at 100 columns and 40 rows. */
		dialogs: [] as string[],
		waitForIdle: async () => {},
		/** Set to false to act as a session whose agent is in the middle of a turn. */
		idle: true,
		isIdle: () => ctx.idle,
		abort: () => {
			aborted++;
		},
		...extra,
	};
	return { ctx, notes, aborted: () => aborted };
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
