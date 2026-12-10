// One worker's connection to the ida-mcp server (docs/DESIGN.md §34.5). The server runs outside the
// sandbox from the user's own ida-mcp installation, with pi-security's private ida-nexus state, so it
// only sees the databases pi-security opened and never the user's IDA GUI. Every worker has its own
// server ("current database" and Python globals are per server); workers that open the same binary
// share one IDA process through ida-nexus, and their calls on it run one at a time.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { mkdirSync, realpathSync } from "node:fs";
import type { IdaServer } from "./install.ts";
import { endIdaDetached, ownedIda } from "./processes.ts";
import { idaPaths } from "./store.ts";

export interface IdaLaunch {
	command: string;
	args: string[];
	env: Record<string, string>;
	cwd: string;
}

/** Variables of pi's environment the server and IDA may see; model credentials and the rest stay out. */
const PASSED = new Set(["HOME", "PATH", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "TERM"]);
/**
 * Windows: what Python, uv, and IDA need there. APPDATA holds IDA's user directory (its license and
 * ida-config.json), SYSTEMROOT is needed for sockets and random numbers.
 */
const PASSED_WINDOWS = new Set(["SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USERNAME", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES", "TEMP", "TMP", "PATHEXT", "COMSPEC", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"]);
const PASSED_PREFIX = /^(IDA|HEXRAYS_|UV_)/;
/**
 * Passed prefixes also cover credentials (UV_PUBLISH_TOKEN, UV_INDEX_<NAME>_PASSWORD, an index URL with
 * a password in it). Those stay out: a private package index that needs them cannot be used for the server.
 */
const CREDENTIAL_NAME = /(TOKEN|PASSWORD|PASSWD|SECRET|CREDENTIAL|USERNAME|KEY|AUTH)/i;
const CREDENTIAL_VALUE = /:\/\/[^/\s@]+@/;
/** Set by pi-security; values from pi's environment are not used. */
const OWN = new Set(["IDA_NEXUS_STATE_DIR", "IDA_MCP_STATE_DIR", "UV_PROJECT_ENVIRONMENT", "IDA_MCP_ID"]);

/**
 * The server's environment. Python code run in IDA can read it, so only what the server, uv, and IDA
 * need is passed (docs/DESIGN.md §34.5).
 */
export function serverEnvironment(base: NodeJS.ProcessEnv, root: string, server: IdaServer, platform: NodeJS.Platform = process.platform): Record<string, string> {
	const p = idaPaths(root);
	const env: Record<string, string> = {};
	const windows = platform === "win32";
	for (const [key, v] of Object.entries(base)) {
		// Windows names have no case: Path is PATH. They are passed in upper case, once.
		const k = windows ? key.toUpperCase() : key;
		if (typeof v !== "string" || v === "" || OWN.has(k)) continue;
		if (PASSED.has(k) || (windows && PASSED_WINDOWS.has(k)) || (PASSED_PREFIX.test(k) && !CREDENTIAL_NAME.test(k) && !CREDENTIAL_VALUE.test(v))) env[k] = v;
	}
	env.IDA_NEXUS_STATE_DIR = p.nexus;
	env.IDA_MCP_STATE_DIR = p.mcp;
	env.PYTHONDONTWRITEBYTECODE = "1";
	// The server's packages go to pi-security's directory, never into the installation they come from.
	if (server.kind === "project") env.UV_PROJECT_ENVIRONMENT = p.venv;
	return env;
}

export function serverLaunch(server: IdaServer, opts: { uv: string; uvx?: string; root: string; env?: NodeJS.ProcessEnv }): IdaLaunch {
	const env = serverEnvironment(opts.env ?? process.env, opts.root, server);
	const cwd = idaPaths(opts.root).work;
	if (server.kind === "project") return { command: opts.uv, args: ["run", "--frozen", "--no-dev", "--project", server.dir, "ida-mcp", "stdio", "--agent=pi-security"], env, cwd };
	return { command: opts.uvx ?? opts.uv, args: opts.uvx ? ["ida-mcp", "stdio", "--agent=pi-security"] : ["tool", "run", "ida-mcp", "stdio", "--agent=pi-security"], env, cwd };
}

export interface IdaCallResult {
	text: string;
	structured?: unknown;
	isError: boolean;
}

/** The database ida-nexus keeps for an input: the input itself when it is one, else <input>.i64. */
export function databaseOf(input: string): string {
	let path = input;
	try {
		path = realpathSync(input);
	} catch {
		// not there yet
	}
	return /\.(i64|idb)$/i.test(path) ? path : `${path}.i64`;
}

export interface IdaSessionOptions {
	launch: IdaLaunch;
	/** pi-security's IDA directory (processes are only ended while their command line names it). */
	root: string;
	clientName: string;
	/** How long the server may take to start (the first start prepares its environment). */
	startTimeoutMs?: number;
	/** Node for the detached helper that ends a stuck IDA after the worker is gone. */
	node?: string;
}

export class IdaSession {
	private client: Client | undefined;
	private transport: StdioClientTransport | undefined;
	private starting: Promise<Client> | undefined;
	private stderr = "";
	private closed = false;
	private readonly inflight = new Set<AbortController>();
	/** Databases this worker opened, for ending only their IDA processes. */
	private readonly databases = new Set<string>();
	private readonly opts: IdaSessionOptions;
	/** Settles when the server of a closed session has exited (or was told to). */
	private closing: Promise<void> = Promise.resolve();

	constructor(opts: IdaSessionOptions) {
		this.opts = opts;
	}

	private async start(): Promise<Client> {
		if (this.closed) throw new Error("the IDA session has ended");
		const { launch } = this.opts;
		mkdirSync(launch.cwd, { recursive: true });
		const transport = new StdioClientTransport({ command: launch.command, args: launch.args, env: launch.env, cwd: launch.cwd, stderr: "pipe" });
		transport.stderr?.on("data", (chunk: Buffer) => {
			this.stderr = (this.stderr + chunk.toString("utf8")).slice(-4000);
		});
		const client = new Client({ name: this.opts.clientName, version: "1" });
		const timeout = this.opts.startTimeoutMs ?? 180_000;
		let timer: ReturnType<typeof setTimeout> | undefined;
		try {
			await Promise.race([
				client.connect(transport),
				new Promise<never>((_, reject) => {
					timer = setTimeout(() => reject(new Error(`the ida-mcp server did not start within ${Math.round(timeout / 1000)} s`)), timeout);
				}),
			]);
		} catch (error) {
			await client.close().catch(() => {});
			const tail = this.stderr.trim().split("\n").slice(-8).join("\n");
			throw new Error(`${(error as Error).message}${tail ? `\nserver output:\n${tail}` : ""}`);
		} finally {
			clearTimeout(timer);
		}
		// The worker ended while the server was starting: nothing would close it otherwise.
		if (this.closed) {
			await client.close().catch(() => {});
			throw new Error("the IDA session has ended");
		}
		this.transport = transport;
		this.client = client;
		return client;
	}

	private connection(): Promise<Client> {
		this.starting ??= this.start().catch((error) => {
			this.starting = undefined;
			throw error;
		});
		return this.starting;
	}

	/** Tool names the server offers (for the self-test). */
	async toolNames(): Promise<string[]> {
		const client = await this.connection();
		return (await client.listTools()).tools.map((t) => t.name);
	}

	/** Remember a database this worker opened. */
	noteDatabase(input: string): void {
		this.databases.add(databaseOf(input));
	}

	async call(name: string, args: Record<string, unknown>, opts: { signal?: AbortSignal; timeoutMs: number }): Promise<IdaCallResult> {
		const client = await this.connection();
		const ac = new AbortController();
		const onAbort = () => ac.abort();
		opts.signal?.addEventListener("abort", onAbort, { once: true });
		if (opts.signal?.aborted) ac.abort();
		this.inflight.add(ac);
		try {
			const r = await client.callTool({ name, arguments: args }, undefined, { signal: ac.signal, timeout: opts.timeoutMs });
			const text = ((r.content as Array<{ type: string; text?: string }> | undefined) ?? [])
				.filter((b) => b.type === "text")
				.map((b) => b.text ?? "")
				.join("\n");
			return { text, ...(r.structuredContent !== undefined ? { structured: r.structuredContent } : {}), isError: r.isError === true };
		} finally {
			this.inflight.delete(ac);
			opts.signal?.removeEventListener("abort", onAbort);
		}
	}

	/** True while a call runs. */
	busy(): boolean {
		return this.inflight.size > 0;
	}

	/**
	 * End the session. Calls in flight are cancelled first. A worker that ends in the middle of a call
	 * was stopped from outside, and the call may be one that cancellation cannot interrupt (it waits in C
	 * code), which would keep IDA busy for every worker sharing the database. So the IDA processes of this
	 * worker's databases are then ended: SIGTERM after the cancellation had `graceMs` to arrive (IDA
	 * saves), and SIGKILL from a detached helper if that does not work. Workers sharing such a database
	 * are told to open it again. Returns the pids that were signalled.
	 */
	async close(graceMs = 500): Promise<{ ended: number[] }> {
		this.closed = true;
		const busy = this.inflight.size > 0;
		for (const ac of this.inflight) ac.abort();
		const client = this.client;
		this.client = undefined;
		this.transport = undefined;
		if (!client) return { ended: [] };
		let ended: number[] = [];
		if (busy) {
			await new Promise((r) => setTimeout(r, graceMs));
			ended = endIdaDetached(ownedIda(this.opts.root, this.databases), this.opts.root, 8000, this.opts.node);
		}
		// Closing stdin ends an idle server at once; the SDK escalates to signals for one that does not end.
		this.closing = client.close().catch(() => {});
		return { ended };
	}

	/**
	 * Wait for the server of a closed session to exit. Needed before its working directory is removed:
	 * Windows refuses to delete the directory of a running process.
	 */
	exited(): Promise<void> {
		return this.closing;
	}
}
