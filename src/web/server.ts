// The web UI server of one working directory (docs/web-ui/ARCHITECTURE.md). It runs inside the pi
// process, listens on 127.0.0.1 only, reads the review database through its own read-only
// connection, and serves the page from files built into dist/web. Every API call needs the
// session token, which a one-time code from /security-review web is exchanged for.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { Socket } from "node:net";
import { join, normalize } from "node:path";
import { type Db, openDb } from "../core/db.ts";
import * as api from "./api.ts";
import { ApiError } from "./api.ts";
import { candidatePorts, removeWebRecord, writeWebRecord } from "./instance.ts";

export const CODE_TTL_MS = 120_000;
export const MAX_STREAMS = 8;
const AUTH_FAILURE_LIMIT = 10;
const AUTH_WINDOW_MS = 60_000;
const HEARTBEAT_MS = 15_000;

export const SECURITY_HEADERS: Record<string, string> = {
	"Content-Security-Policy":
		"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
	"Cross-Origin-Opener-Policy": "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
};

export interface WebServerOptions {
	cwd: string;
	dbPath: string;
	/** dist/web: the built page and its manifest.json. */
	assetsDir: string;
	version: string;
	/** web.port of the configuration; otherwise the directory's own port (ARCHITECTURE.md §2.2). */
	port?: number;
	/** How often the database is checked for changes. */
	pollMs?: number;
}

interface Asset {
	body: Buffer;
	type: string;
	immutable: boolean;
}

/** The files the server may send, read once at start: request paths are only looked up here. */
export function loadAssets(dir: string): Map<string, Asset> {
	const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { files: Record<string, { file: string; type: string; immutable?: boolean }> };
	const out = new Map<string, Asset>();
	for (const [route, f] of Object.entries(manifest.files)) {
		const file = normalize(f.file);
		if (file.startsWith("..") || file.startsWith("/")) throw new Error(`manifest entry ${route} leaves ${dir}`);
		out.set(route, { body: readFileSync(join(dir, file)), type: f.type, immutable: !!f.immutable });
	}
	if (!out.has("/index.html")) throw new Error("manifest.json has no /index.html");
	return out;
}

function sameSecret(given: string, expected: string): boolean {
	const a = Buffer.from(given);
	const b = Buffer.from(expected);
	return a.length === b.length && timingSafeEqual(a, b);
}

/** The database's change counter as this connection sees it: other connections' commits move it. */
function dataVersion(db: Db): number {
	return (db.prepare("PRAGMA data_version").get() as { data_version: number }).data_version;
}

export class WebServer {
	readonly instance = randomBytes(12).toString("hex");
	readonly cwd: string;
	private readonly opts: WebServerOptions;
	private readonly assets: Map<string, Asset>;
	private token = randomBytes(32).toString("base64url");
	private codes = new Map<string, number>();
	/** The code of the link pi's control panel shows (standingLink). */
	private standing: string | undefined;
	private failures: number[] = [];
	private blockedUntil = 0;
	private server: Server | undefined;
	private sockets = new Set<Socket>();
	private streams = new Set<ServerResponse>();
	private db: Db | undefined;
	private version = 0;
	private lastData = -1;
	private poller: ReturnType<typeof setInterval> | undefined;
	private heartbeat: ReturnType<typeof setInterval> | undefined;
	port = 0;

	constructor(opts: WebServerOptions) {
		this.opts = opts;
		this.cwd = opts.cwd;
		this.assets = loadAssets(opts.assetsDir);
	}

	get running(): boolean {
		return !!this.server;
	}

	/** Listen on the first free port of this directory and record it in .pi-security/web.json. */
	async start(): Promise<number> {
		if (this.server) return this.port;
		const server = createServer((req, res) => void this.handle(req, res));
		server.on("connection", (s) => {
			this.sockets.add(s);
			s.on("close", () => this.sockets.delete(s));
		});
		const ports = [...candidatePorts(this.cwd, this.opts.port), ...(this.opts.port ? [] : [0])];
		let lastError: unknown;
		for (const port of ports) {
			try {
				await new Promise<void>((resolve, reject) => {
					const onError = (e: unknown) => reject(e);
					server.once("error", onError);
					server.listen(port, "127.0.0.1", () => {
						server.off("error", onError);
						resolve();
					});
				});
				lastError = undefined;
				break;
			} catch (error) {
				lastError = error;
				if ((error as NodeJS.ErrnoException).code !== "EADDRINUSE") break;
			}
		}
		if (lastError) throw lastError;
		// Never keep pi alive: the server ends with the process (ARCHITECTURE.md §3.2).
		server.unref();
		this.server = server;
		this.port = (server.address() as { port: number }).port;
		writeWebRecord(this.cwd, { pid: process.pid, port: this.port, instance: this.instance, started_at: new Date().toISOString() });
		this.poll();
		this.poller = setInterval(() => this.poll(), this.opts.pollMs ?? 500);
		this.poller.unref();
		this.heartbeat = setInterval(() => this.broadcast(": keep-alive\n\n"), HEARTBEAT_MS);
		this.heartbeat.unref();
		return this.port;
	}

	/** A one-time code for the access link; it expires after CODE_TTL_MS. */
	issueCode(): string {
		const now = Date.now();
		for (const [c, exp] of this.codes) if (exp < now) this.codes.delete(c);
		const code = randomBytes(16).toString("base64url");
		this.codes.set(code, now + CODE_TTL_MS);
		return code;
	}

	origin(): string {
		return `http://127.0.0.1:${this.port}`;
	}

	accessLink(): string {
		return `${this.origin()}/#c=${this.issueCode()}`;
	}

	/**
	 * The access link pi's control panel shows, so the address there always opens the page: the same
	 * link while its code is unused and has at least `minLeftMs` to live, a new one once it was used or
	 * is about to expire. It is an ordinary one-time code (works once, within CODE_TTL_MS).
	 */
	standingLink(minLeftMs = 30_000): string {
		const exp = this.standing ? this.codes.get(this.standing) : undefined;
		if (!this.standing || !exp || exp - Date.now() < minLeftMs) this.standing = this.issueCode();
		return `${this.origin()}/#c=${this.standing}`;
	}

	/** Close the streams (telling the pages why), the connections, the database, and the record. Idempotent. */
	async stop(reason = "pi-security stopped the web UI"): Promise<void> {
		const server = this.server;
		if (!server) return;
		this.server = undefined;
		this.broadcast(`event: bye\ndata: ${JSON.stringify({ reason })}\n\n`);
		for (const s of this.streams) s.end();
		this.streams.clear();
		if (this.poller) clearInterval(this.poller);
		if (this.heartbeat) clearInterval(this.heartbeat);
		removeWebRecord(this.cwd, this.instance);
		await new Promise<void>((resolve) => {
			server.close(() => resolve());
			for (const s of this.sockets) s.destroy();
		});
		try {
			this.db?.close();
		} catch {
			// already closed
		}
		this.db = undefined;
	}

	/** The read-only connection, opened once the database exists (ARCHITECTURE.md §3.3). */
	private database(): Db | undefined {
		if (this.db) return this.db;
		if (!existsSync(this.opts.dbPath)) return undefined;
		try {
			this.db = openDb(this.opts.dbPath, { readOnly: true });
		} catch {
			this.db = undefined;
		}
		return this.db;
	}

	private poll(): void {
		const had = !!this.db;
		const db = this.database();
		if (!db) return;
		let v: number;
		try {
			v = dataVersion(db);
		} catch {
			return;
		}
		if (v !== this.lastData || !had) {
			const first = this.lastData === -1;
			this.lastData = v;
			if (!first || !had) {
				this.version++;
				this.broadcast(`event: change\ndata: ${JSON.stringify({ version: this.version })}\n\n`);
			}
		}
	}

	private broadcast(chunk: string): void {
		for (const s of this.streams) s.write(chunk);
	}

	private send(res: ServerResponse, status: number, body: unknown, extra: Record<string, string> = {}): void {
		const text = JSON.stringify(body);
		res.writeHead(status, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extra });
		res.end(text);
	}

	private fail(res: ServerResponse, status: number, code: string, message: string): void {
		this.send(res, status, { error: { code, message } });
	}

	private authFailure(): void {
		const now = Date.now();
		this.failures = this.failures.filter((t) => t > now - AUTH_WINDOW_MS);
		this.failures.push(now);
		if (this.failures.length > AUTH_FAILURE_LIMIT) this.blockedUntil = now + AUTH_WINDOW_MS;
	}

	private authorized(req: IncomingMessage): boolean {
		const header = req.headers.authorization ?? "";
		const m = /^Bearer (\S+)$/.exec(header);
		return !!m && sameSecret(m[1]!, this.token);
	}

	private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
		try {
			// DNS rebinding: only this exact host is served.
			if (req.headers.host !== `127.0.0.1:${this.port}`) return this.fail(res, 421, "wrong_host", "this server answers only to its 127.0.0.1 address");
			const url = new URL(req.url ?? "/", this.origin());
			const path = url.pathname;
			if (path.startsWith("/api/")) return await this.handleApi(req, res, url);
			if (req.method !== "GET" && req.method !== "HEAD") return this.fail(res, 405, "method", "only GET is served here");
			// The page's own routes (/findings/41) get the page; anything with a file extension must be a known file.
			const asset = this.assets.get(path) ?? (/\.[a-z0-9]+$/i.test(path) ? undefined : this.assets.get("/index.html"));
			if (!asset) {
				res.writeHead(404, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
				return void res.end("Not found");
			}
			res.writeHead(200, {
				...SECURITY_HEADERS,
				"Content-Type": asset.type,
				"Cache-Control": asset.immutable ? "max-age=31536000, immutable" : "no-cache",
				"Content-Length": String(asset.body.length),
			});
			res.end(req.method === "HEAD" ? undefined : asset.body);
		} catch (error) {
			if (!res.headersSent) this.fail(res, 500, "internal", (error as Error).message);
			else res.end();
		}
	}

	private async handleApi(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
		const origin = req.headers.origin;
		if (origin !== undefined && origin !== this.origin()) return this.fail(res, 403, "wrong_origin", "requests from other pages are refused");
		const path = url.pathname;
		if (path === "/api/ping" && req.method === "GET") return this.send(res, 200, { instance: this.instance });
		if (Date.now() < this.blockedUntil) return this.fail(res, 429, "too_many_attempts", "too many failed attempts; wait a minute");
		if (path === "/api/session") {
			if (req.method !== "POST") return this.fail(res, 405, "method", "use POST");
			if (!/^application\/json(;|$)/.test(req.headers["content-type"] ?? "")) return this.fail(res, 415, "content_type", "send application/json");
			const body = await readBody(req, 1024);
			let code = "";
			try {
				code = String((JSON.parse(body) as { code?: unknown }).code ?? "");
			} catch {
				// handled as a wrong code
			}
			const exp = this.codes.get(code);
			if (!code || !exp || exp < Date.now()) {
				this.authFailure();
				return this.fail(res, 401, "bad_code", "this access link has expired or was used already; run /security-review web in pi for a new one");
			}
			this.codes.delete(code);
			return this.send(res, 200, { token: this.token });
		}
		if (!this.authorized(req)) {
			this.authFailure();
			return this.fail(res, 401, "unauthorized", "this page has no access; open the link from /security-review web in pi");
		}
		if (req.method !== "GET") return this.fail(res, 405, "method", "the web UI is read-only");
		if (path === "/api/events") return this.openStream(req, res);
		const db = this.database();
		if (path === "/api/meta") return this.reply(req, res, () => api.meta(db, this.cwd, this.opts.version));
		if (!db) return this.fail(res, 404, "no_records", "there are no review records in this directory yet");
		let m: RegExpExecArray | null;
		if (path === "/api/runs") return this.reply(req, res, () => api.runs(db));
		if ((m = /^\/api\/runs\/(\d+)\/status$/.exec(path))) return this.reply(req, res, () => api.runStatus(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/findings$/.exec(path))) return this.reply(req, res, () => api.findings(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/overview$/.exec(path))) return this.reply(req, res, () => api.overview(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/activity$/.exec(path)))
			return this.reply(req, res, () => api.activity(db, Number(m![1]), { since: url.searchParams.get("since"), before: url.searchParams.get("before") }));
		if ((m = /^\/api\/runs\/(\d+)\/constraints$/.exec(path))) return this.reply(req, res, () => api.constraints(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/refusals\/(\d+)$/.exec(path))) return this.reply(req, res, () => api.refusal(db, Number(m![1]), Number(m![2])));
		if ((m = /^\/api\/runs\/(\d+)\/findings\/(\d+)$/.exec(path))) return this.reply(req, res, () => api.finding(db, Number(m![1]), Number(m![2])));
		return this.fail(res, 404, "not_found", "no such API");
	}

	/** JSON with an ETag of its content; an unchanged resource ends with 304. */
	private reply(req: IncomingMessage, res: ServerResponse, build: () => unknown): void {
		let body: unknown;
		try {
			body = build();
		} catch (error) {
			if (error instanceof ApiError) return this.fail(res, error.status, error.code, error.message);
			return this.fail(res, 503, "database", `the review database could not be read: ${(error as Error).message}`);
		}
		const text = JSON.stringify(body);
		const etag = `"${hash(text)}"`;
		if (req.headers["if-none-match"] === etag) {
			res.writeHead(304, { ...SECURITY_HEADERS, ETag: etag, "Cache-Control": "no-store" });
			return void res.end();
		}
		res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ETag: etag });
		res.end(text);
	}

	private openStream(req: IncomingMessage, res: ServerResponse): void {
		if (this.streams.size >= MAX_STREAMS) return this.fail(res, 503, "too_many_streams", `at most ${MAX_STREAMS} pages can follow this directory at once`);
		res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store", Connection: "keep-alive" });
		res.write(`event: hello\ndata: ${JSON.stringify({ instance: this.instance, version: this.version, now: new Date().toISOString() })}\n\n`);
		this.streams.add(res);
		req.on("close", () => this.streams.delete(res));
	}
}

function hash(text: string): string {
	return createHash("sha256").update(text).digest("base64url").slice(0, 22);
}

function readBody(req: IncomingMessage, max: number): Promise<string> {
	return new Promise((resolve, reject) => {
		let body = "";
		req.setEncoding("utf8");
		req.on("data", (d: string) => {
			body += d;
			if (body.length > max) {
				reject(new Error("request body too large"));
				req.destroy();
			}
		});
		req.on("end", () => resolve(body));
		req.on("error", reject);
	});
}
