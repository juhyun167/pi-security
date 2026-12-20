// Before the user is asked to allow IDA (docs/DESIGN.md §34.3): start the detected server, open a
// 64-byte raw x86 image, run one Python call, and close it again. This proves that uv can prepare the
// server, that IDA starts with the user's license, and that pi-security can talk to it. The server's
// environment is prepared in pi-security's IDA directory, so workers later start quickly; the test's
// own ida-nexus state lives in a temporary directory and is removed afterwards.
import { mkdtempSync, writeFileSync } from "node:fs";
import { rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { IdaAvailability } from "./install.ts";
import { endIda, ownedIda } from "./processes.ts";
import { IdaSession, serverLaunch } from "./session.ts";
import { idaPaths } from "./store.ts";

/** push rbp; mov rbp, rsp; xor eax, eax; pop rbp; ret, then padding. */
const SAMPLE = Buffer.from([0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3, ...new Array(56).fill(0x90)]);

export async function idaSelfTest(a: Extract<IdaAvailability, { ok: true }>, root: string, opts: { env?: NodeJS.ProcessEnv; startTimeoutMs?: number } = {}): Promise<string | undefined> {
	const tmp = mkdtempSync(join(tmpdir(), "pisec-ida-test-"));
	const launch = serverLaunch(a.server, { uv: a.uv, ...(a.uvx ? { uvx: a.uvx } : {}), root: tmp, ...(opts.env ? { env: opts.env } : {}) });
	if (a.server.kind === "project") launch.env.UV_PROJECT_ENVIRONMENT = idaPaths(root).venv;
	const session = new IdaSession({ launch, root: tmp, clientName: "pi-security-ida-selftest", startTimeoutMs: opts.startTimeoutMs ?? 240_000 });
	let step = "starting the ida-mcp server";
	try {
		const names = await session.toolNames();
		const missing = ["open_database", "execute_python", "close_database"].filter((n) => !names.includes(n));
		if (missing.length) return `IDA self-test: the ida-mcp server does not offer ${missing.join(", ")} (it offers ${names.join(", ") || "nothing"}); this pi-security supports the official Hex-Rays ida-mcp`;
		const sample = join(tmp, "sample.bin");
		writeFileSync(sample, SAMPLE);
		step = "opening a sample image in IDA";
		const opened = await session.call("open_database", { path: sample, load_options: { file_type: "binary", processor: "metapc" } }, { timeoutMs: 180_000 });
		if (opened.isError) return `IDA self-test: ${step} failed: ${firstLines(opened.text)}`;
		step = "running Python in IDA";
		const ran = await session.call("execute_python", { code: "db.maximum_ea - db.minimum_ea", timeout: 60 }, { timeoutMs: 180_000 });
		const result = (ran.structured as { result?: unknown } | undefined)?.result;
		if (ran.isError || result !== SAMPLE.length) return `IDA self-test: ${step} failed: ${ran.isError ? firstLines(ran.text) : `unexpected result ${JSON.stringify(result)}`}`;
		await session.call("close_database", {}, { timeoutMs: 60_000 });
		return undefined;
	} catch (error) {
		return `IDA self-test: ${step} failed: ${firstLines((error as Error).message)}`;
	} finally {
		await session.close();
		await session.exited();
		// The database closes when the server lets go of it; whatever is still running after that is ended.
		const deadline = Date.now() + 10_000;
		while (ownedIda(tmp).length && Date.now() < deadline) await new Promise((r) => setTimeout(r, 250));
		await endIda(ownedIda(tmp), tmp, 3000);
		// Windows: files of a process that just ended may stay locked for a few seconds. Cleanup must
		// never throw here: an exception from `finally` would replace the test's result.
		await removeTemp(tmp);
	}
}

/** Retries on any error for up to `budgetMs`; a directory that still cannot be removed is left in the OS temp dir. */
export async function removeTemp(dir: string, budgetMs = 15_000): Promise<boolean> {
	const deadline = Date.now() + budgetMs;
	for (let delay = 250; ; delay = Math.min(delay * 2, 2000)) {
		try {
			await rm(dir, { recursive: true, force: true });
			return true;
		} catch {
			if (Date.now() + delay > deadline) return false;
			await new Promise((r) => setTimeout(r, delay));
		}
	}
}

function firstLines(text: string): string {
	return text.trim().split("\n").slice(0, 6).join(" / ").slice(0, 600);
}
