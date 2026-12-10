// IDA processes started for pi-security (docs/DESIGN.md §34.6). ida-nexus starts IDA in a session of
// its own, so it outlives the server that asked for it while any lease or running Python call holds
// it. A Python call that waits in C code (sleep, a subprocess) cannot be cancelled and keeps IDA busy
// for every worker that shares the database. Such processes are found through pi-security's private
// ida-nexus registry and ended: SIGTERM first (IDA saves the database), SIGKILL after a grace period.
// The registry keeps records of processes that ended, so a pid is only signalled while its command
// line still names pi-security's IDA directory. On Windows the command line comes from CIM, and a
// process can only be ended, not asked to save (GRACEFUL_END).
import { execFileSync, spawn } from "node:child_process";
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";

export interface IdaProcess {
	pid: number;
	/** The database the process serves. */
	idb: string;
	backend: string;
}

/** ida-nexus registry records (instances/<pid>-<suffix>.json) of a state directory, live or not. */
export function idaRecords(nexusDir: string): IdaProcess[] {
	const dir = join(nexusDir, "instances");
	let names: string[];
	try {
		names = readdirSync(dir).filter((n) => n.endsWith(".json"));
	} catch {
		return [];
	}
	const out: IdaProcess[] = [];
	for (const name of names) {
		try {
			const r = JSON.parse(readFileSync(join(dir, name), "utf8")) as { pid?: unknown; idb_path?: unknown; backend?: unknown };
			if (typeof r.pid === "number" && r.pid > 1) out.push({ pid: r.pid, idb: String(r.idb_path ?? ""), backend: String(r.backend ?? "") });
		} catch {
			// a record being written, or not a record
		}
	}
	return out;
}

/**
 * Whether IDA can be asked to save and exit. On Windows a process is only ended (TerminateProcess:
 * Node's SIGTERM and SIGKILL alike), and ida-nexus starts IDA without a console, so no console control
 * event reaches it either: changes since the last save are lost.
 */
export const GRACEFUL_END = process.platform !== "win32";

const WINDOWS = process.platform === "win32";

interface ProcessInfo {
	zombie: boolean;
	command: string;
}

function exists(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === "EPERM";
	}
}

/** Command lines of Windows processes, through CIM (Windows has no ps). One PowerShell for all pids. */
function windowsInfos(pids: number[]): Map<number, ProcessInfo> {
	const out = new Map<number, ProcessInfo>();
	const live = pids.filter(exists);
	if (!live.length) return out;
	const script = [
		"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
		`Get-CimInstance Win32_Process -Filter "${live.map((p) => `ProcessId=${p}`).join(" OR ")}" | ForEach-Object { "$($_.ProcessId)\`t$($_.CommandLine)" }`,
	].join("; ");
	try {
		const text = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], {
			encoding: "utf8",
			timeout: 15_000,
			windowsHide: true,
			stdio: ["ignore", "pipe", "ignore"],
		});
		for (const line of text.split(/\r?\n/)) {
			const tab = line.indexOf("\t");
			const pid = Number(line.slice(0, tab));
			if (tab > 0 && Number.isInteger(pid)) out.set(pid, { zombie: false, command: line.slice(tab + 1) });
		}
	} catch {
		// unknown: treated as not ours, so nothing is ended by mistake
	}
	return out;
}

/** State and command line of processes that exist, by pid. */
export function processInfos(pids: number[]): Map<number, ProcessInfo> {
	if (WINDOWS) return windowsInfos(pids);
	const out = new Map<number, ProcessInfo>();
	for (const pid of pids) {
		try {
			const text = execFileSync("ps", ["-o", "stat=,command=", "-p", String(pid)], { encoding: "utf8", timeout: 3000, stdio: ["ignore", "pipe", "ignore"] }).trim();
			const m = /^(\S+)\s+([\s\S]*)$/.exec(text);
			if (m) out.set(pid, { zombie: m[1]!.startsWith("Z"), command: m[2]! });
		} catch {
			// no such process
		}
	}
	return out;
}

/** State and command line of a process, or undefined when there is none. */
export function processInfo(pid: number): ProcessInfo | undefined {
	return processInfos([pid]).get(pid);
}

function spellings(root: string): string[] {
	try {
		const real = realpathSync(root);
		return real === root ? [root] : [root, real];
	} catch {
		return [root];
	}
}

/** Paths compare without case and with either slash on Windows. */
function fold(text: string): string {
	return WINDOWS ? text.replace(/\//g, "\\").toLowerCase() : text;
}

function names(info: ProcessInfo | undefined, roots: string[]): boolean {
	return !!info && !info.zombie && roots.some((r) => fold(info.command).includes(fold(r)));
}

/** Pids of `pids` that run (not as zombies) with a command line that names the IDA directory `root`. */
function owned(pids: number[], root: string): number[] {
	const infos = processInfos(pids);
	const roots = spellings(root);
	return pids.filter((pid) => names(infos.get(pid), roots));
}

/** True while `pid` runs (not a zombie) with a command line that names the IDA directory `root`. */
export function ownedBy(pid: number, root: string): boolean {
	return owned([pid], root).length === 1;
}

/** Live IDA processes of pi-security's IDA directory, optionally only those serving the given databases. */
export function ownedIda(root: string, idbs?: ReadonlySet<string>): IdaProcess[] {
	const wanted = idbs ? new Set([...idbs].flatMap(spellings).map(fold)) : undefined;
	const records = idaRecords(join(root, "nexus")).filter((r) => !wanted || wanted.has(fold(r.idb)));
	const live = new Set(owned([...new Set(records.map((r) => r.pid))], root));
	return records.filter((r) => live.has(r.pid));
}

function signal(pid: number, sig: NodeJS.Signals): boolean {
	try {
		process.kill(pid, sig);
		return true;
	} catch {
		return false;
	}
}

/** Windows: end the process and whatever it started (IDA may run tools of its own). */
function terminate(pid: number): boolean {
	try {
		execFileSync("taskkill.exe", ["/PID", String(pid), "/T", "/F"], { timeout: 10_000, windowsHide: true, stdio: "ignore" });
		return true;
	} catch {
		return signal(pid, "SIGKILL");
	}
}

export interface EndResult {
	/** Ended after SIGTERM: the database was saved. */
	terminated: number[];
	/** Needed SIGKILL (on Windows: every process): changes since the last save are lost. */
	killed: number[];
}

/**
 * SIGTERM, then SIGKILL for those still running after `graceMs`. Only processes still owned by `root`
 * are signalled. On Windows they are ended at once, and waited for up to `graceMs`.
 */
export async function endIda(processes: IdaProcess[], root: string, graceMs = 5000): Promise<EndResult> {
	const pids = owned([...new Set(processes.map((p) => p.pid))], root);
	if (WINDOWS) {
		const killed = pids.filter(terminate);
		const deadline = Date.now() + graceMs;
		while (killed.some(exists) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 200));
		return { terminated: [], killed };
	}
	const sent = pids.filter((pid) => signal(pid, "SIGTERM"));
	const deadline = Date.now() + graceMs;
	let left = sent;
	while (left.length && Date.now() < deadline) {
		await new Promise((r) => setTimeout(r, 200));
		left = owned(left, root);
	}
	const killed = left.filter((pid) => signal(pid, "SIGKILL"));
	return { terminated: sent.filter((pid) => !killed.includes(pid)), killed };
}

/**
 * SIGTERM now, and SIGKILL after `graceMs` from a detached helper: for a worker that is shutting down
 * and cannot wait (pi bounds shutdown handlers). The helper checks ownership again before killing.
 * On Windows the processes are ended at once.
 */
export function endIdaDetached(processes: IdaProcess[], root: string, graceMs = 8000, node = process.execPath): number[] {
	const pids = owned([...new Set(processes.map((p) => p.pid))], root);
	if (WINDOWS) return pids.filter(terminate);
	const sent = pids.filter((pid) => signal(pid, "SIGTERM"));
	if (!sent.length) return sent;
	const script = `
const { execFileSync } = require("node:child_process");
const [pids, roots, grace] = JSON.parse(process.argv[1]);
setTimeout(() => {
  for (const pid of pids) {
    let out = "";
    try { out = execFileSync("ps", ["-o", "stat=,command=", "-p", String(pid)], { encoding: "utf8" }).trim(); } catch {}
    const m = /^(\\S+)\\s+([\\s\\S]*)$/.exec(out);
    if (m && !m[1].startsWith("Z") && roots.some((r) => m[2].includes(r))) { try { process.kill(pid, "SIGKILL"); } catch {} }
  }
}, grace);`;
	try {
		spawn(node, ["-e", script, JSON.stringify([sent, spellings(root), graceMs])], { detached: true, stdio: "ignore" }).unref();
	} catch {
		// the SIGTERM above still ends a process whose Python call can be interrupted
	}
	return sent;
}
