// IDA processes started for pi-security (docs/DESIGN.md §34.6). ida-nexus starts IDA in a session of
// its own, so it outlives the server that asked for it while any lease or running Python call holds
// it. A Python call that waits in C code (sleep, a subprocess) cannot be cancelled and keeps IDA busy
// for every worker that shares the database. Such processes are found through pi-security's private
// ida-nexus registry and ended: SIGTERM first (IDA saves the database), SIGKILL after a grace period.
// The registry keeps records of processes that ended, so a pid is only signalled while its command
// line still names pi-security's IDA directory.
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

/** State and command line of a process, or undefined when there is none. */
export function processInfo(pid: number): { zombie: boolean; command: string } | undefined {
	try {
		const out = execFileSync("ps", ["-o", "stat=,command=", "-p", String(pid)], { encoding: "utf8", timeout: 3000, stdio: ["ignore", "pipe", "ignore"] }).trim();
		if (!out) return undefined;
		const m = /^(\S+)\s+([\s\S]*)$/.exec(out);
		return m ? { zombie: m[1]!.startsWith("Z"), command: m[2]! } : undefined;
	} catch {
		return undefined;
	}
}

function spellings(root: string): string[] {
	try {
		const real = realpathSync(root);
		return real === root ? [root] : [root, real];
	} catch {
		return [root];
	}
}

/** True while `pid` runs (not a zombie) with a command line that names the IDA directory `root`. */
export function ownedBy(pid: number, root: string): boolean {
	const info = processInfo(pid);
	return !!info && !info.zombie && spellings(root).some((r) => info.command.includes(r));
}

/** Live IDA processes of pi-security's IDA directory, optionally only those serving the given databases. */
export function ownedIda(root: string, idbs?: ReadonlySet<string>): IdaProcess[] {
	const wanted = idbs ? new Set([...idbs].flatMap(spellings)) : undefined;
	return idaRecords(join(root, "nexus")).filter((r) => (!wanted || wanted.has(r.idb)) && ownedBy(r.pid, root));
}

function signal(pid: number, sig: NodeJS.Signals): boolean {
	try {
		process.kill(pid, sig);
		return true;
	} catch {
		return false;
	}
}

export interface EndResult {
	/** Ended after SIGTERM: the database was saved. */
	terminated: number[];
	/** Needed SIGKILL: changes since the last save are lost. */
	killed: number[];
}

/** SIGTERM, then SIGKILL for those still running after `graceMs`. Only processes still owned by `root` are signalled. */
export async function endIda(processes: IdaProcess[], root: string, graceMs = 5000): Promise<EndResult> {
	const sent = processes.filter((p) => ownedBy(p.pid, root) && signal(p.pid, "SIGTERM")).map((p) => p.pid);
	const deadline = Date.now() + graceMs;
	let left = sent;
	while (left.length && Date.now() < deadline) {
		await new Promise((r) => setTimeout(r, 200));
		left = left.filter((pid) => ownedBy(pid, root));
	}
	const killed = left.filter((pid) => signal(pid, "SIGKILL"));
	return { terminated: sent.filter((pid) => !killed.includes(pid)), killed };
}

/**
 * SIGTERM now, and SIGKILL after `graceMs` from a detached helper: for a worker that is shutting down
 * and cannot wait (pi bounds shutdown handlers). The helper checks ownership again before killing.
 */
export function endIdaDetached(processes: IdaProcess[], root: string, graceMs = 8000, node = process.execPath): number[] {
	const sent = processes.filter((p) => ownedBy(p.pid, root) && signal(p.pid, "SIGTERM")).map((p) => p.pid);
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
