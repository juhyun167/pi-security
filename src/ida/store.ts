// pi-security's IDA directory (docs/DESIGN.md §34.4): <cwd>/.pi-security/ida holds the copies of the
// binaries workers analyze (one directory per content hash, shared by every worker and run of this
// directory), the private ida-nexus and ida-mcp state, the server's virtual environment, and IDA's
// working directory. The target's own directory never gets an IDA database next to its files.
import { createHash } from "node:crypto";
import { constants, copyFileSync, createReadStream, existsSync, lstatSync, mkdirSync, readdirSync, renameSync, rmSync, statSync, unlinkSync } from "node:fs";
import { basename, join, relative, sep } from "node:path";

export const IDA_DIR_NAME = "ida";

export interface IdaPaths {
	root: string;
	store: string;
	nexus: string;
	mcp: string;
	venv: string;
	work: string;
}

export function idaPaths(root: string): IdaPaths {
	return { root, store: join(root, "store"), nexus: join(root, "nexus"), mcp: join(root, "mcp"), venv: join(root, "venv"), work: join(root, "work") };
}

/** Files IDA writes next to its input: the packed database and its unpacked parts. */
const IDA_SUFFIXES = /\.(i64|idb|id0|id1|id2|nam|til|\$\$\$)$/i;

export async function sha256File(path: string): Promise<string> {
	const hash = createHash("sha256");
	for await (const chunk of createReadStream(path)) hash.update(chunk as Buffer);
	return hash.digest("hex");
}

export interface AnalysisCopy {
	/** The file IDA opens. */
	copy: string;
	sha256: string;
	/** An earlier copy (and the database IDA built from it) was reused. */
	reused: boolean;
}

/**
 * The copy of `file` that IDA analyzes: <store>/<sha256>/<name>. Identical contents share one copy and
 * one database whatever the file is called. A file already inside the store is used as it is.
 */
export async function analysisCopy(file: string, storeDir: string): Promise<AnalysisCopy> {
	const st = statSync(file);
	if (!st.isFile()) throw new Error(`${file} is not a regular file`);
	const rel = relative(storeDir, file);
	if (!rel.startsWith("..") && rel.split(sep).length === 2) return { copy: file, sha256: rel.split(sep)[0]!, reused: true };
	const sha256 = await sha256File(file);
	const dir = join(storeDir, sha256);
	mkdirSync(dir, { recursive: true });
	const name = basename(file).replace(/[^\w.+-]/g, "_") || "input";
	const target = join(dir, name);
	// An input that is itself a database (.i64) has IDA's suffix, so it is looked up by its own name.
	const existing = readdirSync(dir).find((n) => !n.startsWith(".") && (!IDA_SUFFIXES.test(n) || (/\.(i64|idb)$/i.test(name) && n === name)));
	if (existing) return { copy: join(dir, existing), sha256, reused: true };
	// Two workers may copy the same file at once: each writes its own temporary file, then one rename wins.
	const tmp = join(dir, `.${name}.${process.pid}.${Date.now()}.tmp`);
	try {
		copyFileSync(file, tmp, constants.COPYFILE_FICLONE);
		if (!existsSync(target)) renameSync(tmp, target);
	} finally {
		try {
			unlinkSync(tmp);
		} catch {
			// renamed, or never written
		}
	}
	return { copy: target, sha256, reused: false };
}

function sizeOf(path: string): number {
	let st;
	try {
		st = lstatSync(path);
	} catch {
		return 0;
	}
	if (!st.isDirectory()) return st.size;
	let total = 0;
	for (const name of readdirSync(path)) total += sizeOf(join(path, name));
	return total;
}

export interface IdaStoreSummary {
	/** Binaries copied for analysis. */
	binaries: number;
	/** Everything under the IDA directory: copies, databases, logs, and the server's environment. */
	bytes: number;
}

export function storeSummary(root: string): IdaStoreSummary | undefined {
	if (!existsSync(root)) return undefined;
	const { store } = idaPaths(root);
	let binaries = 0;
	try {
		binaries = readdirSync(store).filter((n) => /^[0-9a-f]{64}$/.test(n)).length;
	} catch {
		// no copies yet
	}
	return { binaries, bytes: sizeOf(root) };
}

export function removeStore(root: string): void {
	rmSync(root, { recursive: true, force: true });
}

export function formatBytes(n: number): string {
	if (n < 1024) return `${n} B`;
	if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
	if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(n < 10 * 1024 * 1024 ? 1 : 0)} MB`;
	return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}
