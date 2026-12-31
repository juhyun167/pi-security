// Which of the files a worker lists with a record it really saved. In a run whose target can be tested a
// finding is confirmed only with a proof of concept that ran (needsProof in src/core/store.ts); that the
// file exists is the part of it code can check.
import { readdirSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

/** Git Bash on Windows writes C:\work as /c/work. */
function nativePath(path: string): string {
	const m = process.platform === "win32" ? /^\/([a-z])(\/.*)?$/i.exec(path) : null;
	return m ? `${m[1]}:${m[2] ?? "/"}` : path;
}

/** A file that is not empty, or a directory that holds one. */
function hasContent(path: string): boolean {
	try {
		const st = statSync(path);
		if (!st.isDirectory()) return st.size > 0;
		return readdirSync(path, { withFileTypes: true }).some((e) => e.isFile() && statSync(join(path, e.name)).size > 0);
	} catch {
		return false;
	}
}

/**
 * The paths that name something saved in the artifact directory of an intent of this run, relative to
 * runs/<run>/intents ("3/poc.py"). A worker that ran the proof of concept of another intent lists it
 * where it is, so every intent's directory counts. Relative paths are read from the worker's own
 * artifact directory, then from the working directory.
 */
export function savedArtifacts(paths: readonly string[] | undefined, at: { artifactDir?: string; cwd: string }): string[] {
	if (!at.artifactDir) return [];
	const root = resolve(dirname(at.artifactDir));
	const out = new Set<string>();
	for (const raw of paths ?? []) {
		const path = nativePath(String(raw).trim().replace(/^[`"']+|[`"']+$/g, ""));
		if (!path) continue;
		for (const file of isAbsolute(path) ? [resolve(path)] : [resolve(at.artifactDir, path), resolve(at.cwd, path)]) {
			const inside = relative(root, file);
			if (!inside || inside.startsWith("..") || isAbsolute(inside) || !hasContent(file)) continue;
			out.add(inside.replace(/\\/g, "/"));
			break;
		}
	}
	return [...out];
}
