// Footer indicator text (docs/DESIGN.md §9.1).
import type { Db } from "../core/db.ts";
import { blockCursor, getEnforcement, getPolicy } from "../core/policy-store.ts";
import { needsInspection } from "../policy/policy.ts";
import { clockWords } from "../core/pause-schedule.ts";
import { countOpenGoals, getRun, intentCounts, isPaused, listGoals, pauseFailure, pauseReason, severityCounts, type RunRow } from "../core/store.ts";

export type Phase = "planner" | "awaiting_user" | "idle";

interface ThemeLike {
	fg(color: any, text: string): string;
	bold(text: string): string;
}

export type FooterOpts = { phase: Phase; maxWorkers: number; shortcut: string; theme?: ThemeLike; continueHint?: boolean; round?: number };

/** Braille spinner frames that replace the run tag's marker while the run is live. */
export const SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
export const SPINNER_INTERVAL_MS = 80;

/** opts.round: the planner round in progress, with phase "planner". */
export function footerText(db: Db, runId: number, opts: FooterOpts, frame = 0): string {
	return footerRender(db, runId, opts).render(frame);
}

/**
 * The footer, read from the database once and rendered per spinner frame. spin: the run is live and
 * its tag animates; an ended run shows no tag, a paused one a still frame.
 */
export function footerRender(db: Db, runId: number, opts: FooterOpts): { spin: boolean; render(frame: number): string } {
	const run = getRun(db, runId) as RunRow | undefined;
	if (!run) return { spin: false, render: () => "" };
	const t = opts.theme;
	const color = (c: string, s: string) => (t ? t.fg(c, s) : s);
	const goals = listGoals(db, runId);
	const resolved = goals.length - countOpenGoals(db, runId);
	const counts = intentCounts(db, runId);
	const sev = severityCounts(db, runId);
	const findings = [
		sev.critical ? color("error", `${sev.critical}C`) : "",
		sev.high ? color("error", `${sev.high}H`) : "",
		sev.medium ? color("warning", `${sev.medium}M`) : "",
		sev.low ? `${sev.low}L` : "",
		sev.info ? color("dim", `${sev.info}I`) : "",
	]
		.filter(Boolean)
		.join(" ");
	const hint = color("dim", `${opts.shortcut} panel`);
	const tag = (frame: number) => color("accent", `${SPINNER_FRAMES[frame % SPINNER_FRAMES.length]} SR#${run.id}`);

	if (run.status === "completed" || run.status === "aborted") {
		const text = [
			color(run.status === "completed" ? "success" : "warning", run.status),
			`goals ${resolved}/${goals.length}`,
			findings ? `F ${findings}` : "no findings",
			run.report_path ? `report: ${run.report_path}` : "",
			// No run is live in this directory: this run is what /security-review continue reopens (docs/DESIGN.md §32).
			opts.continueHint ? color("dim", `/security-review continue ${run.status === "completed" ? "<message>" : "[message]"} continues`) : "",
		]
			.filter(Boolean)
			.join(" · ");
		return { spin: false, render: () => text };
	}

	if (isPaused(run)) {
		// Nothing runs while paused (docs/DESIGN.md §31).
		// A pause the user did not ask for says why (docs/DESIGN.md §35).
		const pause = pauseReason(db, runId);
		const failed = pause && pauseFailure(pause.reason);
		const rest = [failed ? color("warning", `paused: ${failed}`) : pause?.scheduled ? "paused as scheduled" : "paused", color("dim", "/security-review resume [message] continues"), `goals ${resolved}/${goals.length}`, findings ? `F ${findings}` : "", hint]
			.filter(Boolean)
			.join(" · ");
		return { spin: false, render: () => `${tag(0)} · ${rest}` };
	}

	let phase: string;
	if (opts.phase === "awaiting_user") phase = color("warning", "awaiting your answer");
	else if (run.status === "needs_attention") phase = color("error", `needs attention · no work in progress, ${goals.length - resolved} goal(s) open`);
	else if (opts.phase === "planner") phase = opts.round ? `planner round ${opts.round}` : "planner thinking";
	else if (run.status === "scoping") phase = "scoping";
	else if (counts.running || counts.queued) phase = "waiting for workers";
	else phase = "idle";

	const parts = [run.status === "needs_attention" || phase === run.status ? "" : run.status, phase, run.auto_mode ? color("accent", "auto") : ""].filter((p, i) => i < 2 || p);
	// A scheduled pause, in the words of the web UI's run line (DESIGN.md §5.2).
	if (run.pause_due_at) parts.push(`pauses at ${clockWords(new Date(run.pause_due_at))}`);
	const pv = getPolicy(db, runId);
	const refused = blockCursor(db, runId).total;
	const sandboxOff = getEnforcement(db, runId)?.sandbox === "disabled";
	parts.push(
		[
			pv ? `policy v${pv.version}${needsInspection(pv.policy) ? " http" : ""}` : color("warning", "no policy"),
			sandboxOff ? color("error", "⚠ sandbox off") : "",
			refused ? color("warning", `refused ${refused}`) : "",
		]
			.filter(Boolean)
			.join(" "),
	);
	if (run.status !== "scoping") {
		parts.push(`goals ${resolved}/${goals.length}`);
		const attention = (db
			.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'intent' AND state = 'running' AND json_extract(body, '$.attention') IS NOT NULL")
			.get(runId) as { c: number }).c;
		parts.push(`workers ${counts.running}/${opts.maxWorkers}${counts.queued ? ` (+${counts.queued} queued)` : ""}${attention ? ` ⚠${attention}` : ""}`);
		if (findings) parts.push(`F ${findings}`);
	}
	parts.push(hint);
	const rest = parts.filter(Boolean).join(" · ");
	return { spin: true, render: (frame) => `${tag(frame)} · ${rest}` };
}
