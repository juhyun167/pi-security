// The policy approval dialog drawn in sections, like the control panel's tabs (docs/DESIGN.md §24).
// The plain text of the same policy (renderPolicy) stays the record: it is what the approval digest
// covers and what non-TUI sessions show.
import { BROWSER_NOTES, describeRule, diffPolicy, IDA_NOTES, idaAllowed, INSPECTION_NOTES, needsInspection, browserAllowed, type Policy, type PolicyRule, ruleLine } from "../policy/policy.ts";
import { blank, type DetailLine, label, meta, pair, row, type ThemeLike } from "./style.ts";

export interface PolicyApprovalView {
	reason: string;
	version: number;
	policy: Policy;
	previous?: { version: number; policy: Policy };
	/** Warnings found while preparing the approval (organization proxy, browser without a sandbox). */
	warnings: string[];
}

const key = (r: PolicyRule) => ruleLine({ ...r, id: "" }).trim();

/** One rule as aligned columns: id, a colored effect, the action, and what it matches. */
function ruleRow(t: ThemeLike, r: PolicyRule, width: { id: number; action: number }, isNew: boolean): DetailLine {
	const effect = r.effect === "allow" ? t.fg("success", "allow") : t.bold(t.fg("error", "deny "));
	const text = `${t.fg("muted", r.id.padEnd(width.id))}  ${effect}  ${r.action.padEnd(width.action)}  ${describeRule(r)}`;
	const line = row(`${r.disabled ? t.fg("muted", `${text}  (off)`) : text}${r.note ? t.fg("muted", `  ${r.note}`) : ""}${isNew ? `  ${t.fg("success", "new")}` : ""}`);
	// What a long rule matches continues under its own column.
	return { ...line, hang: width.id + 2 + 5 + 2 + width.action + 2 };
}

/** "Heading:" and "  - item" lines (INSPECTION_NOTES, BROWSER_NOTES) as a lead row and bullets. */
function noteRows(t: ThemeLike, notes: readonly string[]): DetailLine[] {
	return notes.slice(1).map((n) => row(`• ${n.replace(/^\s*-\s*/, "")}`));
}

export function policyApprovalSections(t: ThemeLike, v: PolicyApprovalView): DetailLine[] {
	const { policy, previous } = v;
	const before = new Set((previous?.policy.rules ?? []).map(key));
	const out: DetailLine[] = [label("Purpose"), { text: v.reason, style: "body" }, blank];
	out.push(
		pair(t, "Version", `v${v.version}${previous ? t.fg("muted", ` · replaces v${previous.version}`) : t.fg("muted", " · first policy of this run")}`, 14),
		pair(t, "Takes effect", "at once, for the planner and every worker of this run", 14),
		pair(t, "Enforced on", "their bash commands, in the sandbox", 14),
	);

	if (previous) {
		const diff = diffPolicy(previous.policy, policy);
		out.push(blank, label(`Changes from v${previous.version}`));
		for (const l of diff.added) out.push(row(t.fg("success", `+ ${l}`)));
		for (const l of diff.removed) out.push(row(t.fg("error", `- ${l}`)));
		if (!diff.added.length && !diff.removed.length) out.push(row(t.fg("muted", "no rule changes")));
	}

	out.push(blank, label("Rules"), meta("  enforced: a matching deny wins, then a matching allow, otherwise denied"));
	const width = { id: Math.max(2, ...policy.rules.map((r) => r.id.length)), action: Math.max(6, ...policy.rules.map((r) => r.action.length)) };
	if (!policy.rules.length) out.push(row(t.fg("muted", "none: every connection is denied")));
	for (const r of policy.rules) out.push(ruleRow(t, r, width, !!previous && !before.has(key(r))));
	out.push(meta("  default: deny every connection and request no rule allows · local file access is not restricted"));
	if (policy.rules.some((r) => r.disabled)) out.push(meta("  rules marked (off) were switched off by the user and are not applied"));

	out.push(blank, label("Advisories"), meta("  instructions to the model, NOT enforced"));
	if (!policy.advisories.length) out.push(row(t.fg("muted", "none")));
	for (const a of policy.advisories) out.push(row(policy.advisories_off.includes(a) ? t.fg("muted", `• ${a}  (off)`) : `• ${a}`));

	if (needsInspection(policy)) out.push(blank, label("HTTP inspection is ON"), meta(`  ${INSPECTION_NOTES[0]!.replace(/^HTTP inspection is ON for this run because /, "because ")}`), ...noteRows(t, INSPECTION_NOTES));
	if (browserAllowed(policy)) out.push(blank, label("Browser is allowed for workers"), ...noteRows(t, BROWSER_NOTES));
	if (idaAllowed(policy)) out.push(blank, label("IDA is allowed for workers"), ...noteRows(t, IDA_NOTES));
	if (v.warnings.length) {
		out.push(blank, label("Warnings"));
		for (const w of v.warnings) out.push(row(`• ${t.fg("warning", w.replace(/^Warning:\s*/, ""))}`));
	}
	return out;
}
