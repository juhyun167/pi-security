// The scope confirmation as the dialog in pi shows it: the draft, then the goals, each with what it
// takes to prove it (docs/DESIGN.md §21). The plain text is what other front ends show and what is recorded.
import type { GoalCompletion } from "../core/store.ts";
import { blank, type DetailLine, label, meta, row, type ThemeLike } from "./style.ts";

export interface ScopeGoal {
	text: string;
	success_criteria: string;
	completion: GoalCompletion;
}

/** The word for a goal's completion, in pi and on the page (web/src/ask.tsx). */
export const COMPLETION_LABELS: Record<GoalCompletion, string> = { any: "Standard", exhaustive: "Exhaustive" };

/** Said once under the goals when one of them is exhaustive. */
export const EXHAUSTIVE_NOTE = "Exhaustive: every instance is to be found; proved only after a further search finds no more.";

export function scopeConfirmText(draft: string, goals: readonly ScopeGoal[], answers: ReadonlyArray<{ question: string; answer: string }>): string {
	const lines = [draft];
	if (goals.length) {
		lines.push("", "Goals:");
		goals.forEach((g, i) => lines.push(`  ${i + 1}. ${g.text} [${COMPLETION_LABELS[g.completion]}]`, `     Success: ${g.success_criteria}`));
		if (goals.some((g) => g.completion === "exhaustive")) lines.push("", EXHAUSTIVE_NOTE);
	}
	if (answers.length) lines.push("", "Your answers:", ...answers.map((a) => `- ${a.question} → ${a.answer}`));
	return lines.join("\n");
}

export function scopeConfirmSections(t: ThemeLike, draft: string, goals: readonly ScopeGoal[], answers: ReadonlyArray<{ question: string; answer: string }>): DetailLine[] {
	const out: DetailLine[] = [label("Scope"), { text: draft, style: "body" }];
	if (goals.length) {
		out.push(blank, label("Goals"));
		const num = String(goals.length).length + 2;
		goals.forEach((g, i) => {
			const word = COMPLETION_LABELS[g.completion];
			out.push(
				{ text: `${`${i + 1}.`.padEnd(num)}${g.text}`, style: "row", hang: num },
				{ text: `${" ".repeat(num)}${g.completion === "exhaustive" ? t.bold(t.fg("accent", word)) : t.fg("muted", word)}${t.fg("muted", ` · ${g.success_criteria}`)}`, style: "row", hang: 0 },
			);
		});
		if (goals.some((g) => g.completion === "exhaustive")) out.push(blank, meta(`  ${EXHAUSTIVE_NOTE}`));
	}
	if (answers.length) {
		out.push(blank, label("Your answers"));
		for (const a of answers) out.push(row(`${t.fg("muted", a.question)} → ${a.answer}`));
	}
	return out;
}
