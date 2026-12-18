// How an intent uses a live target the workers share, and the words for it. No imports: the web UI
// reads the same words (web/src/overview.tsx), so pi and the page cannot drift apart (DESIGN.md §1.1).

/**
 * `none` sends the target nothing, `shared` tests it without changing its state, `exclusive` may
 * change or interrupt it and so runs with no shared or exclusive intent beside it
 * (claimNextQueued in store.ts). An intent without the field shares the target.
 */
export const TARGET_USES = ["none", "shared", "exclusive"] as const;
export type TargetUse = (typeof TARGET_USES)[number];

export function targetUseOf(body: { target_use?: unknown } | undefined): TargetUse {
	return (TARGET_USES as readonly unknown[]).includes(body?.target_use) ? (body!.target_use as TargetUse) : "shared";
}

/**
 * The words of an intent's meta row, after its method (DESIGN.md §9: plain and specific). Neutral
 * (§2.3). Every intent the planner adds has a use, so a list of intents names only the one that
 * differs and asks more of the reader, "target to itself", in the text color (§1.1: quiet by default);
 * an opened intent and the page's tooltip say the use whatever it is.
 */
export const TARGET_USE_WORDS: Record<TargetUse, string> = {
	none: "no target use",
	shared: "shares the target",
	exclusive: "target to itself",
};

/** Why a queued intent has not started, by the numbers of the intents it waits for: "waits for intents #5 and #7". */
export function waitsForWords(intents: readonly number[]): string {
	const n = intents.map((i) => `#${i}`);
	const list = n.length <= 2 ? n.join(" and ") : `${n.slice(0, -1).join(", ")}, and ${n.at(-1)}`;
	return `waits for ${n.length === 1 ? "intent" : "intents"} ${list}`;
}
