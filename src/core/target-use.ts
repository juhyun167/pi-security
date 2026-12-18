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
 * The label of an intent's use of the target, the same word in pi and on the page (DESIGN.md §6.10).
 * Only "Exclusive" and "Shared" are shown: most intents do not touch the target, and saying so on
 * every one of them would say nothing. "No target" is the word for where all three are listed.
 */
export const TARGET_USE_LABEL: Record<TargetUse, string> = {
	none: "No target",
	shared: "Shared",
	exclusive: "Exclusive",
};

/** Why a queued intent has not started, by the numbers of the intents it waits for: "waits for intents #5 and #7". */
export function waitsForWords(intents: readonly number[]): string {
	const n = intents.map((i) => `#${i}`);
	const list = n.length <= 2 ? n.join(" and ") : `${n.slice(0, -1).join(", ")}, and ${n.at(-1)}`;
	return `waits for ${n.length === 1 ? "intent" : "intents"} ${list}`;
}
