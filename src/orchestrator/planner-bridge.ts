// The planner bridge: how a planner round, which runs as an agent inside this pi process, reaches the
// session that drives the run. The session puts one bridge on globalThis; the round's extension
// (src/child/planner-ext.ts) is loaded as a separate module by pi-subagents and finds it there.
export const PLANNER_BRIDGE = Symbol.for("pi-security/planner-bridge/1");

export interface PlannerBridge {
	/** The tools a round declares. */
	tools(): Array<{ name: string; description: string; parameters: unknown }>;
	/** Serve a tool call of the round in progress. Throws with the text for the model. */
	call(name: string, args: unknown): Promise<string>;
	/** The round's tool calls and replies, for the activity record. */
	toolStart(callId: string, toolName: string, input: unknown): void;
	toolEnd(callId: string, toolName: string, result: unknown, isError: boolean, durationMs?: number): void;
	message(message: unknown): void;
	/** A file tool of the round is about to write: the reason it must not, if any. */
	refuseWrite(toolName: string, input: unknown): string | undefined;
}

export function setPlannerBridge(bridge: PlannerBridge | undefined): void {
	const g = globalThis as Record<symbol, unknown>;
	if (bridge) g[PLANNER_BRIDGE] = bridge;
	else delete g[PLANNER_BRIDGE];
}

export function plannerBridge(): PlannerBridge | undefined {
	return (globalThis as Record<symbol, unknown>)[PLANNER_BRIDGE] as PlannerBridge | undefined;
}
