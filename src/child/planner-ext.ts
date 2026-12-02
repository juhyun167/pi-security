// Planner-round extension, loaded through the security-planner agent's subagentOnlyExtensions.
// A round is a foreground agent run inside the pi process of the session that drives the review
// (src/orchestrator/delegation.ts). This extension gives it the planner's tools, each served by that
// session through the planner bridge. Without the bridge (the agent was started somewhere else, for
// example as a background child) there is nothing to serve them, and the launch fails.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { plannerBridge } from "../orchestrator/planner-bridge.ts";

export default function plannerExtension(pi: ExtensionAPI): void {
	const bridge = plannerBridge();
	if (!bridge) throw new Error("pi-security planner rounds run only inside the pi session that drives the security review");
	for (const tool of bridge.tools()) {
		pi.registerTool({
			name: tool.name,
			label: tool.name.replace(/_/g, " "),
			description: tool.description,
			parameters: tool.parameters as never,
			async execute(_toolCallId, params) {
				// The bridge of now, not of load time: the session may have been replaced meanwhile.
				const live = plannerBridge();
				if (!live) throw new Error("pi-security: the session that drives the review is gone; end the round.");
				return { content: [{ type: "text" as const, text: await live.call(tool.name, params ?? {}) }], details: undefined };
			},
		});
	}
	pi.on("tool_call", async (event) => {
		const reason = plannerBridge()?.refuseWrite(event.toolName, event.input);
		return reason ? { block: true, reason } : undefined;
	});
	pi.on("tool_execution_start", (event) => plannerBridge()?.toolStart(event.toolCallId, event.toolName, event.args));
	pi.on("tool_execution_end", (event) => plannerBridge()?.toolEnd(event.toolCallId, event.toolName, event.result, event.isError, event.durationMs));
	pi.on("message_end", (event) => plannerBridge()?.message(event.message));
}
