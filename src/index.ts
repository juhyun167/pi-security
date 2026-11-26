// pi-security: authorized security review orchestration for pi.
// Parent sessions only; worker sessions load src/child/worker-ext.ts instead.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { SecurityReviewController } from "./orchestrator/controller.ts";

export default function piSecurity(pi: ExtensionAPI): void {
	if (process.env.PI_SUBAGENT_CHILD === "1") return;
	new SecurityReviewController(pi).install();
}
