// Thinking level for the report's model calls (setting reportThinking). The level is clamped to what
// the model supports, the same way pi clamps a session's thinking level, so the level written in the
// report is the one actually requested.

export const REPORT_THINKING_LEVELS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"] as const;
export type ReportThinking = (typeof REPORT_THINKING_LEVELS)[number];
export const DEFAULT_REPORT_THINKING: ReportThinking = "medium";

interface ModelLike {
	reasoning?: boolean;
	thinkingLevelMap?: Partial<Record<string, string | null>>;
}

/** Levels the model accepts (pi-ai getSupportedThinkingLevels). */
export function supportedThinkingLevels(model: ModelLike): ReportThinking[] {
	if (!model.reasoning) return ["off"];
	return REPORT_THINKING_LEVELS.filter((level) => {
		const mapped = model.thinkingLevelMap?.[level];
		if (mapped === null) return false;
		if (level === "xhigh" || level === "max") return mapped !== undefined;
		return true;
	});
}

/** The nearest supported level: the requested one, else the next higher, else the next lower (pi-ai clampThinkingLevel). */
export function clampReportThinking(model: ModelLike, level: ReportThinking): ReportThinking {
	const available = supportedThinkingLevels(model);
	if (available.includes(level)) return level;
	const index = REPORT_THINKING_LEVELS.indexOf(level);
	for (let i = index; i < REPORT_THINKING_LEVELS.length; i++) if (available.includes(REPORT_THINKING_LEVELS[i]!)) return REPORT_THINKING_LEVELS[i]!;
	for (let i = index - 1; i >= 0; i--) if (available.includes(REPORT_THINKING_LEVELS[i]!)) return REPORT_THINKING_LEVELS[i]!;
	return available[0] ?? "off";
}
