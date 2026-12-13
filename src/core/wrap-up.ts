// A worker's last minutes: before its time limit stops it, the worker is told to record what it has
// and to return what remains as leads, and what would not end in time is no longer started. Without
// this a worker stopped at its limit loses everything it did not record yet.
//
// This file only keeps the clock and decides; who delivers the message and who refuses the tools is the
// worker's host.

/** Seconds a shell command may take once the wrap-up has begun: enough to copy a file, not to go on working. */
export const WRAP_UP_BASH_SECONDS = 30;
/** A command is never capped below this while the wrap-up has not begun. */
const MIN_BASH_SECONDS = 10;
/**
 * When the one that stops the worker is another process, its clock started a little before the worker's:
 * the wrap-up is then planned against a stop this much earlier.
 */
export const START_MARGIN_SECONDS = 15;

/** The wrap-up window in seconds: the setting, and never more than half of the worker's time. 0: no wrap-up. */
export function wrapUpSeconds(timeoutMinutes: number, wrapUpMinutes: number): number {
	if (!(wrapUpMinutes > 0) || !(timeoutMinutes > 0)) return 0;
	return Math.min(wrapUpMinutes * 60, (timeoutMinutes * 60) / 2);
}

export class WrapUp {
	/** When the wrap-up begins and when the worker is stopped, in milliseconds since the epoch; Infinity without a wrap-up. */
	readonly startsAt: number;
	readonly endsAt: number;
	private readonly now: () => number;
	private begun = false;

	constructor(opts: { timeoutSeconds?: number; wrapUpSeconds?: number; marginSeconds?: number; startedAt?: number; now?: () => number }) {
		this.now = opts.now ?? Date.now;
		const timeout = Number(opts.timeoutSeconds);
		const window = Number(opts.wrapUpSeconds);
		const on = Number.isFinite(timeout) && Number.isFinite(window) && timeout > 0 && window > 0 && window < timeout;
		const started = opts.startedAt ?? this.now();
		this.endsAt = on ? started + Math.max(window, timeout - (opts.marginSeconds ?? 0)) * 1000 : Number.POSITIVE_INFINITY;
		this.startsAt = on ? this.endsAt - window * 1000 : Number.POSITIVE_INFINITY;
	}

	get enabled(): boolean {
		return Number.isFinite(this.startsAt);
	}

	/** Milliseconds until the wrap-up begins (0 when it is due). */
	msUntilStart(): number {
		return Math.max(0, this.startsAt - this.now());
	}

	/** The wrap-up has begun: by the clock, or because the host said so. */
	active(): boolean {
		return this.begun || (this.enabled && this.now() >= this.startsAt);
	}

	begin(): void {
		this.begun = true;
	}

	/** Whole minutes until the worker is stopped, at least 1. */
	minutesLeft(): number {
		return Math.max(1, Math.round((this.endsAt - this.now()) / 60_000));
	}

	/**
	 * The time limit of a shell command, in seconds. Before the wrap-up a command ends by the time it
	 * begins, so that the worker can still be told; afterwards commands are short.
	 */
	bashCap(seconds: number): number {
		if (!this.enabled) return seconds;
		if (this.active()) return Math.min(seconds, WRAP_UP_BASH_SECONDS);
		return Math.min(seconds, Math.max(MIN_BASH_SECONDS, Math.ceil((this.startsAt - this.now()) / 1000)));
	}

	/** Why a tool that takes long is refused once the wrap-up has begun; undefined when it may run. */
	refusal(toolName: string, slow: (toolName: string) => boolean): string | undefined {
		if (!this.active() || !slow(toolName)) return undefined;
		return `${toolName} is no longer available: this worker is stopped in about ${this.minutesLeft()} min. Record what you have now and finish your intent, with what remains as leads.`;
	}
}
