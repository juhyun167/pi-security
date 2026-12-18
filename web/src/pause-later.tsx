// The scheduled pause (DESIGN.md §5.2): a button that says when the run pauses by itself, and the card
// it opens, with a slider for how long from now. The page writes the time; the pi session that drives
// the run pauses it when the time comes, as with /security-review pause.
import { useEffect, useRef, useState } from "preact/hooks";
import { dataVersion, postJson } from "./client.ts";
import { clockDay, minutesSpan, minutesWords } from "./format.ts";
import type { RunSummary } from "./types.ts";

/** The slider: from 15 minutes to 12 hours, in steps of 15 minutes. A longer time is set in pi. */
const MIN = 15;
const MAX = 720;
const STEP = 15;
/** Where the slider stands when the card opens without a schedule. */
const FIRST = 60;
const SCALE: Array<[number, string]> = [15, 180, 360, 540, 720].map((m) => [m, minutesSpan(m).replace(" 00m", "")]);

/** Whole minutes from now to a time, rounded up; 0 once it has come. */
function minutesLeft(due: number, now: number): number {
	return Math.max(0, Math.ceil((due - now) / 60_000));
}

/**
 * Shown for a live run that is not paused. `up` opens the card above the button (in the folded
 * navigation, below 760 px); `disabled` while there is no connection to pi.
 */
export function PauseLater({ run, now, disabled = false, up = false }: { run: RunSummary; now: number; disabled?: boolean; up?: boolean }) {
	const due = run.pause_due_at ? Date.parse(run.pause_due_at) : undefined;
	const [open, setOpen] = useState(false);
	const [minutes, setMinutes] = useState(FIRST);
	// An open card of a schedule already set shows that schedule until the slider is moved.
	const [moved, setMoved] = useState(false);
	const [sending, setSending] = useState(false);
	const [error, setError] = useState<string | undefined>(undefined);
	const root = useRef<HTMLDivElement>(null);
	const button = useRef<HTMLButtonElement>(null);
	const range = useRef<HTMLInputElement>(null);

	const close = (focus = true) => {
		setOpen(false);
		if (focus) button.current?.focus();
	};
	const show = () => {
		setMoved(false);
		setError(undefined);
		setMinutes(due === undefined ? FIRST : Math.min(MAX, Math.max(MIN, Math.round(minutesLeft(due, Date.now()) / STEP) * STEP)));
		setOpen(true);
	};
	useEffect(() => {
		if (!open) return;
		range.current?.focus();
		// A click outside closes the card and changes nothing, as Esc does (DESIGN.md §1.1, 7).
		const outside = (e: PointerEvent) => {
			if (!root.current?.contains(e.target as Node)) close(false);
		};
		addEventListener("pointerdown", outside, true);
		return () => removeEventListener("pointerdown", outside, true);
	}, [open]);
	useEffect(() => {
		if (disabled) setOpen(false);
	}, [disabled]);

	const send = async (value: number | null) => {
		setSending(true);
		setError(undefined);
		try {
			await postJson(`/api/runs/${run.id}/pause-schedule`, { minutes: value });
			dataVersion.set(dataVersion.get() + 1);
			close();
		} catch (e) {
			setError((e as Error).message);
		} finally {
			setSending(false);
		}
	};
	const onKey = (e: KeyboardEvent) => {
		// Keys typed into the open card are the card's: the page's own keys (1-8, j, k, /) wait.
		if (e.key !== "Tab") e.stopPropagation();
		if (e.key === "Escape") {
			e.preventDefault();
			close();
		}
	};

	const kept = due !== undefined && !moved;
	const shown = kept ? minutesLeft(due, now) : minutes;
	const at = new Date(kept ? due : now + minutes * 60_000);
	const left = due === undefined ? 0 : minutesLeft(due, now);
	const titleId = `later-title-${run.id}`;
	return (
		<div class={`later${up ? " later--up" : ""}`} ref={root} onKeyDown={onKey}>
			<button
				type="button"
				ref={button}
				class={`btn btn--small num ${due === undefined ? "btn--tertiary" : "btn--secondary"}`}
				aria-haspopup="dialog"
				aria-expanded={open}
				disabled={disabled}
				onClick={() => (open ? close() : show())}
			>
				{due === undefined ? "Pause later" : left > 0 ? `Pauses in ${minutesSpan(left)}` : "Pausing"}
			</button>
			{open && (
				<div class="later__card" role="dialog" aria-labelledby={titleId}>
					<h2 class="later__title" id={titleId}>
						{due === undefined ? "Pause the run later?" : "Change when the run pauses?"}
					</h2>
					<div>
						<p class="later__value">
							<span class="later__in num">{shown > 0 ? `In ${minutesSpan(shown)}` : "Now"}</span>
							<span class="later__at num">at {clockDay(at, now)}</span>
						</p>
						<input
							ref={range}
							class="range"
							type="range"
							min={MIN}
							max={MAX}
							step={STEP}
							value={minutes}
							style={{ "--p": `${((minutes - MIN) / (MAX - MIN)) * 100}%` }}
							aria-label="Pause after"
							aria-valuetext={`${minutesWords(shown)}, at ${clockDay(at, now)}`}
							onInput={(e) => {
								setMinutes(Number((e.target as HTMLInputElement).value));
								setMoved(true);
							}}
						/>
						<div class="range__scale num" aria-hidden="true">
							{SCALE.map(([m, label]) => (
								<span key={m} style={{ "--f": String((m - MIN) / (MAX - MIN)) }}>
									{label}
								</span>
							))}
						</div>
					</div>
					<p class="later__note">
						Workers stop where they are and keep their sessions. <code>/security-review resume</code> in pi continues the run.
					</p>
					{error && (
						<p class="later__note later__note--error" role="alert">
							The schedule was not taken: {error}
						</p>
					)}
					<div class="later__buttons">
						{due !== undefined && (
							<button type="button" class="btn btn--tertiary" disabled={sending} onClick={() => void send(null)}>
								Remove schedule
							</button>
						)}
						<button type="button" class="btn btn--secondary" disabled={sending || kept} onClick={() => void send(minutes)}>
							{due === undefined ? "Schedule pause" : "Change time"}
						</button>
					</div>
				</div>
			)}
		</div>
	);
}
