// The Overview (docs/web-ui/DESIGN.md §5.5): where the run stands for the person reviewing it, on the
// left; the Activity conversation on the right, from the top bar to the bottom of the window.
// Cards answer, in order: what was found and how bad, how well established, what needs a look, what
// kinds of weakness, how much was covered, which goals are met, how the work went, and where in the target.
import { createPortal, memo } from "preact/compat";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { ActivityPane, type Channel } from "./activity.tsx";
import { Store, useResource, useStore } from "./client.ts";
import { Callout, Inline, SeverityBadge, Spinner, Statement, type StatementPart, StatusTag, useArrivals, useRises, useTick } from "./components.tsx";
import { categoryName, clock, clockDay, COMPLETION, duration, localTime, METHOD_NAME, plural, RUN_STATUS, runTime, SEVERITY_NAME } from "./format.ts";
import { FINDING_FAMILIES, type FindingFamily } from "../../src/report/types.ts";
import { href, onLink } from "./router.ts";
import { arcAxis, ringArcs } from "./ring.ts";
import { Sankey, type SankeyNode, type SankeyPath } from "./sankey.tsx";
import { ComponentTree, type Hover, NO_IDS } from "./tree.tsx";
import { type IntentBrief, type Overview, SEVERITIES, type Severity } from "./types.ts";
import { TARGET_USE_LABEL, waitsForWords } from "../../src/core/target-use.ts";
import { between, blur, rateNow, type Rates, rates, type Reading, smoothSegments, totalAt } from "./curve.ts";
import { concurrency, ROW_PX, rowAt, tickLabel, ticks, windowOf } from "./timeline.ts";
import { highest, LABEL_H, LABEL_W, moneyMarks, mostSoFar, type PeakLabel, placeLabels, type Stretch, stretchAt, stretches, wave, waveWidth } from "./wave.ts";

const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

/** A number that counts up to its value when it first appears. */
function useCount(target: number, ms = 700): number {
	const [shown, setShown] = useState(reduced() ? target : 0);
	const from = useRef(shown);
	useEffect(() => {
		if (reduced()) return setShown(target);
		const start = performance.now();
		const begin = from.current;
		let frame = 0;
		const step = (t: number) => {
			const p = Math.min(1, (t - start) / ms);
			const v = Math.round(begin + (target - begin) * (1 - (1 - p) ** 3));
			from.current = v;
			setShown(v);
			if (p < 1) frame = requestAnimationFrame(step);
		};
		frame = requestAnimationFrame(step);
		return () => cancelAnimationFrame(frame);
	}, [target]);
	return shown;
}

function Count({ n }: { n: number }) {
	return <>{useCount(n)}</>;
}

const LIVE = new Set(["scoping", "active", "needs_attention"]);

/** The view's statement (DESIGN.md §1.2): what was found and how much of it is serious. The run's state is on the line under it. */
export function statement(o: Overview, now: number): StatementPart[] {
	const r = o.run;
	const reported = SEVERITIES.reduce((n, s) => n + o.findings.severity[s], 0);
	const serious = o.findings.severity.critical + o.findings.severity.high;
	const worst: StatementPart = serious ? { hl: `${serious} critical or high`, tone: "bad" } : "none critical or high";
	// Reopened with /security-review continue and waiting for the user's confirmation (docs/DESIGN.md §32).
	if (r.status === "scoping" && r.continuations?.some((c) => !c.confirmed)) return ["Continuing the run,", "nothing new runs yet"];
	if (r.status === "scoping") return ["Scoping the run,", "nothing is tested before you approve"];
	if (r.status === "paused") return reported ? [`Paused at ${plural(reported, "finding")},`, worst] : ["Paused, no findings yet"];
	if (LIVE.has(r.status)) return reported ? [`${plural(reported, "finding")} so far,`, worst] : ["No findings yet"];
	const head = `${r.status === "aborted" ? "Stopped" : "Completed"} after ${runTime(r, now)},`;
	return reported ? [head, `${plural(reported, "finding")},`, worst] : [head, "no findings"];
}

/** The line under the statement: the run's state and, while it is live, how many workers run. */
function RunLine({ o }: { o: Overview }) {
	const running = o.intents.filter((i) => i.state === "running").length;
	if (o.run.status === "paused") {
		// Nothing runs while paused (DESIGN.md §5.5): who waits to go on, and how to go on.
		const held = o.intents.filter((i) => i.state === "paused").length;
		const queued = o.intents.filter((i) => i.state === "queued").length;
		return (
			<p class="ovhead__state">
				<StatusTag kind="run" status="paused" label="paused" />
				<span>
					{held ? (
						<>
							<b>{plural(held, "worker")}</b> {held === 1 ? "holds its" : "hold their"} place
						</>
					) : (
						"nothing running"
					)}
					{queued ? `, ${plural(queued, "intent")} queued` : ""}
				</span>
				{o.run.paused_as_scheduled && o.run.paused_at && <span class="num">paused as scheduled at {clock(new Date(o.run.paused_at))}</span>}
			</p>
		);
	}
	return (
		<p class="ovhead__state">
			<StatusTag kind="run" status={o.run.status} label={RUN_STATUS[o.run.status] ?? o.run.status} />
			{LIVE.has(o.run.status) && o.run.status !== "scoping" && (
				<span>
					{running ? (
						<>
							<b>{plural(running, "worker")}</b> running
						</>
					) : (
						"no worker running"
					)}
				</span>
			)}
			{/* A scheduled pause (DESIGN.md §5.2): said in words, without the paused bars, which are for a run that is paused. */}
			{o.run.pause_due_at && LIVE.has(o.run.status) && (
				<span class="num">
					pauses at <b>{clockDay(new Date(o.run.pause_due_at))}</b>
				</span>
			)}
		</p>
	);
}

/** Lines of the request shown before it is opened; an open request scrolls past about fourteen. */
const REQUEST_LINES = 2;

/**
 * The user's request: two lines, opened in place to read in full (DESIGN.md §5.5). The instructions
 * given with /security-review continue follow it in the same form, labelled "Continued", with when and
 * from what state.
 */
function Request({ text, label = "Request", note, id = "run-request" }: { text: string; label?: string; note?: string; id?: string }) {
	const ref = useRef<HTMLParagraphElement>(null);
	const [open, setOpen] = useState(false);
	const [long, setLong] = useState(false);
	const [copied, setCopied] = useState<"copied" | "failed" | undefined>();
	useLayoutEffect(() => {
		const el = ref.current;
		if (!el || open) return;
		const measure = () => setLong(el.scrollHeight > el.clientHeight + 1);
		measure();
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, [text, open]);
	useEffect(() => {
		if (!copied) return;
		const t = setTimeout(() => setCopied(undefined), 2000);
		return () => clearTimeout(t);
	}, [copied]);
	const lines = text.split("\n").length;
	const copy = () =>
		navigator.clipboard.writeText(text).then(
			() => setCopied("copied"),
			() => setCopied("failed"),
		);
	return (
		<div class={`req${open ? " req--open" : ""}${long && !open ? " req--long" : ""}`}>
			<span class="req__label">{label}</span>
			<p ref={ref} class="req__text" id={id} tabIndex={open ? 0 : undefined} onClick={long && !open ? () => setOpen(true) : undefined}>
				{text}
			</p>
			{note && !open && <span class="req__note">{note}</span>}
			{(long || open) && (
				<div class="req__foot">
					<button type="button" class="req__btn" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
						{open ? "Show less" : "Show all"}
						<svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
							<path d="M4.5 6.5 8 10l3.5-3.5" />
						</svg>
					</button>
					{open ? (
						<button type="button" class="req__btn req__btn--quiet" onClick={copy}>
							{copied === "copied" ? "Copied" : copied === "failed" ? "Copy failed" : "Copy"}
						</button>
					) : (
						lines > REQUEST_LINES && <span class="req__meta">{plural(lines, "line")}</span>
					)}
				</div>
			)}
		</div>
	);
}

/** The Findings view with filters already set: severity, verification, or search text. */
function findingsHref(q: { sev?: Severity; ver?: "confirmed" | "likely"; q?: string }): string {
	const base = href({ view: "findings" });
	const params = new URLSearchParams();
	if (q.sev) params.set("sev", q.sev);
	if (q.ver) params.set("ver", q.ver);
	if (q.q) params.set("q", q.q);
	const extra = params.toString();
	return extra ? `${base}${base.includes("?") ? "&" : "?"}${extra}` : base;
}

function Card(props: { title: string; note?: string; span: 5 | 6 | 7 | 12; children: preact.ComponentChildren; class?: string }) {
	return (
		<article class={`card card--${props.span}${props.class ? ` ${props.class}` : ""}`}>
			<header class="card__head">
				<h3 class="card__title">{props.title}</h3>
				{props.note && <span class="card__note">{props.note}</span>}
			</header>
			{props.children}
		</article>
	);
}

// ── findings: how bad, how far established, worst first ─────────────────

/**
 * One card for what a reviewer asks first (DESIGN.md §5.5): how many findings and how bad (the donut),
 * how many can be relied on and which still need a check (in words, by severity), and the findings
 * themselves worst first (three rows, then the list scrolls).
 */
const FindingsCard = memo(function FindingsCard({ o }: { o: Overview }) {
	const total = SEVERITIES.reduce((n, s) => n + o.findings.severity[s], 0);
	const R = 50;
	const C = 2 * Math.PI * R;
	// 8: the stroke width of .donut__seg.
	const arcs = ringArcs(
		SEVERITIES.map((s) => o.findings.severity[s]),
		C,
		8,
		4,
	).map((a) => ({ ...a, s: SEVERITIES[a.i]! }));
	// The severity pointed at, on the ring or in the legend: its arc stands out and the middle counts it.
	const [pointed, setPointed] = useState<Severity>();
	const hot = pointed && o.findings.severity[pointed] ? pointed : undefined;
	const point = (s: Severity) => ({ onPointerEnter: () => setPointed(s), onPointerLeave: () => setPointed(undefined) });
	const confirmed = SEVERITIES.reduce((n, s) => n + o.confidence[s].confirmed, 0);
	const open = SEVERITIES.filter((s) => o.confidence[s].likely + o.confidence[s].disputed);
	const toCheck = total - confirmed;
	const count = o.top.length;
	const { list, height } = useRowsHeight(ATTENTION_ROWS, count, o.top.map((f) => `${f.id}${f.severity}`).join("|"));
	// A finding recorded while the page is open: its row comes in, and the counts it raised are lit.
	const arrived = useArrivals(
		o.top.map((f) => f.id),
		o.run.id,
	);
	// Lit until the ring that leaves a grown arc has faded.
	const risen = useRises({ ...o.findings.severity, total }, o.run.id, 1800);
	const scroll = count > ATTENTION_ROWS;
	return (
		<Card title="Findings" note="By severity" span={12} class="sumf">
			<div class="sumf__body">
				<svg viewBox="0 0 120 120" class={`donut__chart${hot ? " donut__chart--hot" : ""}`} role="img" aria-label={`${total} findings by severity`}>
					<defs>
						{arcs.map((arc) => (
							<linearGradient key={arc.s} id={`donut-${arc.s}`} gradientUnits="userSpaceOnUse" class={`donut__shade donut__shade--${arc.s}`} {...arcAxis(arc, R, 60)}>
								<stop offset="0" />
								<stop offset="1" />
							</linearGradient>
						))}
					</defs>
					<circle cx="60" cy="60" r={R} class="donut__track" />
					{arcs.map((arc, i) => (
						<circle key={arc.s} cx="60" cy="60" r={R} class={`donut__seg sevstroke--${arc.s}${hot === arc.s ? " donut__seg--on" : ""}`} {...point(arc.s)} style={{ stroke: `url(#donut-${arc.s})`, "--len": `${arc.len}`, "--rest": `${C}`, "--at": `${-arc.at}`, "--i": String(i) }} />
					))}
					{/* A finding recorded while the page is open: a ring leaves the arc of its severity and fades. */}
					{arcs
						.filter((arc) => risen.has(arc.s))
						.map((arc) => (
							<circle
								key={`${arc.s}:${o.findings.severity[arc.s]}`}
								cx="60"
								cy="60"
								r={R}
								class={`donut__pulse sevstroke--${arc.s}`}
								style={{ "--len": `${arc.len}`, "--rest": `${C}`, "--at": `${-arc.at}` }}
							/>
						))}
					<text x="60" y="64" class={`donut__n${hot ? " donut__n--off" : ""}${total >= 100 ? " donut__n--long" : ""}${risen.has("total") ? " donut__n--up" : ""}`}>
						{/* Its own component: while it counts up, only the number renders again. */}
						<Count n={total} />
					</text>
					{hot && (
						<text x="60" y="64" class={`donut__n${o.findings.severity[hot] >= 100 ? " donut__n--long" : ""}`}>
							{o.findings.severity[hot]}
						</text>
					)}
					<text x="60" y="82" class="donut__of">
						{hot ? SEVERITY_NAME[hot].toLowerCase() : total === 1 ? "finding" : "findings"}
					</text>
				</svg>
				<ul class="donut__legend">
					{SEVERITIES.map((s) => (
						<li key={s} class={o.findings.severity[s] ? undefined : "donut__zero"}>
							<a href={findingsHref({ sev: s })} onClick={onLink} {...point(s)} onFocus={() => setPointed(s)} onBlur={() => setPointed(undefined)}>
								<span class={`sq sevfill--${s}`} aria-hidden="true" />
								{SEVERITY_NAME[s]}
								<strong class={`num${risen.has(s) ? " count--up" : ""}`}>{o.findings.severity[s]}</strong>
							</a>
						</li>
					))}
				</ul>
				<div class="fcheck">
					{total ? (
						<>
							<p class="fcheck__fig num">
								{confirmed} <small>of {total} confirmed</small>
							</p>
							{toCheck ? (
								<>
									<p class="fcheck__lead num">{toCheck} need your check</p>
									<ul class="fcheck__list">
										{open.map((s) => {
											const c = o.confidence[s];
											return (
												<li key={s}>
													<a href={findingsHref({ sev: s, ...(c.disputed ? {} : { ver: "likely" as const }) })} onClick={onLink}>
														<span>{SEVERITY_NAME[s]}</span>
														<span class="num">{[c.likely ? `${c.likely} likely` : "", c.disputed ? `${c.disputed} disputed` : ""].filter(Boolean).join(" · ")}</span>
													</a>
												</li>
											);
										})}
									</ul>
								</>
							) : (
								<p class="fcheck__none">Every finding is confirmed.</p>
							)}
						</>
					) : (
						<p class="fcheck__none">Nothing to verify yet.</p>
					)}
				</div>
			</div>
			{count > 0 && (
				<>
					<div class="fworst__head">
						<span>Worst first</span>
						<a href={href({ view: "findings" })} onClick={onLink}>
							All {plural(count, "finding")} →
						</a>
					</div>
					<ul
						ref={list}
						class={`top fworst${scroll ? " top--scroll" : ""}`}
						style={height ? { maxHeight: `${height}px` } : undefined}
						tabIndex={scroll ? 0 : undefined}
						aria-label={scroll ? `${count} findings, worst first; scroll for the rest` : "Findings, worst first"}
					>
						{o.top.map((f) => (
							<li key={f.id} class={arrived.has(f.id) ? "row-in" : undefined}>
								<a class="top__row" href={href({ view: "findings", id: f.id })} onClick={onLink}>
									<SeverityBadge severity={f.severity} />
									<span class="top__title">{f.title}</span>
									<span class="top__meta">
										{f.cwe && <span class="cwe num">{f.cwe}</span>}
										<span class={`tag tag--${f.disputed ? "disputed" : f.verification_status}`}>{f.disputed ? "Disputed" : f.verification_status === "confirmed" ? "Confirmed" : "Likely"}</span>
									</span>
								</a>
							</li>
						))}
					</ul>
				</>
			)}
		</Card>
	);
});

// ── cost: the total, the wave, who spent it ────────────────────────────────────────────

export function tokens(n: number): string {
	if (n >= 1e6) return `${(n / 1e6).toFixed(2)}M`;
	if (n >= 1e4) return `${Math.round(n / 1e3)}k`;
	if (n >= 1e3) return `${(n / 1e3).toFixed(1)}k`;
	return String(n);
}

export function dollars(n: number): string {
	return n > 0 && n < 0.01 ? "<$0.01" : `$${n.toFixed(2)}`;
}

/**
 * A value that briefly shows how much it just grew ("+$0.02"), so the count can be seen moving.
 * Nothing shows on the first render or when the value goes down (a worker's final record).
 */
function useGrowth(value: number): { delta: number; key: number } {
	const last = useRef(value);
	const [shown, setShown] = useState({ delta: 0, key: 0 });
	useEffect(() => {
		const d = value - last.current;
		last.current = value;
		if (d <= 0) return;
		setShown((s) => ({ delta: d, key: s.key + 1 }));
		const t = setTimeout(() => setShown((s) => ({ ...s, delta: 0 })), 2600);
		return () => clearTimeout(t);
	}, [value]);
	return shown;
}

/** The planner and the front session, then running workers (their counts move), then the rest most expensive first. */
function order(shares: Overview["usage"]["shares"]) {
	const rank = (s: Overview["usage"]["shares"][number]) => (s.actor === "planner" ? 0 : s.actor === "front" ? 1 : s.live ? 2 : 3);
	return [...shares].sort((a, b) => rank(a) - rank(b) || b.cost - a.cost);
}

/** How fast the drawn wave follows what is recorded: the time in which it covers about two thirds of the way. */
const FOLLOW_MS = 450;
/** The wave is drawn again when time has moved it by this much, in px. */
const MOVE_PX = 0.2;

interface Flow {
	/** Working time at the wave's right end. */
	to: number;
	/** The total as drawn; it runs after the recorded one. */
	cost: number;
	/** The amount at the top of the drawing. */
	max: number;
	readings: Reading[];
	all: Stretch[];
	/** The stretch a finding has just ended: its light goes out. */
	ended?: { from: number; to: number; light: number };
}

/**
 * The wave in motion. Its shape is not blended from one drawing to the next, which would bend the upright
 * drops; what it is drawn from moves instead: time runs on, and the total runs after the recorded one. So
 * the wave slides and grows without steps. A frame is drawn only when it would differ to the eye.
 */
function useFlow(spent: Reading[], finds: number[], from: number, live: boolean, clockRef: { current: () => number }, widthRef: { current: number }): Flow {
	const flow = useRef<Flow>();
	const advance = (dt: number): boolean => {
		const last = spent.at(-1)!;
		const was = flow.current;
		const near = was && !reduced() ? 1 - Math.exp(-dt / FOLLOW_MS) : 1;
		const to = Math.max(clockRef.current(), last.t, ...finds);
		let cost = was ? was.cost + (last.v - was.cost) * near : last.v;
		if (Math.abs(last.v - cost) < last.v * 0.0005) cost = last.v;
		const readings = cost === last.v ? spent : spent.map((x) => (x.v > cost ? { t: x.t, v: cost } : x));
		const all = stretches(readings, finds, from, to);
		const top = Math.max(...all.map((x) => x.cost), 1e-9);
		let max = was && was.max > top ? was.max + (top - was.max) * near : top;
		if (max - top < top * 0.001) max = top;
		const open = all.at(-1)!.from;
		const before = was?.all.at(-1)!.from ?? open;
		let ended = before < open && !reduced() ? { from: before, to: open, light: 1 } : was?.ended && { ...was.ended, light: was.ended.light * (1 - near) };
		if (ended && ended.light < 0.01) ended = undefined;
		flow.current = { to, cost, max, readings, all, ...(ended ? { ended } : {}) };
		return cost !== last.v || max !== top || !!ended;
	};
	if (!flow.current) advance(0);
	const [, draw] = useState(0);
	useEffect(() => {
		let raf = 0;
		let timer: ReturnType<typeof setTimeout> | undefined;
		let at = performance.now();
		const frame = (now: number) => {
			const moving = advance(Math.max(0, now - at));
			at = now;
			draw((n) => n + 1);
			if (moving) raf = requestAnimationFrame(frame);
			else if (live) {
				const wait = Math.min(1000, (MOVE_PX * (flow.current!.to - from)) / (widthRef.current || 1));
				timer = setTimeout(
					() => {
						// Nothing was in motion while it waited: what comes now starts from here.
						at = performance.now();
						raf = requestAnimationFrame(frame);
					},
					reduced() ? 1000 : wait < 20 ? 0 : wait,
				);
			}
		};
		raf = requestAnimationFrame(frame);
		return () => {
			cancelAnimationFrame(raf);
			clearTimeout(timer);
		};
	}, [spent, finds, from, live]);
	return flow.current!;
}

/** The wave's height, and the room above its highest point (a label stands there). */
const WAVE_H = 162;
const WAVE_TOP = 32;
/** The room of a mark on the axis with a long label ("5h 30m"), in px. */
const TICK_PX = 58;
/** Findings a label's hover card lists before it counts the rest. */
const CARD_ROWS = 4;

/** A finding on the wave. */
interface Found {
	id: number;
	t: number;
	severity: Severity;
	title: string;
}
/** How far before now the wave of a live run begins to brighten, in px. */
const GLOW_PX = 300;
const STRIP_H = 24;

/**
 * The hover card of a label on the wave: over the label, or under it where there is no room above, and
 * inside the window. It is put in the body, so the Cost card does not clip it. `x` is the label's middle
 * and `y` its top, within `box`.
 */
function FoundCard({ box, x, y, onScroll, children }: { box: { current: HTMLElement | null }; x: number; y: number; onScroll: () => void; children: preact.ComponentChildren }) {
	const el = useRef<HTMLDivElement>(null);
	useLayoutEffect(() => {
		const card = el.current;
		const at = box.current?.getBoundingClientRect();
		if (!card || !at) return;
		const { offsetWidth: w, offsetHeight: h } = card;
		const over = at.top + y - 8 - h;
		const left = Math.max(TIP_GAP, Math.min(innerWidth - TIP_GAP - w, at.left + x - w / 2));
		const top = over >= TIP_GAP ? over : Math.min(innerHeight - TIP_GAP - h, at.top + y + LABEL_H + 8);
		card.style.transform = `translate(${Math.round(left)}px, ${Math.round(top)}px)`;
	});
	// The page moves under a card that is fixed to the window.
	useEffect(() => {
		addEventListener("scroll", onScroll, { passive: true });
		return () => removeEventListener("scroll", onScroll);
	}, []);
	return createPortal(
		<div class="tip wave__card" ref={el} aria-hidden="true">
			{children}
		</div>,
		document.body,
	);
}

interface RunScroll {
	/** Around the pane; its width is the room there is. */
	box: { current: HTMLDivElement | null };
	pane: { current: HTMLDivElement | null };
	room: number;
	/** How wide the run is drawn. */
	width: number;
	scrolls: boolean;
	left: number;
	pan: (left: number) => void;
	moved: (el: HTMLElement) => void;
}

/**
 * A drawing of the run that scrolls sideways when the run is long (wave.ts waveWidth). It opens at its
 * end and stays there while the run grows; scrolled back, it stays where it is.
 */
function useRunScroll(ms: number): RunScroll {
	const box = useRef<HTMLDivElement>(null);
	const pane = useRef<HTMLDivElement>(null);
	const [room, setRoom] = useState(0);
	const [left, setLeft] = useState(0);
	useLayoutEffect(() => {
		const el = box.current;
		if (!el) return;
		const measure = () => setRoom(el.clientWidth);
		measure();
		if (typeof ResizeObserver !== "function") return;
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, []);
	const width = room ? waveWidth(ms, room) : 0;
	const scrolls = width > room;
	const atEnd = useRef(true);
	useLayoutEffect(() => {
		const el = pane.current;
		if (el && scrolls && atEnd.current) el.scrollLeft = el.scrollWidth;
	}, [scrolls, width, room]);
	const pan = (x: number) => {
		if (pane.current) pane.current.scrollLeft = x;
	};
	const moved = (el: HTMLElement) => {
		atEnd.current = el.scrollLeft >= el.scrollWidth - el.clientWidth - 4;
		setLeft(el.scrollLeft);
	};
	return { box, pane, room, width, scrolls, left: scrolls ? left : 0, pan, moved };
}

/** What scrolls: the drawing at its full width, fading at the sides that go on. */
function RunPane({ by, label, onScroll, children }: { by: RunScroll; label: string; onScroll?: () => void; children: preact.ComponentChildren }) {
	const { pane, room, width, scrolls, left, moved } = by;
	return (
		<div
			class={`wave__pane${scrolls && left > 2 ? " wave__pane--l" : ""}${scrolls && left < width - room - 2 ? " wave__pane--r" : ""}`}
			ref={pane}
			tabIndex={scrolls ? 0 : undefined}
			role={scrolls ? "group" : undefined}
			aria-label={scrolls ? label : undefined}
			onScroll={(e) => {
				moved(e.currentTarget);
				onScroll?.();
			}}
		>
			<div class="wave__run" style={{ width: scrolls ? `${width}px` : "100%" }}>
				{children}
			</div>
		</div>
	);
}

/** The marks of time under a drawing of the run, as on the Work card; a run that scrolls has as many as fit. */
function RunAxis({ by, from, to }: { by: RunScroll; from: number; to: number }) {
	const { width, scrolls } = by;
	const px = (t: number) => ((t - from) / (to - from)) * width;
	return (
		<div class="wave__axis" aria-hidden="true">
			{width > 0 &&
				ticks(from, to, width, scrolls ? Math.ceil(width / TICK_PX) : undefined)
					.filter((t) => px(t.at) <= width - TICK_PX / 2.5)
					.map((t) => (
						<span key={t.at} style={{ left: `${px(t.at).toFixed(1)}px`, transform: t.at === from ? "none" : "translateX(-50%)" }}>
							{t.label}
						</span>
					))}
		</div>
	);
}

/** The whole run under a drawing that scrolls: the part in view is lit, and pointing or dragging in it moves the view. `line`: a path on 100 by STRIP_H. */
function WholeRun({ by, from, to, line }: { by: RunScroll; from: number; to: number; line: string }) {
	const { room, width, left, pan } = by;
	if (!by.scrolls) return null;
	const seek = (e: PointerEvent) => {
		const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
		pan(((e.clientX - r.left) / r.width) * width - room / 2);
	};
	const step = (e: KeyboardEvent) => {
		const move = { ArrowLeft: -60, ArrowDown: -60, ArrowRight: 60, ArrowUp: 60, PageUp: room, PageDown: -room, Home: -width, End: width }[e.key];
		if (move === undefined) return;
		e.preventDefault();
		pan(left + move);
	};
	const time = (x: number) => from + ((to - from) * x) / width;
	return (
		<div class="wave__whole">
			<span class="tl__whole-label">Whole run · {tickLabel(to - from)}</span>
			<span
				class="tl__whole"
				role="slider"
				tabIndex={0}
				aria-label="The part of the run shown above"
				aria-valuemin={0}
				aria-valuemax={100}
				aria-valuenow={Math.round((left / Math.max(1, width - room)) * 100)}
				aria-valuetext={`${tickLabel(time(left))} to ${tickLabel(Math.min(to, time(left + room)))} of ${tickLabel(to)}`}
				onPointerDown={(e) => {
					e.currentTarget.setPointerCapture(e.pointerId);
					seek(e);
				}}
				onPointerMove={(e) => {
					if (e.buttons & 1) seek(e);
				}}
				onKeyDown={step}
			>
				<span class="wave__brush" style={{ left: `${((left / width) * 100).toFixed(2)}%`, width: `${((room / width) * 100).toFixed(2)}%` }} />
				<svg viewBox={`0 0 100 ${STRIP_H}`} preserveAspectRatio="none" aria-hidden="true">
					<path class="tl__whole-all" d={`${line}L100,${STRIP_H}L0,${STRIP_H}Z`} />
					<path class="tl__whole-line" d={line} vector-effect="non-scaling-stroke" />
				</svg>
			</span>
		</div>
	);
}

/**
 * What was spent since the last finding, over the run (DESIGN.md §5.5): it rises while nothing is found
 * and drops to nothing at every finding, so a wave that keeps rising is money that has found nothing new. A
 * few round amounts stand beside it, and at each peak the severity of what was found there; which finding
 * it was, and what was spent before it, is on the label's hover card. A long
 * run scrolls sideways and opens at its end, with the whole run in a strip below, as in the Work card.
 */
const Wave = memo(function Wave({ spent: recorded, finds, found, from, live, clock: workingNow, label }: { spent: Reading[]; finds: number[]; found: Found[]; from: number; live: boolean; clock: () => number; label: string }) {
	const clockRef = useRef(workingNow);
	clockRef.current = workingNow;
	const widthRef = useRef(0);
	const { to, max, readings, all, ended } = useFlow(recorded, finds, from, live, clockRef, widthRef);
	const scroll = useRunScroll(to - from);
	const { box, pane, room, width, scrolls, left } = scroll;
	widthRef.current = width;
	const [tip, setTip] = useState<number>();
	// The label pointed at or focused, by its key.
	const [over, setOver] = useState<string>();
	const shown = width ? wave(readings, all, width) : [];
	const y = (v: number) => WAVE_H - (v / max) * (WAVE_H - WAVE_TOP);
	const marks = moneyMarks(max);
	const path = shown.map(([x, v], k) => `${k ? "L" : "M"}${x.toFixed(1)},${y(v).toFixed(1)}`).join("");
	const area = `${path}L${width},${WAVE_H}L0,${WAVE_H}Z`;
	// From the last finding on the wave is lit.
	const px = (t: number) => ((t - from) / (to - from)) * width;
	const open = all.length > 1 ? px(all.at(-1)!.from) : 0;
	const share = (x: number) => Math.min(1, Math.max(0, x / (width || 1)));

	const point = (e: PointerEvent) => {
		const at = e.clientX - box.current!.getBoundingClientRect().left + (scrolls ? pane.current!.scrollLeft : 0);
		setTip(Math.min(width, Math.max(0, at)));
	};
	const time = (x: number) => from + ((to - from) * x) / (width || 1);
	const strip = path && scrolls ? shown.map(([x, v], k) => `${k ? "L" : "M"}${((x / width) * 100).toFixed(2)},${(STRIP_H - 1 - (v / max) * (STRIP_H - 4)).toFixed(1)}`).join("") : "";
	const tipX = tip === undefined ? 0 : tip - left;
	const byId = new Map(found.map((f) => [f.id, f]));
	const costBefore = (t: number) => (all.find((x) => x.to === t) ?? stretchAt(all, t)).cost;
	const labels = width
		? placeLabels(
				found.filter((f) => f.t <= to).map((f) => ({ id: f.id, x: px(f.t), y: y(costBefore(f.t)), rank: SEVERITIES.indexOf(f.severity) })),
				width,
				WAVE_H,
				(a, b) => y(highest(shown, a, b)),
			)
		: [];
	const keyOf = (l: PeakLabel) => String(l.peaks[0]!.id);
	const card = over === undefined ? undefined : labels.find((l) => keyOf(l) === over);
	const under = tip === undefined || card ? undefined : stretchAt(all, time(tip));
	const spent = under ? Math.max(0, totalAt(readings, time(tip!)) - totalAt(readings, under.from)) : 0;
	return (
		<div class="wave">
			<div class="wave__scale" aria-hidden="true">
				{path && [{ at: 0, label: "$0" }, ...marks].map((m) => (
					<span key={m.label} class="num" style={{ top: `${y(m.at).toFixed(1)}px` }}>
						{m.label}
					</span>
				))}
			</div>
			<div class="wave__box" ref={box} onPointerMove={point} onPointerLeave={() => setTip(undefined)}>
				<RunPane by={scroll} label="Spent since the last finding, over the run" onScroll={() => setTip(undefined)}>
						<svg width={width} height={WAVE_H} role="img" aria-label={label}>
							<defs>
								<linearGradient id="wave-past" x1="0" y1="0" x2="0" y2="1">
									<stop offset="0" class="wave__c-past" stop-opacity="0.65" />
									<stop offset="1" class="wave__c-past" stop-opacity="0.38" />
								</linearGradient>
								<linearGradient id="wave-open" x1="0" y1="0" x2="0" y2="1">
									<stop offset="0" class="wave__c-open" stop-opacity={live ? "0.5" : "0.8"} />
									<stop offset="1" class="wave__c-open" stop-opacity={live ? "0.16" : "0.24"} />
								</linearGradient>
								{/* Now is where the light is: the open stretch brightens toward it. */}
								<linearGradient id="wave-glow" gradientUnits="userSpaceOnUse" x1={Math.max(open, width - GLOW_PX)} x2={width} y1="0" y2="0">
									<stop offset="0" class="wave__c-now" stop-opacity="0" />
									<stop offset="0.5" class="wave__c-now" stop-opacity="0.05" />
									<stop offset="1" class="wave__c-now" stop-opacity="0.2" />
								</linearGradient>
								{ended && (
									<>
										<linearGradient id="wave-glow-ended" href="#wave-glow" gradientUnits="userSpaceOnUse" x1={Math.max(px(ended.from), px(ended.to) - GLOW_PX)} x2={px(ended.to)} y1="0" y2="0" />
										<clipPath id="wave-ended">
											<rect x={px(ended.from)} width={px(ended.to) - px(ended.from)} height={WAVE_H} />
										</clipPath>
									</>
								)}
								<clipPath id="wave-before">
									<rect width={open} height={WAVE_H} />
								</clipPath>
								<clipPath id="wave-since">
									<rect x={open} width={width - open} height={WAVE_H} />
								</clipPath>
							</defs>
							{path && (
								<>
									{marks.map((m) => (
										<line key={m.label} class="wave__mark" x1="0" x2={width} y1={y(m.at)} y2={y(m.at)} />
									))}
									<path d={area} fill="url(#wave-past)" clip-path="url(#wave-before)" />
									<path d={area} fill="url(#wave-open)" clip-path="url(#wave-since)" />
									{live && <path d={area} fill="url(#wave-glow)" clip-path="url(#wave-since)" />}
									{ended && (
										<g clip-path="url(#wave-ended)" opacity={ended.light.toFixed(3)}>
											<path d={area} fill="url(#wave-open)" />
											<path d={area} fill="url(#wave-glow-ended)" />
										</g>
									)}
								</>
							)}
						</svg>
						{labels.map((l) => {
							const f = byId.get(l.peaks[0]!.id)!;
							const key = keyOf(l);
							return (
								<a
									key={key}
									class={`sev sev--${f.severity} wave__sev`}
									href={href({ view: "findings", id: f.id })}
									style={{ left: `${l.left.toFixed(1)}px`, top: `${l.top.toFixed(1)}px`, width: `${LABEL_W}px` }}
									aria-label={`${SEVERITY_NAME[f.severity]} finding: ${f.title}, ${dollars(costBefore(f.t))} after the one before${l.peaks.length > 1 ? `, and ${l.peaks.length - 1} more` : ""}`}
									onClick={onLink}
									onPointerEnter={() => setOver(key)}
									onPointerLeave={() => setOver(undefined)}
									onFocus={() => setOver(key)}
									onBlur={() => setOver(undefined)}
								>
									{SEVERITY_NAME[f.severity]}
									{l.peaks.length > 1 && `+${l.peaks.length - 1}`}
								</a>
							);
						})}
						{/* A label may stand a little beside its peak: pointed at, it shows which it is. */}
						{card?.peaks.map((k) => <span key={k.id} class="wave__pin" style={{ left: `${k.x.toFixed(1)}px`, top: `${k.y.toFixed(1)}px` }} aria-hidden="true" />)}
						<RunAxis by={scroll} from={from} to={to} />
				</RunPane>
				{card && (
					<FoundCard box={box} x={card.left + LABEL_W / 2 - left} y={card.top} onScroll={() => setOver(undefined)}>
						{card.peaks.slice(0, CARD_ROWS).map((k) => {
							const f = byId.get(k.id)!;
							return (
								<div key={k.id} class="wave__found">
									<span class={`sq sevfill--${f.severity}`} />
									<span>
										<b>{f.title}</b>
										<small>
											<span class="num">{dollars(costBefore(f.t))}</span> {f.t === finds[0] ? "from the start" : "after the previous finding"}
										</small>
									</span>
								</div>
							);
						})}
						{card.peaks.length > CARD_ROWS && <p>and {card.peaks.length - CARD_ROWS} more</p>}
					</FoundCard>
				)}
				{under && tip !== undefined && (
					<>
						<span class="wave__pin" style={{ left: `${tipX}px`, top: `${y(spent).toFixed(1)}px` }} aria-hidden="true" />
						<span class="wave__tip" style={{ left: `${tipX}px`, top: `${Math.max(0, y(spent) - 14).toFixed(1)}px`, "--shift": `${-Math.round(share(tipX / (room || 1) * width) * 100)}%` }}>
							<b class="num">{dollars(spent)}</b> {under === all[0] ? "with nothing found yet" : "since a finding"}, {tickLabel(time(tip))} in
						</span>
					</>
				)}
			</div>
			<WholeRun by={scroll} from={from} to={to} line={strip} />
		</div>
	);
});

/** The first reading may come this long after the start and still stand for the whole run. */
const FIRST_READING_MS = 3 * 60_000;

/**
 * What the run costs (DESIGN.md §5.5): the total, and whether the money still finds something, said in a
 * sentence and drawn as a wave. The planner is counted per reply and running workers after each of
 * theirs, so while the run is live the total moves and each increase shows for a moment. Where it went,
 * per worker, opens below. The card keeps its own clock.
 */
const UsageCard = memo(function UsageCard({ o }: { o: Overview }) {
	const u = o.usage;
	const [open, setOpen] = useState(false);
	const live = LIVE.has(o.run.status);
	const now = useTick(live);
	const cost = useGrowth(u.total.cost);
	const workers = u.shares.filter((s) => s.actor === "worker").length;
	const max = Math.max(...u.shares.map((s) => s.cost), 0.000001);
	const byId = new Map(o.intents.map((i) => [i.id, i]));
	// The total over working time, as the Work card counts it (pauses are left out).
	const { to: total } = span(o, now);
	const begun = total >= 60_000;
	const drawn = useMemo(() => {
		const { at } = span(o, now);
		// A total can be corrected downward (a worker's final record); money spent is not taken back.
		let most = 0;
		const spent: Reading[] = (u.samples ?? []).map((s) => ({ t: at(Date.parse(s.at)), v: (most = Math.max(most, s.cost)) }));
		const first = spent[0];
		if (!first || !begun) return undefined;
		// A run from before its totals were kept is drawn from the first one on; the time before is not known.
		const from = first.t <= FIRST_READING_MS ? 0 : first.t;
		if (!from && first.t > 0) spent.unshift({ t: 0, v: 0 });
		if (spent.length < 2 || total - from < 60_000) return undefined;
		const titles = new Map(o.top.map((f) => [f.id, f.title]));
		const found: Found[] = o.findings.times.map((f) => ({ id: f.id, t: at(Date.parse(f.at)), severity: f.severity, title: titles.get(f.id) ?? "" })).filter((f) => f.t > from);
		const finds = found.map((f) => f.t).sort((a, b) => a - b);
		// A finding from before the first total: what was spent since it is not known.
		if (from && !finds.length) return undefined;
		return { spent, finds, found, from, all: stretches(spent, finds, from, Math.max(total, ...finds)) };
	}, [o, begun]);
	const working = useCallback(() => span(o, Date.now()).to, [o]);
	const rate = live && drawn ? rateNow(drawn.spent, total) : undefined;
	const perMinute = rate && rate >= 0.005 ? rate : undefined;
	const since = drawn && drawn.all.length > 1 ? drawn.all.at(-1)!.cost : undefined;
	const most = !!drawn && drawn.from === 0 && mostSoFar(drawn.all);
	const note = o.run.paused_at ? (
		<span class="use__paused paused-mark">Paused {clock(new Date(o.run.paused_at))}, time not counted</span>
	) : live && (perMinute !== undefined || u.live > 0) ? (
		<span class="use__live">
			<Spinner />
			{perMinute !== undefined ? <span class="num">{dollars(perMinute)} a minute now</span> : "Counting live"}
		</span>
	) : (
		`Planner and ${plural(workers, "worker")}`
	);
	return (
		<article class="card card--12 use">
			<header class="card__head">
				<h3 class="card__title">Cost</h3>
				<span class="card__note">{note}</span>
			</header>
			{!u.recorded && !u.shares.length ? (
				<p class="card__body use__empty">{o.run.ended_at ? "Not recorded: this run predates usage tracking." : "Nothing recorded yet. The planner's first reply starts the count."}</p>
			) : (
				<>
					<div class="use__main">
						<div class="use__v">
							{dollars(u.total.cost)}
							{cost.delta > 0 && (
								<span key={cost.key} class="use__grow num" aria-hidden="true">
									+{dollars(cost.delta)}
								</span>
							)}
						</div>
						<p class="use__say">
							{since !== undefined ? (
								<>
									<b class="num">{dollars(since)}</b> since the last finding.{most && " No earlier one took this much."}
								</>
							) : drawn ? (
								live || o.run.paused_at ? (
									"Nothing found yet."
								) : (
									"Nothing was found."
								)
							) : (
								<>
									Workers <b class="num">{dollars(u.workers.cost)}</b>, planner <b class="num">{dollars(u.planner.cost)}</b>
									{u.front?.turns ? (
										<>
											, front session <b class="num">{dollars(u.front.cost)}</b>
										</>
									) : null}
								</>
							)}
						</p>
						{drawn && u.total.cost > 0 && (
							<Wave spent={drawn.spent} finds={drawn.finds} found={drawn.found} from={drawn.from} live={live} clock={working} label={since !== undefined ? `${dollars(since)} spent since the last finding` : "Spent with nothing found yet"} />
						)}
					</div>
					<div class="use__more">
						<button type="button" class="req__btn" aria-expanded={open} aria-controls="usage-by" onClick={() => setOpen(!open)}>
							By worker
							<svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
								<path d="M4.5 6.5 8 10l3.5-3.5" />
							</svg>
						</button>
					</div>
					{open && (
						<div class="use__by" id="usage-by">
							<div class="use__cols use__row--head">
								<span>{u.live && live ? "Running first, then most expensive" : "Most expensive first"}</span>
								<span />
								<span>Time</span>
								<span>Tokens</span>
								<span>Cost</span>
							</div>
							<ul class="use__rows" tabIndex={0} aria-label="Usage by planner, front session, and worker">
								{order(u.shares).map((s) => {
									const i = s.intent_id === null ? undefined : byId.get(s.intent_id);
									const session = s.actor !== "worker";
									const time = session ? runTime(o.run, now) : i?.started_at ? duration(i.started_at, i.ended_at, now) : "";
									const t = s.input + s.output + s.cacheRead + s.cacheWrite;
									return (
										<li key={s.intent_id ?? s.actor} class={`use__cols use__row${session ? " use__row--planner" : ""}${s.live ? " use__row--live" : ""}`}>
											<span class="use__who">
												{s.live && <Spinner title="Running: counted after each reply" />}
												<b>{s.actor === "planner" ? "Planner" : s.actor === "front" ? "Front session" : `Worker #${s.intent_id}`}</b>
												<span>{session ? plural(s.turns, "reply", "replies") : (s.title ?? "")}</span>
											</span>
											<span class="use__bar" aria-hidden="true">
												<i style={{ width: `${Math.max(s.cost ? 2 : 0, (s.cost / max) * 100)}%` }} />
											</span>
											<span class="num">{time}</span>
											<span class="num">{t ? tokens(t) : s.live ? "waiting" : "0"}</span>
											{/* Keyed by the value: a live row's cost lights up each time it grows. */}
											<span key={s.live ? s.cost.toFixed(4) : "c"} class={`use__cost num${s.live ? " use__cost--tick" : ""}`}>
												{dollars(s.cost)}
											</span>
										</li>
									);
								})}
							</ul>
						</div>
					)}
				</>
			)}
		</article>
	);
});

/** The size of the tokens' drawing, in the units of its paths; the page stretches it to the card's width. */
const CURVE_W = 200;
const CURVE_H = 96;

type Line = Array<readonly [number, number]>;

/** How long a changed curve takes to settle into its new line. */
const EASE_MS = 700;

/**
 * The lines as drawn: when they change (a new reading, the run's time growing), each is eased from
 * where it was to where it goes, read at the new points (curve.ts between), so the curve moves rather
 * than jumps. Under reduced motion, it goes there at once.
 */
function useEased(lines: Line[]): Line[] {
	const [shown, setShown] = useState(lines);
	const drawn = useRef(lines);
	const sig = lines.map((l) => l.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ")).join("|");
	useEffect(() => {
		const from = drawn.current;
		if (reduced() || from.length !== lines.length) {
			drawn.current = lines;
			setShown(lines);
			return;
		}
		const t0 = performance.now();
		let raf = 0;
		const frame = (now: number) => {
			const t = Math.min(1, (now - t0) / EASE_MS);
			const e = 1 - (1 - t) ** 3;
			const next = lines.map((l, k) => between(from[k]!, l, e));
			drawn.current = next;
			setShown(next);
			if (t < 1) raf = requestAnimationFrame(frame);
		};
		raf = requestAnimationFrame(frame);
		return () => cancelAnimationFrame(raf);
	}, [sig]);
	return shown;
}

/**
 * Two rates over the run (DESIGN.md §5.5): how fast, not how much of a whole, so it says as much after a
 * day as after an hour. The first lies below in the dimmer fill, the second on it. A change is eased in
 * (useEased), so a live curve moves smoothly.
 */
function Curve({ r, label }: { r: Rates; label: string }) {
	const sums = r.x.map((_x, k) => r.layers.reduce((n, l) => n + l[k]!, 0));
	const max = Math.max(...sums, 1e-9) * 1.05;
	const y = (v: number) => CURVE_H - (v / max) * (CURVE_H - 4);
	// The first and the last value reach the ends of the time they stand for.
	const line = (values: number[]): Line => {
		const points = values.map((v, k) => [r.x[k]! * CURVE_W, y(v)] as const);
		return [[Math.max(0, points[0]![0] - (points[1]![0] - points[0]![0]) / 2), points[0]![1]] as const, ...points, [CURVE_W, points.at(-1)![1]] as const];
	};
	const d = (points: ReadonlyArray<readonly [number, number]>) => `M${points[0]![0].toFixed(2)},${points[0]![1].toFixed(2)}${smoothSegments(points)}`;
	const [lower, upper] = useEased([line(r.layers[0]!), line(sums)]) as [Line, Line];
	const back = [...lower].reverse();
	return (
		<div class="curve" role="img" aria-label={label}>
			<svg viewBox={`0 0 ${CURVE_W} ${CURVE_H}`} preserveAspectRatio="none" aria-hidden="true">
				<path class="curve__b" d={`${d(lower)}L${CURVE_W},${CURVE_H}L${lower[0]![0].toFixed(2)},${CURVE_H}Z`} />
				<path class="curve__a" d={`${d(upper)}L${back[0]![0].toFixed(2)},${back[0]![1].toFixed(2)}${smoothSegments(back)}Z`} />
			</svg>
		</div>
	);
}

/** Tokens read new and written a minute, over the run; undefined while there is too little to draw. */
function tokenRates(o: Overview, total: number, bins?: number): Rates | undefined {
	const { at } = span(o, Date.now());
	const readings = (pick: (s: NonNullable<Overview["usage"]["samples"]>[number]) => number): Reading[] => (o.usage.samples ?? []).map((s) => ({ t: at(Date.parse(s.at)), v: pick(s) }));
	return rates([readings((s) => s.read), readings((s) => s.written)], 0, total, bins);
}

/** The two rates over the run, which scrolls like the cost above it when it is long. */
function TokensChart({ o, total }: { o: Overview; total: number }) {
	const scroll = useRunScroll(total);
	// A wider drawing shows more of the detail there is.
	const r = tokenRates(o, total, Math.max(48, Math.round(scroll.width / 12)))!;
	const sums = r.x.map((_x, k) => r.layers[0]![k]! + r.layers[1]![k]!);
	const max = Math.max(...sums, 1e-9);
	const points = sums.map((v, k) => [r.x[k]! * 100, STRIP_H - 1 - (v / max) * (STRIP_H - 4)] as const);
	const line = `M0,${points[0]![1].toFixed(1)}L${points[0]![0].toFixed(2)},${points[0]![1].toFixed(1)}${smoothSegments(points)}L100,${points.at(-1)![1].toFixed(1)}`;
	return (
		<div class="use__chart">
			<div class="wave__box" ref={scroll.box}>
				<RunPane by={scroll} label="Tokens written and read new per minute, over the run">
					<Curve r={r} label="Tokens written and read new per minute, over the run" />
					<RunAxis by={scroll} from={0} to={total} />
				</RunPane>
			</div>
			<WholeRun by={scroll} from={0} to={total} line={line} />
		</div>
	);
}

/**
 * The tokens of the run (DESIGN.md §5.5): the total, and how fast the models wrote and read. What came
 * from the cache is nearly all of it on any run, so it is a rate in words; the rest is drawn.
 */
const TokensCard = memo(function TokensCard({ o }: { o: Overview }) {
	const u = o.usage;
	const live = LIVE.has(o.run.status);
	const now = useTick(live);
	const { to: total } = span(o, now);
	const sum = u.total.input + u.total.output + u.total.cacheRead + u.total.cacheWrite;
	const grown = useGrowth(sum);
	if (!sum) return null;
	const readNew = u.total.input + u.total.cacheWrite;
	const readAll = readNew + u.total.cacheRead;
	const hasCurve = !!tokenRates(o, total);
	return (
		<Card title="Tokens" note={readAll > 0 ? `${Math.round((u.total.cacheRead / readAll) * 100)}% read from cache` : undefined} span={12}>
			<div class="use__main">
				<div class="use__v">
					{tokens(sum)}
					{grown.delta > 0 && (
						<span key={grown.key} class="use__grow num" aria-hidden="true">
							+{tokens(grown.delta)}
						</span>
					)}
				</div>
				<div class="use__key">
					<span>
						<i class="use__part--a" aria-hidden="true" />
						Written <b class="num">{tokens(u.total.output)}</b>
					</span>
					<span>
						<i class="use__part--b" aria-hidden="true" />
						Read new <b class="num">{tokens(readNew)}</b>
					</span>
					{hasCurve && <span class="use__per">per minute</span>}
				</div>
				{hasCurve && <TokensChart o={o} total={total} />}
			</div>
		</Card>
	);
});

// ── needs your attention ─────────────────────────────────────────────────

/** Items the attention list and the most severe list show before they scroll. */
const ATTENTION_ROWS = 3;

/**
 * A list as tall as its first `rows` rows (rows wrap, so they are measured), which then scrolls.
 * `key` changes when the rows do.
 */
function useRowsHeight(rows: number, count: number, key: string) {
	const list = useRef<HTMLUListElement>(null);
	const [height, setHeight] = useState<number | undefined>();
	useEffect(() => {
		const el = list.current;
		if (!el || count <= rows) return setHeight(undefined);
		const measure = () => {
			const cut = el.children[rows] as HTMLElement | undefined;
			const first = el.firstElementChild as HTMLElement | null;
			if (cut && first) setHeight(cut.offsetTop - first.offsetTop);
		};
		measure();
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, [count, key]);
	return { list, height };
}

type Attention = Overview["attention"][number];

function AttentionRow({ a, onWorker }: { a: Attention; onWorker: (id: number) => void }) {
	const body = (
		<>
			<span class={`attn__mark attn__mark--${a.tone}`} aria-hidden="true" />
			<span class="attn__text">{a.text}</span>
			<span class="attn__kind">{a.kind}</span>
		</>
	);
	return a.finding ? (
		<a class="attn__row" href={href({ view: "findings", id: a.finding })} onClick={onLink}>
			{body}
		</a>
	) : a.intent ? (
		<button type="button" class="attn__row" onClick={() => onWorker(a.intent!)}>
			{body}
		</button>
	) : a.kind === "Rules" ? (
		<a class="attn__row" href={href({ view: "constraints" })} onClick={onLink}>
			{body}
		</a>
	) : (
		<div class="attn__row">{body}</div>
	);
}

/**
 * What needs the reviewer, as one line above the cards (DESIGN.md §5.5): the most serious item (an
 * unconfirmed critical or high finding before the rest, then the newest), and how many more there are.
 * The rest open below it. Nothing is shown when nothing needs a look.
 */
const AttentionBanner = memo(function AttentionBanner({ o, onWorker }: { o: Overview; onWorker: (id: number) => void }) {
	const [open, setOpen] = useState(false);
	const lead = o.attention.find((a) => a.tone === "red") ?? o.attention[0];
	if (!lead) return null;
	const rest = o.attention.filter((a) => a !== lead);
	return (
		<section class="card card--12 attnb" aria-label="Needs your attention">
			<div class="attnb__lead">
				<AttentionRow a={lead} onWorker={onWorker} />
				{rest.length > 0 && (
					<button type="button" class="req__btn attnb__more" aria-expanded={open} aria-controls="attention-rest" onClick={() => setOpen(!open)}>
						<span class="num">{rest.length}</span> more
						<svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
							<path d="M4.5 6.5 8 10l3.5-3.5" />
						</svg>
					</button>
				)}
			</div>
			{open && rest.length > 0 && (
				<ul class="attn attnb__rest" id="attention-rest" tabIndex={0} aria-label={`${rest.length} more, newest first`}>
					{rest.map((a, i) => (
						<li key={i}>
							<AttentionRow a={a} onWorker={onWorker} />
						</li>
					))}
				</ul>
			)}
		</section>
	);
});

// ── weakness types: where the findings of each severity fall, by family and type ──

const SEVERITY_NODES: SankeyNode[] = SEVERITIES.map((s) => ({ key: s, name: SEVERITY_NAME[s], ink: `sevink--${s}`, href: findingsHref({ sev: s }) }));

/** Below this width the diagram leaves out the types: three columns would leave no room for ribbons. */
const TYPES_FROM = 540;

/**
 * Severity, then family of weakness, then type (DESIGN.md §5.5): which kinds the serious findings fall
 * under. A type opens the Findings view searched for it; its CWEs are in its title.
 */
const WeaknessCard = memo(function WeaknessCard({ o }: { o: Overview }) {
	const box = useRef<HTMLDivElement>(null);
	const [wide, setWide] = useState(true);
	useLayoutEffect(() => {
		const el = box.current;
		if (!el) return;
		const measure = () => setWide(el.clientWidth >= TYPES_FROM);
		measure();
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, []);
	const family = (g: Overview["weakness"][number]): FindingFamily => ((FINDING_FAMILIES as readonly string[]).includes(g.family) ? (g.family as FindingFamily) : "other");
	const families: SankeyNode[] = FINDING_FAMILIES.map((f) => ({
		key: f,
		name: categoryName(f),
		title: o.weakness
			.filter((g) => family(g) === f)
			.map((g) => `${categoryName(g.category)} ${g.count}`)
			.join(", "),
	}));
	const types: SankeyNode[] = o.weakness.map((g) => ({
		key: g.category,
		name: categoryName(g.category),
		href: findingsHref({ q: g.category }),
		title: g.cwes.map((c) => `${c.cwe ?? "no CWE"}${c.name && c.cwe ? ` ${c.name}` : ""}: ${c.severities.length}`).join("\n"),
	}));
	const paths: SankeyPath[] = o.weakness.flatMap((g) =>
		SEVERITIES.map((s) => ({ keys: [s, family(g), g.category], n: g.cwes.reduce((n, c) => n + c.severities.filter((x) => x === s).length, 0) })),
	);
	const used = new Set(o.weakness.map(family)).size;
	return (
		<Card
			title="Weakness types"
			note={o.weakness.length ? `${plural(used, "family", "families")} · ${plural(o.weakness.length, "type")}` : undefined}
			span={12}
		>
			<div class="card__body">
				<div ref={box}>
					<Sankey
						scope={o.run.id}
						columns={wide ? [SEVERITY_NODES, families, types] : [SEVERITY_NODES, families]}
						paths={wide ? paths : paths.map((p) => ({ keys: p.keys.slice(0, 2), n: p.n }))}
						label={`Findings by severity, by family of weakness${wide ? ", and by type" : ""}`}
					/>
				</div>
				{!o.weakness.length && <p class="card__empty--plain">No findings yet.</p>}
			</div>
		</Card>
	);
});

// ── goals ────────────────────────────────────────────────────────────────

const GoalsCard = memo(function GoalsCard({ o }: { o: Overview }) {
	const met = o.goals.filter((g) => g.state === "met").length;
	return (
		<Card title="Goals" note={`${met} of ${o.goals.length} met`} span={12}>
			<div class="card__body goals">
				<div class="goals__seg" aria-hidden="true">
					{o.goals.map((g, i) => (
						<i key={g.id} class={`goals__part goals__part--${g.state}`} style={{ "--i": String(i) }} />
					))}
				</div>
				<ul class="goals__list">
					{o.goals.map((g) => (
						<li key={g.id} class={`goal goal--${g.state}`}>
							<span class="goal__mark" aria-hidden="true" />
							<span class="goal__text">{g.title.replace(/^G\d+:\s*/, "")}</span>
							{g.completion === "exhaustive" && (
								<span class="goal__kind" data-tip={COMPLETION.exhaustive.tip} tabIndex={0}>
									{COMPLETION.exhaustive.label}
								</span>
							)}
						</li>
					))}
				</ul>
			</div>
		</Card>
	);
});

// ── work: one bar per intent on the run's time, its findings at the end ──

/**
 * The timeline runs on working time: pauses and the time before a continuation are left out
 * (docs/DESIGN.md §31, §32), so a run continued days later does not squeeze its bars into a point.
 * `at` turns a clock time into working milliseconds since the run started.
 */
function span(o: Overview, now: number): { from: number; to: number; at: (t: number) => number } {
	const start = Date.parse(o.run.created_at);
	const gaps = (o.run.gaps ?? []).map(([a, b]) => [Date.parse(a), Date.parse(b)] as const);
	const at = (t: number) => gaps.reduce((w, [a, b]) => (t > a ? w - (Math.min(t, b) - a) : w), t - start);
	const end = o.run.ended_at ?? o.run.paused_at;
	return { from: 0, to: Math.max(60_000, at(end ? Date.parse(end) : now)), at };
}

/** Rows the timeline shows before it scrolls. */
const TIMELINE_ROWS = 10;

function barClass(i: IntentBrief): string {
	if (i.state === "running") return i.attention ? "tl__bar--stuck" : "tl__bar--running";
	if (i.state === "failed") return "tl__bar--failed";
	if (i.state === "blocked" || i.state === "exhausted") return "tl__bar--blocked";
	if (i.state === "paused") return "tl__bar--paused";
	return "tl__bar--ended";
}

/** How far the hover card sits from the pointer, and from the edges of the window. */
const TIP_GAP = 12;

type Point = { x: number; y: number };

/**
 * What a row of the timeline is, at a readable size: the card follows the pointer, to its lower right,
 * and turns to the other side at the edges of the window. It is put in the body, so no card clips it.
 * The pointer's position is read from `point` and the card is moved in place (`place`), so following
 * the pointer renders nothing again.
 */
function IntentTip({ i, now, point, place }: { i: IntentBrief; now: number; point: { current: Point }; place: { current: (() => void) | undefined } }) {
	const el = useRef<HTMLDivElement>(null);
	// The summary is a preview here: four lines. When it is cut, the card says where the rest is (the
	// worker's channel in Activity, which a click on the row opens).
	const summary = useRef<HTMLParagraphElement>(null);
	const [cut, setCut] = useState(false);
	useLayoutEffect(() => {
		const p = summary.current;
		setCut(!!p && p.scrollHeight > p.clientHeight + 1);
	}, [i.id, i.summary]);
	const position = () => {
		const tip = el.current;
		if (!tip) return;
		const { x: px, y: py } = point.current;
		const { offsetWidth: w, offsetHeight: h } = tip;
		const right = px + TIP_GAP + w <= innerWidth - TIP_GAP;
		const below = py + TIP_GAP + h <= innerHeight - TIP_GAP;
		const x = right ? px + TIP_GAP : Math.max(TIP_GAP, px - TIP_GAP - w);
		const y = below ? py + TIP_GAP : Math.max(TIP_GAP, py - TIP_GAP - h);
		tip.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
	};
	place.current = position;
	useLayoutEffect(position);
	useEffect(
		() => () => {
			place.current = undefined;
		},
		[],
	);
	const method = i.method ? (METHOD_NAME[i.method] ?? i.method.replace(/_/g, " ")) : null;
	return createPortal(
		<div class="tip" ref={el} role="tooltip" id="tl-tip">
			<p class="tip__title">
				<span class="tip__id num">#{i.id}</span>
				{i.title}
			</p>
			<p class="tip__meta">
				<StatusTag kind="intent" status={i.state} label={i.attention && i.state === "running" ? "running, needs a look" : i.state} />
				{i.started_at && <span class="num">{duration(i.started_at, i.ended_at, now)}</span>}
				{method && <span>{method}</span>}
				{(i.target_use === "exclusive" || i.target_use === "shared") && <span class={`tuse tuse--${i.target_use}`}>{TARGET_USE_LABEL[i.target_use]}</span>}
			</p>
			{i.state === "queued" && i.waits_for && (
				<p class="tip__meta">
					<span>{sentence(waitsForWords(i.waits_for))} to end before it uses the target</span>
				</p>
			)}
			{i.findings && (
				<p class="tip__meta">
					<span class={`sq sevfill--${i.findings.worst}`} aria-hidden="true" />
					<span>
						<b class="num">{i.findings.count}</b> {i.findings.count === 1 ? "finding" : "findings"}, worst {SEVERITY_NAME[i.findings.worst]}
					</span>
				</p>
			)}
			{i.summary && (
				<p class={`tip__summary${cut ? " tip__summary--cut" : ""}`} ref={summary}>
					<Inline text={i.summary} />
				</p>
			)}
			{i.summary && cut && <p class="tip__more">Click to read the full result</p>}
		</div>,
		document.body,
	);
}

/** A phrase of a meta row as the sentence of a line of its own. */
const sentence = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** What a timeline row does with the pointer and the keyboard; one object for every row, made once. */
interface RowActions {
	pick: (id: number) => void;
	enter: (id: number) => void;
	move: (id: number, p: Point) => void;
	focus: (id: number, p: Point) => void;
	blur: () => void;
}

/** One row of the timeline. Rendered again only when what it shows changes. */
const TimelineRow = memo(function TimelineRow(props: {
	i: IntentBrief;
	n: number;
	left: string;
	right: string;
	/** The bar started before the time the axis shows. */
	cut: boolean;
	/** The card has a column for the use of the target (some intent of the run shares it or has it to itself). */
	useCol: boolean;
	on: boolean;
	linked: boolean;
	described: boolean;
	act: RowActions;
}) {
	const { i, n, left, right, cut, useCol, on, linked, described, act } = props;
	// Most intents do not touch the target: only the ones that do are marked (DESIGN.md §6.10).
	const use = i.target_use === "exclusive" || i.target_use === "shared" ? i.target_use : undefined;
	return (
		<button
			type="button"
			role="listitem"
			class={`tl${on ? " tl--on" : ""}${linked ? " tl--linked" : ""}`}
			onClick={() => act.pick(i.id)}
			onMouseEnter={() => act.enter(i.id)}
			onMouseMove={(e) => act.move(i.id, { x: e.clientX, y: e.clientY })}
			onFocus={(e) => {
				// From the keyboard there is no pointer: the card goes under the row's label.
				if (!e.currentTarget.matches(":focus-visible")) return;
				const r = e.currentTarget.getBoundingClientRect();
				act.focus(i.id, { x: r.left, y: r.bottom - TIP_GAP / 2 });
			}}
			onBlur={act.blur}
			aria-describedby={described ? "tl-tip" : undefined}
			aria-label={`#${i.id} ${i.title}: ${i.state}${use ? `, ${TARGET_USE_LABEL[use]}` : ""}. Show its activity.`}
		>
			<span class="tl__label">
				<span class="tl__id num">#{i.id}</span>
				{i.title}
			</span>
			{useCol && (use ? <span class={`tuse tuse--${use}`}>{TARGET_USE_LABEL[use]}</span> : <span />)}
			<span class="tl__track">
				<span class={`tl__bar ${barClass(i)}${cut ? " tl__bar--cut" : ""}`} style={{ left, width: `max(4px, calc(${right} - ${left}))`, "--i": String(n) }}>
					{i.state === "running" && <Spinner class="tl__spin" />}
				</span>
			</span>
			<span class="tl__result">
				{i.findings && (
					<>
						<span class={`sq sevfill--${i.findings.worst}`} aria-hidden="true" />
						<span class="num" aria-label={`${plural(i.findings.count, "finding")}, worst ${i.findings.worst}`}>
							{i.findings.count}
						</span>
					</>
				)}
			</span>
		</button>
	);
});

/** Ticks of the timeline: about one pixel of a running bar's growth on a wide card, at least a second apart. */
const tickMs = (spanMs: number) => Math.min(10_000, Math.max(1000, Math.round(spanMs / 800)));

/** The whole run under the axis: how many intents ran at once, and the time the rows above show. */
const WHOLE_H = 22;

const WorkCard = memo(function WorkCard(props: { o: Overview; channel: Channel; onPick: (id: number) => void; hover: Hover }) {
	const { o, channel, onPick, hover } = props;
	const live = LIVE.has(o.run.status);
	// The card keeps its own clock; on a long run the bars move less than a pixel a second, so it ticks less often.
	const now = useTick(live, tickMs(span(o, Date.now()).to));
	const { to: total, at } = span(o, now);
	const rows = useMemo(() => o.intents.filter((i) => i.started_at).sort((a, b) => Date.parse(a.started_at!) - Date.parse(b.started_at!)), [o.intents]);
	const done = o.intents.filter((i) => !["open", "queued", "running", "paused"].includes(i.state)).length;
	const linked = useStore(hover.linked);
	const nowAt = Math.min(at(now), total);
	const spans = rows.map((i) => ({ from: at(Date.parse(i.started_at!)), to: i.ended_at ? at(Date.parse(i.ended_at)) : nowAt }));
	// A long run keeps a fixed height and scrolls; it opens at the latest intents, where the live ones are.
	const scrolls = rows.length > TIMELINE_ROWS;
	const list = useRef<HTMLDivElement>(null);
	const opened = useRef(false);
	useEffect(() => {
		const el = list.current;
		if (!el || opened.current || !rows.length) return;
		opened.current = true;
		el.scrollTop = el.scrollHeight;
	}, [rows.length]);
	// The axis shows the time of the rows in view, so their bars keep a readable length however long the
	// run is; `top` is the first of them once the list was scrolled (before that: the latest rows).
	const [top, setTop] = useState<number>();
	const first = Math.max(0, Math.min(top ?? rows.length, rows.length - TIMELINE_ROWS));
	const win = windowOf(spans, first, TIMELINE_ROWS, total);
	const pct = (t: number) => `${Math.min(100, Math.max(0, ((t - win.from) / (win.to - win.from)) * 100)).toFixed(2)}%`;
	// The marks on the axis keep clear of each other however narrow the card is.
	const axis = useRef<HTMLSpanElement>(null);
	const [axisWidth, setAxisWidth] = useState(240);
	useLayoutEffect(() => {
		const el = axis.current;
		if (!el) return;
		const measure = () => el.clientWidth && setAxisWidth(el.clientWidth);
		measure();
		if (typeof ResizeObserver !== "function") return;
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, [!rows.length]);
	const useCol = useMemo(() => o.intents.some((i) => i.target_use === "exclusive" || i.target_use === "shared"), [o.intents]);
	// The row under the pointer (or the one the keyboard is on); where its card goes is kept apart.
	const [tip, setTip] = useState<number>();
	const tipRef = useRef<number>();
	tipRef.current = tip;
	const point = useRef<Point>({ x: 0, y: 0 });
	const place = useRef<() => void>();
	const pickRef = useRef(onPick);
	pickRef.current = onPick;
	const act = useMemo<RowActions>(
		() => ({
			pick: (id) => pickRef.current(id),
			enter: (id) => hover.ping.set(id),
			move: (id, p) => {
				point.current = p;
				if (tipRef.current !== id) setTip(id);
				else place.current?.();
			},
			focus: (id, p) => {
				point.current = p;
				setTip(id);
				place.current?.();
			},
			blur: () => setTip(undefined),
		}),
		[hover],
	);
	const tipped = tip !== undefined ? rows.find((i) => i.id === tip) : undefined;
	// While an exclusive intent is pointed at or selected, the time it had the target to itself is
	// marked across every row: nothing else that uses the target overlaps it.
	const held = [tip, typeof channel === "number" ? channel : undefined].map((id) => rows.findIndex((i) => i.id === id && i.target_use === "exclusive")).find((k) => k >= 0);
	const note = `${plural(o.intents.length, "intent")} · ${done} done${o.activity.recorded ? ` · ${plural(o.activity.commands, "command")}` : ""}`;
	const waiting = o.intents.length - rows.length;
	const forTarget = o.intents.filter((i) => i.state === "queued" && i.waits_for?.length).length;
	// The whole run: one smooth line of how many intents ran at once.
	const whole = useMemo(() => {
		if (!scrolls) return undefined;
		const counts = blur(concurrency(spans, total), 1.2);
		const max = Math.max(1, ...counts);
		const points = counts.map((v, k) => [(k / (counts.length - 1)) * 100, WHOLE_H - 1 - (v / max) * (WHOLE_H - 3)] as const);
		const line = `M${points[0]![0]},${points[0]![1].toFixed(2)}${smoothSegments(points)}`;
		return { line, area: `${line}L100,${WHOLE_H}L0,${WHOLE_H}Z` };
		// The rows' times change with every tick of a live run; the drawing follows the clock, not each render.
	}, [scrolls, rows, total]);
	const seek = (clientX: number, el: HTMLElement) => {
		const r = el.getBoundingClientRect();
		const t = Math.min(1, Math.max(0, (clientX - r.left) / r.width)) * total;
		if (list.current) list.current.scrollTop = rowAt(spans, t, TIMELINE_ROWS) * ROW_PX;
	};
	const step = (e: KeyboardEvent) => {
		const el = list.current;
		if (!el) return;
		const by = { ArrowLeft: -1, ArrowUp: -1, ArrowRight: 1, ArrowDown: 1, PageUp: -TIMELINE_ROWS, PageDown: TIMELINE_ROWS, Home: -rows.length, End: rows.length }[e.key];
		if (by === undefined) return;
		e.preventDefault();
		el.scrollTop += by * ROW_PX;
	};
	const a = (win.from / total) * 100;
	const b = (win.to / total) * 100;
	return (
		<Card title="Work" note={note} span={12}>
			<div class="card__body">
				{!rows.length ? (
					<p class="card__empty--plain">No intent has started yet.</p>
				) : (
					<div
						class={`timeline${useCol ? " timeline--use" : ""}`}
						onMouseLeave={() => {
							hover.ping.set(undefined);
							setTip(undefined);
						}}
					>
						<div
							class={`timeline__rows${scrolls ? " timeline__rows--scroll" : ""}`}
							role="list"
							ref={list}
							tabIndex={scrolls ? 0 : undefined}
							aria-label="Intents over time"
							onScroll={(e) => {
								const i = Math.round(e.currentTarget.scrollTop / ROW_PX);
								setTop((cur) => (cur === i ? cur : i));
							}}
						>
							{held !== undefined && (
								<span class="tl tl--band" style={{ height: `${rows.length * ROW_PX - 2}px` }} aria-hidden="true">
									<span />
									{useCol && <span />}
									<span class="tl__track">
										<span class="tl__band" style={{ left: pct(spans[held]!.from), width: `calc(${pct(spans[held]!.to)} - ${pct(spans[held]!.from)})` }} />
									</span>
								</span>
							)}
							{rows.map((i, n) => (
								<TimelineRow
									key={i.id}
									i={i}
									n={n}
									left={pct(spans[n]!.from)}
									right={pct(spans[n]!.to)}
									cut={spans[n]!.from < win.from && spans[n]!.to > win.from}
									useCol={useCol}
									on={channel === i.id}
									linked={linked.includes(i.id)}
									described={tip === i.id}
									act={act}
								/>
							))}
						</div>
						<div class="tl tl--axis" aria-hidden="true">
							<span />
							{useCol && <span />}
							<span class="tl__track" ref={axis}>
								{ticks(win.from, win.to, axisWidth).map((t) => (
									<span key={t.at} class="tl__tick" style={{ left: pct(t.at), transform: t.at === win.from ? "none" : "translateX(-50%)" }}>
										{t.label}
									</span>
								))}
							</span>
							<span />
						</div>
						{whole && (
							<div class="tl tl--axis tl--whole">
								<span class="tl__label tl__whole-label">Whole run · {tickLabel(total)}</span>
								{useCol && <span />}
								<span
									class="tl__track tl__whole"
									role="slider"
									tabIndex={0}
									aria-label="The part of the run the rows above show"
									aria-valuemin={0}
									aria-valuemax={rows.length - TIMELINE_ROWS}
									aria-valuenow={first}
									aria-valuetext={`${tickLabel(win.from)} to ${tickLabel(win.to)} of ${tickLabel(total)}`}
									onPointerDown={(e) => {
										e.currentTarget.setPointerCapture(e.pointerId);
										seek(e.clientX, e.currentTarget);
									}}
									onPointerMove={(e) => {
										if (e.buttons & 1) seek(e.clientX, e.currentTarget);
									}}
									onKeyDown={step}
								>
									<span class="tl__brush" style={{ left: `${a.toFixed(2)}%`, width: `${(b - a).toFixed(2)}%` }} />
									<svg viewBox={`0 0 100 ${WHOLE_H}`} preserveAspectRatio="none" aria-hidden="true">
										<path class="tl__whole-all" d={whole.area} />
									</svg>
									{/* The same drawing, lit where the rows above are. */}
									<svg viewBox={`0 0 100 ${WHOLE_H}`} preserveAspectRatio="none" aria-hidden="true" style={{ clipPath: `inset(-4px ${(100 - b).toFixed(2)}% -4px ${a.toFixed(2)}%)` }}>
										<path class="tl__whole-in" d={whole.area} />
										<path class="tl__whole-line" d={whole.line} vector-effect="non-scaling-stroke" />
									</svg>
								</span>
								<span />
							</div>
						)}
					</div>
				)}
				{tipped && <IntentTip i={tipped} now={now} point={point} place={place} />}
				{waiting > 0 && (
					<p class="small muted">
						{plural(waiting, "intent")} not started yet
						{forTarget > 0 && (forTarget === waiting ? (waiting === 1 ? ": it waits for the target" : ": they wait for the target") : `, ${forTarget} of them ${forTarget === 1 ? "waits" : "wait"} for the target`)}.
					</p>
				)}
			</div>
		</Card>
	);
});

// ── the view ─────────────────────────────────────────────────────────────

/** The statement, the run's state, and the request. The time in a finished run's statement does not move. */
const OverviewHead = memo(function OverviewHead({ o }: { o: Overview }) {
	return (
		<div class="ovhead">
			<Statement parts={statement(o, Date.now())} />
			<RunLine o={o} />
			<Request text={o.run.request} />
			{o.run.continuations?.map((c, n) => (
				<Request
					key={c.at}
					id={`run-continued-${n}`}
					label="Continued"
					text={c.message || "Continued without a message"}
					note={`${localTime(c.at)} · was ${c.previous_status}${c.confirmed ? (c.goal_ids.length ? ` · ${plural(c.goal_ids.length, "goal")} added` : "") : " · waiting for your approval"}`}
				/>
			))}
		</div>
	);
});

const NO_INTENTS: IntentBrief[] = [];

/**
 * The Overview. It renders again only when its data or its own choices change: every card is memo'd and
 * keeps its own clock, the answer's unchanged parts keep their identity (client.ts share), and what the
 * pointer is over goes through `hover`, which only the timeline and the components read.
 */
export function OverviewView({ runId }: { runId: number }) {
	const res = useResource<Overview>(`/api/runs/${runId}/overview`);
	const [channel, setChannel] = useState<Channel>("all");
	const [tab, setTab] = useState<"summary" | "activity">("summary");
	const hover = useMemo<Hover>(() => ({ ping: new Store<number | undefined>(undefined), linked: new Store<readonly number[]>(NO_IDS) }), []);
	const o = res.data;
	const live = !!o && LIVE.has(o.run.status);
	useEffect(() => setChannel("all"), [runId]);
	const pick = useCallback((c: Channel) => {
		setChannel(c);
		setTab("activity");
	}, []);
	return (
		<div class={`overview overview--${tab}`}>
			<div class="overview__tabs" role="tablist" aria-label="Overview">
				<button type="button" role="tab" class="chip" aria-selected={tab === "summary"} aria-pressed={tab === "summary"} onClick={() => setTab("summary")}>
					Summary
				</button>
				<button type="button" role="tab" class="chip" aria-selected={tab === "activity"} aria-pressed={tab === "activity"} onClick={() => setTab("activity")}>
					Activity
				</button>
			</div>
			<div class="overview__summary">
				{res.error && !o && <Callout tone="error">The run could not be read: {res.error.message}.</Callout>}
				{o && (
					<>
						<OverviewHead o={o} />
						<div class="dash">
							<AttentionBanner o={o} onWorker={pick} />
							<FindingsCard o={o} />
							<UsageCard o={o} />
							<TokensCard o={o} />
							<WeaknessCard o={o} />
							<GoalsCard o={o} />
							<WorkCard o={o} channel={channel} onPick={pick} hover={hover} />
							<ComponentTree o={o} hover={hover} onWorker={pick} />
						</div>
					</>
				)}
			</div>
			<ActivityPane runId={runId} live={live} intents={o?.intents ?? NO_INTENTS} channel={channel} onChannel={setChannel} />
		</div>
	);
}
