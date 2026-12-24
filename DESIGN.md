# Pi Security design

How pi-security looks, moves, and speaks: the web UI, the windows it draws in pi (the control panel,
the question dialog, the footer), and the words in both. The tokens live in `web/styles/tokens.css`
and `src/ui/style.ts`; this document says what they are for and how to choose among them.

Reference: the Claude Platform docs (https://platform.claude.com/docs/en/home). Pi Security takes
its calm surfaces, neutral navigation, plain dialogs, and generous type from those pages, on a dark
ground of its own. Where this document and the reference disagree, this document wins.

Section numbers are stable: code comments cite them as `DESIGN.md §n`.

## 1. Principles

### 1.1 The rules every screen follows

1. **The record speaks.** Every view is a view over the review record. The UI states what the record
   holds and never a conclusion the record does not show. Record text comes from models and from
   targets: it is put in the page as text, never as HTML.
2. **Color is meaning.** Hue is spent only on what needs attention or tells an outcome: severity,
   verification, live state, enforcement, failure. Everything else is neutral and ranked by
   brightness, weight, and fill. A new element gets no hue unless it carries one of these meanings.
3. **Quiet by default.** One light neutral accent, three text brightnesses, tints instead of lines.
   Emphasis is rationed: in a list of equals, at most one thing stands out, and only because it differs.
4. **Words before symbols.** States are said in words. Icons are for actions only. Labels are words
   in the UI face; only code is in the monospace face.
5. **One meaning, one form.** A state looks the same wherever it appears: in every view of the web
   UI, and in pi's windows as far as a terminal allows (the braille spinner, the paused bars, the
   same labels).
6. **Change is shown, then settles.** What arrives while the page is open is marked once and then
   becomes ordinary. Motion explains a change; it never decorates a still page.
7. **The user decides.** A question waits for the user in one window, with the decision in front of
   them and the buttons that answer it. Closing a window answers nothing.

### 1.2 The statement

Every view opens with one sentence of where things stand, set large (`--fs-statement`, display face).
It counts what matters and puts the phrase that needs attention on the tint of its meaning:

- red tint (`statement__hl--bad`): serious or refused, e.g. "**4 critical or high**";
- amber tint (`statement__hl--warn`): not established, e.g. "**2 of them not confirmed**".

The sentence is built from clauses (`StatementPart`); each clause keeps to one line when it fits, so
a long statement breaks between clauses. At most two phrases are tinted. With nothing to report, the
statement says so in plain words ("No findings yet", "Scoping the run, nothing is tested before you
approve"). The run's state goes on the line under the statement, not in it.

## 2. Color

### 2.1 Ground and text

| Token | Use |
|---|---|
| `--bg-sunken` | Below the page: navigation, code, rule and goal lists inside a window |
| `--bg-page` | The page |
| `--bg-surface` | Cards, panes, windows |
| `--bg-raised` | Secondary buttons, options, counters, chips |
| `--bg-hover`, `--bg-selected` | Pointer over, current item (a neutral fill, as in the reference) |
| `--text` | What is read first |
| `--muted` | Secondary text, criteria, metadata |
| `--dim` | Labels, numbering, what was not examined |
| `--line`, `--line-strong` | Dividers and quiet outlines |
| `--line-control` | Outlines of controls |
| `--focus` | Keyboard focus ring |

Brightness follows knowledge: in the components tree a component with findings is in `--text`, one
examined with nothing found in `--muted`, one not examined in `--dim`.

### 2.2 Palette

The page is darker than pi's export colors and a little more saturated, with their hues kept, so the web UI and pi read as one
product. Hues: `--red`, `--yellow`, `--green`, `--blue`, `--teal`, `--orange`. Each meaningful hue has
a dark tint for grounds: `--tint-red`, `--tint-amber`, `--tint-green`, `--tint-blue`, `--tint-teal`,
and the neutral `--tint-accent`. Text on a tint stays `--text`; the tint carries the meaning.

`--accent` is a light neutral, not a hue: it marks "in progress", where shape (the spinner) tells
progress apart from the gray of what is done.

### 2.3 What each hue means

| Meaning | Form |
|---|---|
| Critical | deep, calm red (`--sev-critical`): dark fill of it, bold; the color itself in charts |
| High | light red (`--sev-high`), softer than Critical: outline and text |
| Medium; likely; needs attention | yellow |
| Low | quiet blue (`--sev-low`) outline and text |
| Info | gray outline and text (`--sev-info`), as bright as Low |
| Confirmed; completed; goal met; sandbox enforced | green |
| Sandbox not enforced; error; refused | red |
| Auto mode answering for the user | blue tint |
| An intent has the shared target to itself; shares it | teal: `--tint-teal` fill; teal outline and text (§6.10) |
| In progress | `--accent` with the braille spinner |
| Paused | two bars in the text color; no hue |
| Stopped, abandoned, dismissed | muted; abandoned goals are hatched, not colored |

A severity has one color everywhere, from its token: a chart and a badge never show it differently. The
reds are no more saturated than the other hues need; Critical and High differ by brightness.

Everything not in this table is neutral. Examples of neutral status words: the goal completion badges
(a word outlined in its own color, in the shape of the target use badge: "Exhaustive" in `--muted`,
"Standard" a step quieter in `--dim`; the Goals card marks only Exhaustive), the "New" pill of an unread finding, "Answered
automatically", the kind of a component.

**Code.** Syntax colors stay quiet so code never reads as a status: keys in the body color, strings a
muted teal, numbers and literals a muted orange, punctuation dim, commands in the accent. Red, yellow,
and green are never used in code.

**Charts.** Color belongs to the first dimension only (severity). Later columns, bars, and ribbons are
gray, and pointing at a node lights the paths through it. Work bars are neutral; only live or failed
work has color. Curves and the strip of the whole run are neutral too. The one tint in the Work card is
teal, for the time an exclusive intent had the target to itself, shown while that intent is pointed at.

**Navigation state blocks.** At the foot of the navigation, blocks sit on the tint of what they say:
green when the sandbox enforces the rules, red when it does not, blue while auto mode answers. No
outlines: the tints set them apart.

## 3. Type

### 3.1 Faces

| Face | Token | Use |
|---|---|---|
| Schibsted Grotesk | `--font-display` | Statements, titles, card titles |
| Instrument Sans | `--font-sans` | All UI text and labels, CWE numbers |
| Roboto Mono | `--font-mono` | Code, commands, paths, URLs, output |
| Departure Mono | `--font-pixel` | Names shown as names: the logo word, the work directory, tool names |

Pretendard follows every face for Korean. Fonts are bundled (`web/assets/fonts`, OFL), never loaded
from a network. Labels are words in the UI face; only what can be typed or run is monospace. Numbers
that change or line up use tabular figures (`.num`).

Korean text breaks between words (`word-break: keep-all`); `overflow-wrap: anywhere` still breaks a
word too long for its line. Paths and URLs break anywhere.

### 3.2 Scale

Text sizes rise one step above a dense app UI; what carries the point of a part (statements, titles,
figures) rises more, so it stands out at a glance.

| Role | Size / line |
|---|---|
| Statement | 34 / 43, weight 760 |
| Title | 27 / 35, weight 700 |
| Section | 20 / 28, weight 650 |
| Card title | 17 / 24 |
| Body (record text) | 17 / 27, at most 68ch wide |
| UI | 16 / 24 |
| Small (metadata, criteria, hints) | 14 / 21 |
| Label (badges, legends) | 13 |
| Code | 14.5 / 23 |

A title's weight follows its size; there is not one bold for all.

## 4. Space, shape, motion

### 4.1 Space

A 4 px base: 4, 8, 12, 16, 24, 32, 40, 56 (`--space-1` to `--space-8`). The page edge is 32 px, 16 px
below 760 px wide (`--edge`).

### 4.2 Radius

4 (badges, inline code), 6 (small buttons), 8 (buttons, inputs, code, lists), 12 (cards, callouts),
16 (windows). Pills are fully round.

### 4.3 Lines and depth

Separate with ground first (sunken, surface, raised), lines second. A list inside a window sits on
`--bg-sunken` with `--line` between its rows. Shadow (`--shadow-float`) is only for what floats: the
question window, hints, dropdown lists, the hover card.

### 4.4 Motion

Durations: 0.12 s for hover and state (`--fast`), 0.2 s for panes and windows (`--pane`), one easing
(`--ease`). Windows fade in and rise 8 px. Under `prefers-reduced-motion` animations stop and only
color transitions remain. What says that
work is going on is the exception: the spinner and the three dots go on, slower and in place, since
standing still they would say that the work has stopped.

### 4.5 What changed while the page was open

- A row that arrives opens into place, then its "changed" tint fades.
- A count that goes up is lit for a moment; a live cost shows "+$0.02" briefly.
- A donut arc that gains a finding sends out one ring of its color.
- Ribbons whose count grew are crossed by one light, left to right.
Each happens once per change. Nothing loops except the spinner.

## 5. Views

### 5.1 Frame

Navigation on the left (`--nav-width` 248 px, on `--bg-sunken`): the logo, the views with their
counts, and at the foot the run's models and the state blocks. A model is named without its effort
suffix; the thinking effort of its replies is a word on its right (`high`, `medium`), muted and in the
UI face, and absent when it is not known. The same model at two efforts is two rows. The current view has a neutral fill.
The top bar (60 px) holds the work directory in the pixel face, the run picker, the run's time, and the
connection state. Notices (connection lost, model API failure) form a strip under the top bar that
stays while the page scrolls. Below 760 px the navigation folds behind a menu button.

### 5.2 Run picker and top bar

One run is shown at a time: the live run, else the latest. The picker lists every run of the
directory. Waiting questions are not announced: the question window opens by itself, and while it
is closed a button in the top bar and the tab's title say that some wait.

**Scheduled pause.** Beside the run's time, for a live run that is not paused, a small button says
when the run pauses by itself: "Pause later" (tertiary) without a schedule, "Pauses in 4h 30m"
(secondary) with one. It opens a card under it that floats like a dropdown's list (§4.3), not the
question window: nothing waits for the user here. The card's title is the question ("Pause the run
later?", "Change when the run pauses?"); a slider (§6.11) chooses from 15 minutes to 12 hours in steps
of 15 minutes, and above it the choice is said in words, how long from now and the time of day ("In
4h 30m", "at 18:42"). The buttons are the answer's verbs ("Schedule pause", "Change time", "Remove
schedule"), all on dark grounds: the card is a small control, and a filled button would outweigh it.
Esc or a click outside closes it and changes nothing. A schedule is not a state of §2.3, so all of it
is neutral, and it never carries the paused bars: those are for a run that is paused. The run line
under the statement says "pauses at 18:42", and after the pause "paused as scheduled at 18:42"; pi's
footer says the same words. Below 760 px the button is in the folded navigation, above the models,
and its card opens upward. A time beyond 12 hours is set in pi (`/security-review pause in 30h`).

### 5.3 Findings

The statement, a severity distribution drawn to scale whose legend is also the filter, the list, and
the opened finding beside it. Narrower windows open the finding over the list; narrow ones give it
the screen with a Back button. A finding not opened yet in this browser has a quiet "New" pill;
nothing about reading is written to the record.

### 5.4 Overview layout

The summary on the left; the Activity conversation on the right, from the top bar to the bottom of
the window.

### 5.5 Overview cards and Activity

Cards answer, in order: what was found and how bad, how well established, what needs a look, what
kinds of weakness, how much was covered, which goals are met, how the work went, and where in the
target. The components tree comes last and opens folded to its roots, each with the findings under
it: the reader unfolds the branch they want instead of reading every component. Component names are
in the UI face, not the monospace one: they are read as a list of names, not as code.

**Findings ring.** One arc per severity with round ends, on a track, shaded
along its length from a slightly lighter to a slightly deeper tone of its color; the legend keeps the square marks
used everywhere else. A severity with very few findings is drawn as a dot, a little larger than its
share; the legend has the exact count. Pointing at an arc or a legend row dims the other arcs and
puts that severity's count in the middle.

**Work.** One row per intent over working time. While every row fits, the axis is the whole run. Once
the list scrolls, the axis shows the time of the rows in view, in steps (5 m, 10 m, ... 1 h, ...), so
a bar keeps a readable length however long the run is; a bar that began before the axis fades in at
its edge. The marks on the axis are as many as fit without their labels touching, at most six steps.
Below the axis a strip shows the whole run as one smooth line of how many intents ran at
once, with the part in view lit; pointing or dragging in it, or the arrow keys on it, scrolls the
rows. A column between the title and the bar marks the intents that use the shared target (§6.10),
and is absent in a run where none does.

**Cost.** The card says one thing: whether the money still finds something. Under the total, one
sentence ("$0.75 since the last finding.", and "No earlier one took this much." only when that is
so) and one wave: what was spent since the last finding, over working time. It rises while nothing
is found and drops upright to nothing at every finding, since a finding is one moment: a saw of
straight lines with sharp points. The open stretch is lit, the earlier ones are gray: plain fills
without an outline, a little deeper toward the ground. Two to four round amounts and $0 stand at its
left, and the times under it are marked as on the Work card. While the run is live the wave slides
and grows without steps, and when a finding ends a stretch its light goes out. At each peak stands
the severity of what was found there, as a badge that opens the finding; its hover card names the
finding and what was spent since the one before. A badge always stands right over a real peak: every
tall one has its own unless it would lie on another, low ones only where no badge is near. The
findings around it are counted in it, so it has the word of the most severe and "+2" for the others,
which the hover card lists. Badges are all of one width. The wave itself has no color, since money
without a finding is not a fault: it may have shown that nothing is there. The exact amounts are
under the pointer. While the run is live the open stretch brightens softly toward now; there is no
mark for it. A run too long for the card scrolls sideways, opens at its end, and has the whole run
in a strip below, as in the Work card. Who spent it opens under "By worker". A run from before its
totals were kept has the total and a sentence only.

**Tokens.** A card of its own under the cost: the total, and the rate over working time as two
smooth fills, what was read new below and what was written on it. On any long run nearly all tokens
are cache reads, so their share is said in words at the top right. A long run scrolls as on the Cost
card.

Many thin bars side by side are not used anywhere: a quantity over time is one line.

"Needs your attention" is one line above the cards with the rest on demand. Lists show a fixed
number of rows, then scroll with faded edges. The user's request shows two lines and opens in place.

Activity is a conversation: the planner and each worker as speakers with block-icon avatars drawn on
the logo's grid (the planner an org chart, a worker a prompt), their messages, the commands they ran
(opened in place, output below), and the records they wrote. Time runs on working time: pauses and
the wait before a continuation are left out.

A worker's own channel closes with the result of its intent: how it ended, how long it took, its
method, and all of the summary the worker wrote, as record text on a raised ground. It follows the
worker's last turn outside its rail, as wide as the conversation: it is the intent's record, not
something the worker said. A message cut when it was recorded says so under it in `--dim`, so its
end is not read as the worker's. The Work card's
hover card is the preview of the same: four lines of the summary, its end fading when more follows,
and then a quiet line that says a click on the row opens the rest. The hover card follows the pointer
and cannot be scrolled, so it never holds the whole text. In the All channel an ended intent stays
one status line.

### 5.6 Constraints

Lists, not figures: what is enforced (three plain lines with a state dot), the rules in the order they
decide, written as sentences with their values in the code face, and every refused request, newest
first. A refusal opens on the right, as a finding does.

## 6. Components

### 6.1 Buttons

Primary (filled with `--text`), secondary (raised, outlined), tertiary (outlined, muted text).
Heights 38 and 28. In a row of answers the affirmative button is last; what cannot be undone or
lowers protection is red in its outline and word only (`btn--stop`), never filled red.

### 6.2 Status words and pills

- `.tag`: a state word led by a 6 px dot in its color; the spinner replaces the dot while in progress,
  two bars while paused.
- Pills: small, fully round, 13 px. Neutral only. Filled (`--tint-accent`, text color, weight 500) for
  the one that asks more of the reader; outlined (`--line-strong`, muted text) for the default. A pill
  that needs explaining carries a hint (`data-tip`) and is focusable.

### 6.3 Severity badge

Fixed width so a column of them lines up; the forms are in §2.3. Severity is always the word, never
the color alone.

### 6.4 Icons

For actions only (close, copy, open, menu), on a 16 px grid with a 1.5 px stroke. A state is never an
icon. An icon-only button has an `aria-label` and a hint.

### 6.5 Callouts and notices

A 3 px left rule in the hue and its tint as ground. What happened on the first line, what to do under
it, what a provider said quoted in the code face a step quieter.

### 6.6 Code blocks

On `--bg-sunken`. A fenced block's label is a quiet line above the code; Copy appears on hover and is
always visible without hover.

### 6.7 Hints

The page's own small card for every element with `data-tip`, on hover and keyboard focus; never the
browser's `title` tooltip. `data-tip-clip` shows the full text only while it is cut off.

### 6.8 Dropdowns, empty states, skeletons

Dropdowns behave like a native select from the keyboard. Empty states are a sentence in muted body
text, with an action when there is one. Skeletons are raised blocks without shimmer.

### 6.9 Spinner

"In progress" everywhere is the braille spinner (⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏), drawn as dots, 80 ms a frame, in the
color of the text around it. With a title it is announced to screen readers; without one it is
decoration.

### 6.10 Target use badge

How an intent uses a target that the workers share, as a word in the shape of the severity badge
(fixed width, so a column of them lines up) and with its ladder of forms: "Exclusive" on `--tint-teal`
in the text color, weight 600; "Shared" with a teal outline and teal text. An intent that does not
touch the target carries no badge and no word: most intents are like that, and a mark on every row
would say nothing. The words are the same in pi (`src/core/target-use.ts`). Teal means this and
nothing else.

### 6.11 Slider

A native range input, so the keyboard works as in every slider: arrows one step, Page Up and Page Down
a larger one, Home and End the ends. The chosen part of the track is in `--text`, the rest in
`--line-strong`, the thumb a `--text` circle; no hue. Its value is always said in words beside it and
in `aria-valuetext`; a scale of a few marks in `--dim` sits under the track.

## 7. The question window

Every request that waits for the user (rules of engagement, scope, the planner's questions, logins,
confirmations) uses one window, after the dialogs of the reference: who asks and for how long; a
title, phrased as the question; a paragraph; what is decided on; and the buttons. A click on a button
is the answer.

- Width 520 px, 680 px for rules. Only the body scrolls; its end fades while more follows, and the
  buttons always stay in view.
- What is decided on is shown as structure, not prose, when it has structure: rules as rule rows,
  goals as a numbered list with criteria and a completion badge, facts as a definition list.
- Answers that need a sentence each are stacked options with a description; the way out
  ("Something else…") is quiet.
- Rejecting asks for feedback in place, where the buttons were.
- The same question is open in pi. The first answer, from either place, is the answer; the window
  then says where it was answered. Auto mode's countdown is the one part of the meta line in the
  text color.
- Esc or the close button means "answer later": nothing is answered.

A background fetch slower than two seconds and a lost connection are said in the notice strip (§5.1),
not in the window.

## 8. Pi's windows

The control panel, the question dialog, and the footer follow the pi theme, so they change with it:

- Every color is a pi theme token. The frame and the emphasis (titles, selection, open tab) take the
  color pi gives its input box for the current thinking level.
- No window background; a frame in the border color. Badges are pastel text on a dark tint of the
  same hue, as in §2.3.
- Content is drawn in titled sections (`DetailLine`): a label in the accent, rows the caller styles,
  metadata muted. Continuation lines hang under the text they continue.
- The dialog keeps the question, the choices, and the key hints on screen at any terminal size; the
  text above them scrolls.
- The footer shows the run's state with the same braille spinner while live, a still frame while
  paused, and no tag once ended.
- Words match the web UI: a goal is "Exhaustive" or "Standard" in both, and the Exhaustive label is
  emphasized while Standard is muted.
- An intent's use of a shared target is the word of its badge (§6.10) in its meta row, after the
  method: "Exclusive" in the text color, "Shared" muted, nothing for an intent that does not touch the
  target. pi's theme has no teal, so the word carries it alone. A queued intent says which intents it
  waits for ("waits for intents #5 and #7").

## 9. Words

- **Plain and specific.** Say what happened and what it means for the user: "2 workers hold their
  place", not "2 intents in held state". Use the record's own names (finding, fact, intent, goal) and
  their numbers ("finding #3").
- **Titles are questions** when the user must decide ("Approve policy version 3?", "Confirm the scope
  and goals?"). Buttons are the answer's verb ("Approve", "Reject", "Ask for changes"), not "OK".
- **Counts in words** with correct plurals ("1 finding", "3 findings", "none critical or high").
- **Sentence case**, no exclamation marks, no blame, no jargon the user did not choose.
- **Say what nothing means.** An empty or quiet state says why ("nothing is tested before you
  approve").
- **Reasons are said, not colored.** Something approved automatically says so in words, without a
  color of its own.
- **Korean.** UI chrome is English. Recorded text written in Korean follows the formal polite style
  (합쇼체) in complete sentences; titles may be noun phrases (`src/prompts.ts`, `KOREAN_RECORD_STYLE`).

## 10. Access

- Every control is reachable and usable from the keyboard; focus shows a 2 px `--focus` ring with a
  2 px offset. Opening a detail moves focus to its title; closing returns it to the row.
- Color is never the only signal: severity, state, and completion are always words.
- A chart that filters (the severity distribution) is used through its legend, which the keyboard
  reaches; the drawing itself is hidden from screen readers.
- Text keeps a contrast of at least 4.5:1 on its ground; `--dim` is for labels, never for content the
  user must read to decide.
- Layouts hold at 420 px wide: side-by-side parts stack, and badges move under the text they
  belong to rather than squeezing it (the question window's goals below 560 px).

## 11. Adding to the UI

Before something new ships, check it against this list. The goal completion badge in the scope
confirmation (§7) is a worked example.

1. **Does it carry a meaning from §2.3?** If not, it is neutral. The completion badge tells how a goal
   is proved, not whether something is wrong, so it has no hue: Exhaustive is outlined in `--muted`,
   Standard a step quieter in `--dim`.
2. **Is there already a form for it?** Reuse lists, pills, tags, and tokens before adding any. The
   goal list reuses the sunken list of the rule rows; the badge reuses the shape of the target use badge.
3. **Is it said in words?** The badge is a word, with a hint that explains it.
4. **Does it look the same in pi?** The same labels in the dialog, emphasized and muted as in the page.
5. **Does it hold up narrow, from the keyboard, and with reduced motion?**
6. **Did the tokens stay the tokens?** New values go into `tokens.css` or the pi theme, not into a rule.
