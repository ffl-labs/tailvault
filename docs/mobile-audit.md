# Mobile layout audit

Scope: every route and modal in the operator UI (`ui/`), at 320, 375, 390, 414, 768 and 1024 px.
This is an inventory only. No product code was changed. It is meant to drive the responsive work.

## How this was measured

- Built from the `ui/` sources at the head of the branch under review (`npm ci`, then the Playwright mock server `ui/mock/server.mjs` with the default `/__seed` fixture).
- Chromium (Playwright 1.65) at each viewport, signed in through the mock's real WebAuthn flow with virtual authenticators. A desktop-style viewport resize, not touch emulation, so tap-target numbers are CSS-pixel sizes.
- Per page and state, a script walked `document.querySelectorAll('body *')` and recorded every element with `getBoundingClientRect().right > innerWidth` (or `left < 0`), the nearest ancestor that clips it (`overflow` auto/hidden), `document.documentElement.scrollWidth`, input font sizes, and the size of every link/button/select. Dialog geometry was recorded the same way, also at short heights (320x568, 375x667, 667x375).
- Pages at all six widths; modal and sub-view states at 320, 375, 414, 768, 1024 (390 behaves like 375 and 414 on every page).
- **Not done:** iOS Safari (no macOS/iOS/WebKit on this host; only Chromium is installed). Items that depend on Safari are marked "verify on device": `100vh` behaviour with the dynamic toolbar, input zoom, `backdrop-blur`. Access-request queue cards (`access-requests.tsx`) and the security-alert inbox (`security-alerts.tsx`) are empty in the default fixture, so they were reviewed in source only.
- Reproduce: the probe is a ~25-line function over `getBoundingClientRect`; see "Overflow probe" at the end.

## Global findings

| Area | Finding | Where |
| --- | --- | --- |
| Viewport meta | `width=device-width, initial-scale=1.0`. Correct; no `maximum-scale`/`user-scalable=no`, so pinch-zoom still works. | `ui/index.html:5` |
| `box-sizing` | Tailwind v4 preflight sets `border-box` everywhere. Not a source of overflow. | `ui/src/index.css` (`@import 'tailwindcss'`) |
| `html`/`body` overflow | No `overflow-x` rule on `html`/`body` anywhere. Nothing hides page-level overflow, so a single wide child scrolls the whole page sideways (Settings does). Do not "fix" this with `overflow-x:hidden` on body; fix the children. | `ui/src/index.css:57-70` |
| Container | `<main class="mx-auto w-full max-w-6xl flex-1 p-6">` — 24 px padding on all sides at every width; at 320 px that leaves 272 px of content. | `components/app-layout.tsx:75` |
| Viewport units | `min-h-screen` (100vh) on the app shell and auth screens, `h-screen` on the sidebar, `vh` in every dialog's `top-[6vh]`/`max-h-[88vh]`. On iOS Safari `100vh` is taller than the visible area; prefer `dvh`/`svh` (verify on device). | `app-layout.tsx:30-31`, `screens/auth.tsx:15`, dialogs below |
| `100vw`, negative margins | No `100vw` anywhere. Negative margin only in `policy-form.tsx:150` (`-mx-1`, harmless). | — |
| Fixed/absolute | All dialogs are `position: fixed`; see "Modals". The access-view help popover is `fixed inset-x-3 bottom-3` below `sm`, which is correct. None of the fixed elements measured past the viewport width. | — |
| Fixed widths | Sidebar `w-56` (224 px) from `md` up; auth card `max-w-sm`; dialogs `w-[min(Npx,94vw)]`; agents drawer `max-w-md`; `min-w-56` search box (`policy.tsx:92`); `min-w-64` combobox panel (`form-kit.tsx:355`). None overflowed at 320. | — |
| Input font size | **Every text input, select and textarea is 12 px or 14 px.** iOS Safari zooms the page on focus when the computed size is under 16 px. Measured: `Input` (`components/ui/input.tsx`, `text-sm` = 14 px), `inputCls`/`selectCls` (`routes/kit.tsx:49`, `routes/form-kit.tsx:112`, 14 px), the secrets tree sort/group selects (`secret-tree-view.tsx:364,372`, `text-xs` = 12 px), the recovery-kit textarea (`screens/auth.tsx:104`, 12 px), and the mono fields in `form-kit.tsx:148` (`text-xs` = 12 px). 0 of the 12 inputs measured on the main pages reach 16 px. | see per page |
| Tap targets | Default `Button` is `h-9` (36 px), `sm` is `h-8` (32 px); icon buttons are 36x36; the mobile nav links are 28 px tall; several controls are 13-24 px. Nothing is at the 44 px guideline (Apple HIG; WCAG 2.5.5 AAA) and the 24 px WCAG 2.5.8 minimum is missed by a handful of icon/link controls (listed per page). | `components/ui/button.tsx:15` |
| Hover-only affordances | `hover:` styles only; nothing is *only* reachable by hover. `kbd` hints (`⌘K`, `A`/`D`/`J`/`K` in Approvals) are shown on touch screens where they cannot be used. | `command-palette.tsx:39`, `approvals.tsx:63` |
| Tables | 8 data tables, none with a mobile layout. Three sit in `overflow-hidden` cards, so columns are **cut off with no way to scroll** (Pulse, Agents, Audit). Two sit in `overflow-x-auto` cards (Policy profiles/services) and scroll. | per page |

## Navigation (all signed-in pages)

`components/app-layout.tsx`

- Below `md` (768 px) the sidebar is hidden and the header (`h-14`) holds a second `<nav aria-label="Mobile">` of 8 text links in a `flex gap-1 overflow-x-auto` strip, followed by the `ml-auto` cluster: the ⌘K search button, the theme toggle and sign-out.
- **The strip gets about 100 px at 375 px.** The 8 links add up to 555 px, so only "Pulse" and half of "Approv…" are visible; Agents, Services, Secrets, Policy, Audit and Settings are reachable only by finding and horizontal-swiping a 100 px window. There is no scroll affordance, and the cut falls mid-word.
- **Cause 1:** the search button (159 px wide, 36 px tall) shows its full "Search or jump to… ⌘K" label on phones. The intended hiding class is `max-sm:sr-only-title` (`command-palette.tsx:38`); `sr-only-title` is a hand-written class in `index.css`, not a Tailwind utility, so the `max-sm:` variant never applies. The label is always visible.
- **Cause 2:** nothing is allotted to the nav; `nav` has no `min-w-0`/`flex-1`, the right cluster does not shrink.
- Nav links are 28 px tall (`px-2 py-1 text-sm`). No active-state indicator other than a background tint.
- The same flagged elements show up in the overflow probe on every page at <768 as `a.rounded-md.px-2.py-1.text-sm` (Policy, Audit, Settings links at x=371-555 at 375 px). They are inside the `overflow-x-auto` strip, so they do not widen the page; they are an unreachable-nav problem, not a page-scroll problem.
- The `Skip to content` link is only visible on focus (fine).
- Recommendation: bottom tab bar or a menu button + sheet for <`md`; keep the search as an icon button.

## Per page

Overflow culprits are only the *root* element (children of a wider parent are omitted). "Page scrolls" means `documentElement.scrollWidth > innerWidth`.

### `/ui/login` — `screens/auth.tsx` (LoginScreen)

- Fine at all widths: single `max-w-sm p-8` card, no overflow (scrollWidth = viewport at 320-1024).
- Card padding `p-8` plus `main p-6` leaves 208 px of content at 320 px; looks cramped but nothing clips.
- Tap targets: primary button 261x36; text links ("Register a passkey", "Lost all passkeys") 17-20 px tall; theme toggle link 16 px tall (below WCAG 2.5.8's 24 px).
- No text input on this screen.

### `/ui/register` — `screens/auth.tsx` (RegisterScreen)

- No overflow. `input#pk-name` is 14 px (iOS zoom on focus). "Sign in" link 17 px tall.

### `/ui/recover` — `screens/auth.tsx` (RecoverScreen)

- No overflow. `textarea#kit` is 12 px (`auth.tsx:104`), so it zooms on iOS, and it is where an operator pastes a long kit string. "Back to sign in" 17 px tall.

### `/ui/` Pulse — `routes/pulse.tsx`

| Culprit (375 px) | Cause |
| --- | --- |
| `table.w-full.text-sm` inside `div.rounded-lg.border.border-border.bg-surface` (the `Card`), **718 px wide, clipped** | `pulse.tsx:68` wraps the live request table in `<Card className="overflow-hidden">`; the 5 columns (Actor, Action, Target, Decision, Latency) have `px-4` cells and a `font-mono` target that does not wrap, so Decision and Latency are cut off with no scroll. Also clipped at 768 (table right edge 967). |
| `span.font-mono.text-xs` (`Mono`) in the pending-approvals list, right edge 328 px at **320 px → page scrolls (scrollWidth 328)** | `pulse.tsx:45-46`: `li.flex.items-center.gap-3` holds a non-shrinking `Mono` (the `DELETE github/repos/...` line) next to `span.truncate`; the `Mono` has no `min-w-0`/`break-all`, so it forces the row wider than the card. Not an issue at 375+. |

- Tap targets: "Open inbox" link 76x20.
- Active-lease badges wrap (`flex-wrap`): fine.

### `/ui/approvals` — `routes/approvals.tsx`, `access-requests.tsx`, `security-alerts.tsx`

| Culprit | Cause |
| --- | --- |
| `code.font-mono.text-sm.font-medium` (request line, e.g. `DELETE github/repos/acme/app/git/refs/heads/old-branch`) | `approvals.tsx:95` and `:98`: a long unbroken path with no `break-all`/`overflow-wrap`. At 375 px it runs past the card's right padding (clipped visually at `old-`); at **320 px it widens the page (scrollWidth 369)**. |

- Header hint row (`A approve once · D deny · J/K move`, `approvals.tsx:63`) is keyboard-only copy shown on phones; it wraps but is noise.
- Action buttons `Approve once`/`Approve 15m`/`Deny` are 32 px tall and 60-110 px wide; "Approve once" wraps to two lines at 375 px inside a 32 px button (text overflows the vertical padding).
- `ApprovalCard` has `onClick={onSelect}` on the `Card`, fine on touch.
- The access-request queue (`access-requests.tsx:203`) renders the plan diff in `<pre class="overflow-x-auto whitespace-pre-wrap break-words">`: wraps, no overflow by construction (source-reviewed only).

### `/ui/agents` — `routes/agents.tsx`, `enrollments.tsx`

| Culprit | Cause |
| --- | --- |
| `table.w-full.text-sm` in `Card.overflow-hidden`, **493 px wide, clipped** | `agents.tsx:104` `<Card className="overflow-hidden">`; six columns (Agent, Node, Tags, Last seen, Services (24h), Status). Services and Status are cut off at 375 px with no scroll. Fine at 768+. |

- Enrollment request card (`enrollments.tsx`): `dl.grid-cols-[auto_1fr]` and `flex-wrap` rows wrap correctly at 320-375; no overflow. Buttons: "Reject" 76x36, "Approve with passkey" 183x36, "Change access" 127x32, "Approve enrollment" 155x32; the two radios are 13x13.
- Agent detail is a Radix drawer (`agents.tsx:145`, `fixed top-0 right-0 h-full w-full max-w-md overflow-y-auto`): full-width on phones, scrolls vertically, no horizontal overflow at 320/375.
- Agent name buttons are 52x40.

### `/ui/services` — `routes/services.tsx`

- No overflow at any width. The page is card-based (`min-w-0` set at `services.tsx:25`).
- Tap targets: "Test call" 83x32, links "Manage github…" 190x20 and "Policy → Services" 121x17.

### `/ui/secrets` — `routes/secrets.tsx`, `secret-tree-view.tsx`, `access-view.tsx`, `access-grant-many.tsx`, `access-change.tsx`, `secret-move.tsx`

- **No horizontal overflow at 320-1024**, in the list, secret detail, folder detail, New secret form, Move form and both access dialogs. The master/detail grid is `grid-cols-[minmax(0,1fr)] md:grid-cols-[18rem_minmax(0,1fr)]` (`secrets.tsx:301`), correct; detail cards use `min-w-0 overflow-x-auto` (`secrets.tsx:126,153`).
- On phones the list and the detail stack, with the detail below the list and often off-screen after tapping a secret; there is no scroll-to-detail. At 375 px the detail card starts ~430 px down.
- Inputs under 16 px: search `Input` 14 px, "Sort secrets" select 12 px (`secret-tree-view.tsx:364`), "Group by" select 12 px (`:372`), New-secret form fields 14 px (`secrets.tsx:234`), "New value" password field 14 px.
- Tap targets: "Create secret in folder" `+` buttons **20x20** (`secret-tree-view.tsx:449`, `size-5`); expand/collapse-all 32x32 (`:378,:382`, `size-8`); selects 32 px tall; "Move secrets" 114x32, "New secret" 122x32. Tree rows are ~28 px tall.
- Page header buttons ("Move secrets", "New secret") wrap their labels onto two lines at 375 px (button is `h-8` with a wrapped label): cramped.
- Give access dialog (`access-grant-many.tsx:32`) and change dialogs (`access-change.tsx:38`) are the one good responsive pattern in the app: `fixed inset-x-2 top-2 bottom-2` full-screen sheet below `sm`, centered `w-[min(640px,94vw)]` from `sm`. Measured at 320x568 the content scrolls (`scrollHeight 774 > clientHeight 550`, `overflow-y: auto`).
- Access-view "why" popover (`access-view.tsx:65`): `fixed inset-x-3 bottom-3` below `sm`, absolute `w-64` from `sm`; correct, but it has no backdrop or close affordance other than re-tapping the trigger and `Escape`.

### `/ui/policy` — `routes/policy.tsx`, `policy-form.tsx`, `policy-advanced.tsx`, `policy-update.tsx`, `add-agent.tsx`, `form-kit.tsx`, `policy-grant.tsx`, `yaml-editor.tsx`

| Culprit | Cause |
| --- | --- |
| `table.w-full.text-sm` in `Card.overflow-x-auto` (profiles), **670 px, scrolls inside the card** | `policy.tsx:124`. The `Actions` cell is `div.flex.justify-end.gap-1` (**261 px, four buttons: Copy grant, YAML, Edit, Delete**), so the Actions column alone is 285 px. Needs a sideways swipe to reach Edit/Delete; the sticky first column is not preserved. |
| same for services table | `policy.tsx:167` |
| `td` with `Tailscale grant for <profile>` `<details>`/`pre` (`policy-grant.tsx:51`) | `pre.overflow-x-auto font-mono text-xs` inside a 77 px-wide summary column at 375 px, so the grant text is squeezed into a narrow column (visible in the screenshot: one word per line). |

- Table columns are narrow: Summary and Linked-to wrap at ~3 words per line at 375 px, rows become 150-200 px tall.
- Tabs (`Profiles`, `Services`, `Advanced (YAML)`) are `button.-mb-px.px-3` 38 px tall; the strip fits at 375 px (no overflow measured) but is tight at 320 px.
- Toolbar (`policy.tsx:91-95`): search `min-w-56 flex-1` wraps the enrol `select` to a second row: OK.
- Policy form (`policy-form.tsx`, New/Edit profile and service): `Actions` is `sticky bottom-0` (`policy-form.tsx:150`) with three buttons plus a "Fix N problems" link; it wraps to two rows and is ~110 px tall on 375x800 (≈14% of the screen), always on top of the form. On a 375x667 landscape-ish or 320x568 screen that is 20-25%.
- Advanced tab: the Monaco editor (`yaml-editor.tsx`, lazy chunk) lays out inside its own `overflow` containers (the `lines-content` 16 million px figure in the probe is Monaco's virtual width, not a culprit); the page does not scroll. Monaco on a phone has a tiny viewport and no sensible soft-keyboard handling: plan an explicit read-only/"open on desktop" treatment or a textarea fallback. Buttons below it wrap.
- Tap targets: "Add agent" 120x32, "New profile" 126x32, per-row Edit 74x32, Delete 91x32, "YAML: update policy" 88x32, "Copy grant" 61x32.
- Inputs: search 14 px, enrol filter select 14 px; policy form fields 12-14 px.

### `/ui/audit` — `routes/audit.tsx`

| Culprit | Cause |
| --- | --- |
| `table.w-full.text-sm` in `Card.overflow-hidden`, **966 px wide, clipped** at 375 (and 969 px at 768, 1024) | `audit.tsx:61`. Columns `#`, Time, Actor, Action, Target, Decision, Rule, Latency; `Mono` targets do not wrap. Everything right of Target is cut off with no way to reach it, **even on a 768 and 1024 px viewport** (container is 752 px at 1024; table right edge at 1218). |

- Filter row (`audit.tsx:52`): `div.mb-3.flex.gap-2` has no `flex-wrap`; the input is `max-w-sm w-full` next to a `select` (150 px). At 375 it just fits (input shrinks to ~170 px) but at 320 px the input is ~120 px.
- Header buttons "Verify chain" 105x32 and "Export JSONL" 120x32; both wrap the page title row.

### `/ui/settings` — `routes/settings.tsx`, `passkeys.tsx`, `join-credential.tsx`, `kit.tsx`

| Culprit (375 px) | Cause |
| --- | --- |
| **Page scrolls sideways: scrollWidth 611 at 375 (608 at 320 and 414, 611 at 390).** Every `Section` card (`div.rounded-lg.border.border-border.bg-surface`) measures x=24 to 611 (587 px) | `settings.tsx:40` `<div className="grid gap-4 md:grid-cols-2">`. Below `md` this grid has no `grid-cols-*`, so its single implicit column is `auto`-sized and grows to the min-content of its widest child. The widest child is the Passkeys table (`passkeys.tsx:54`+) whose `Created` and `Last used` cells are `whitespace-nowrap` and whose action cell holds two non-wrapping buttons: 545 px min-content. The `overflow-x-auto` wrapper that was meant to contain it can't, because the column is allowed to grow. |
| `h2#passkeys-h`, `p`, `form.mt-4.flex.gap-2`, `input[aria-label="Passkey name"]` (x=45-487), `button "Add passkey"` (x=495-590), `code.flex-1.overflow-x-auto` in `Cmd` (x=45-546), `Copy` icon buttons (x=554-590), `dl.grid-cols-[auto_1fr]` | All are consequences of the 587 px card; none is independently wrong. |
| `span.font-mono.text-xs` "tag:tailvault-agent" etc. | Consequence of the same root cause. |

- Fix is one line (`grid-cols-1`, or `min-w-0` on `Section`); after it the passkey table will scroll inside its own `overflow-x-auto` div as designed.
- When a name is being edited (the Rename form, `passkeys.tsx:~58`) the row is `form.flex.gap-2` with an input, Save and Cancel: it makes the table wider still and moved the whole page horizontally when the input took focus (document scrolled by 235 px at 375).
- Tap targets: Rename/Remove 77x32, Add passkey 95x32, Sign out everywhere 163x32, Copy icon buttons 36x36, "Save credential" 136x36.
- Inputs: passkey name 14 px; OAuth client ID/secret 14 px.
- At 768 the grid is 2 columns; the Passkeys section spans both (`wide`), table 541 px, scrolls inside its wrapper: fine.

## Modals and overlays

| Modal | File | Behaviour |
| --- | --- | --- |
| Command palette | `components/command-palette.tsx:47-49` | `fixed top-[18vh] left-1/2 w-[min(560px,92vw)] -translate-x-1/2`. Fits at 320-375 (13-307 at 320). `max-h-80` list scrolls. OK. Opens by the ⌘K button only on touch. |
| Agent detail drawer | `agents.tsx:145` | `w-full max-w-md`, full-height, `overflow-y-auto`. OK at all widths. |
| Give access (multi), Change access | `access-grant-many.tsx:32`, `access-change.tsx:38` | Full-screen sheet <`sm`, scrolls. OK. The reference pattern. |
| Add agent | `add-agent.tsx:99` | `top-[6vh] w-[min(680px,94vw)] max-h-[88vh] overflow-y-auto`. Never overflows horizontally; scrolls vertically. At 667x375 landscape: 328 px tall of 375, content 500 px. Acceptable. |
| **Update policy** | `policy-update.tsx:92` | `top-[8vh] w-[min(720px,94vw)]` with **no `max-h` and no `overflow-y`**. Measured bottom edge 689 on a 667 px tall viewport (375x667), 701 on 320x568, 626 on 667x375 (landscape). The Save/Cancel buttons are below the fold and cannot be scrolled to; the dialog is `fixed`, so the page does not scroll to it either. Content 634-654 px tall. |
| **Delete profile/service** | `policy.tsx:228` | `top-[16vh] w-[min(520px,92vw)]`, no `max-h`/`overflow-y`. 200 px tall, fits at 320x568 and 375x667; would clip with the on-screen keyboard or a long dependents list (`DeleteDialog` lists dependents with a force checkbox). |
| Passkey remove confirmation | `passkeys.tsx:~80` | Inline `role=alertdialog` panel (not a modal); inherits the page overflow from the Settings grid. |

## Overflow culprits at 375 px (summary)

Page-level horizontal scroll (the document is wider than the viewport):

| # | Page | Element / selector | File | Cause | Measured |
| --- | --- | --- | --- | --- | --- |
| 1 | `/settings` | `div.grid.gap-4.md:grid-cols-2` → each `div.rounded-lg.border.border-border.bg-surface[role=region]` (`Section`) | `routes/settings.tsx:40` (`Section` at `:11`) | implicit `auto` grid column sized to the passkey table's min-content | scrollWidth 611 vs 375 |
| 2 | `/settings` | `table[aria-label="Passkeys"]` (+ `td.whitespace-nowrap`, action buttons) | `routes/passkeys.tsx:54-80` | `whitespace-nowrap` cells and two buttons; the actual widener behind #1 | 545 px |

Clipped content (page does not scroll, but content is unreachable):

| # | Page | Element / selector | File | Cause | Measured |
| --- | --- | --- | --- | --- | --- |
| 3 | `/` | `table.w-full.text-sm` in `Card.overflow-hidden` | `routes/pulse.tsx:68` | `overflow-hidden` + 5-col table | 718 px in 327 px |
| 4 | `/agents` | `table.w-full.text-sm` in `Card.overflow-hidden` | `routes/agents.tsx:104` | same | 493 px in 327 px |
| 5 | `/audit` | `table.w-full.text-sm` in `Card.overflow-hidden` | `routes/audit.tsx:61` | same, 8 columns | 966 px in 327 px |
| 6 | `/approvals` | `code.font-mono.text-sm.font-medium` | `routes/approvals.tsx:95,98` | long unbroken request line, no wrap | spills past card padding at 375; page scrolls at 320 (369 px) |

Scrolls inside its own container (usable but poor):

| # | Page | Element / selector | File | Cause | Measured |
| --- | --- | --- | --- | --- | --- |
| 7 | `/policy` | `table.w-full.text-sm` in `Card.overflow-x-auto` (profiles) | `routes/policy.tsx:124` | 4-column table, nowrap action group `div.flex.justify-end.gap-1` | 670 px |
| 8 | `/policy` | same (services) | `routes/policy.tsx:167` | same | similar |
| 9 | every signed-in page | `nav[aria-label=Mobile] > a.rounded-md.px-2.py-1.text-sm` (Policy, Audit, Settings, and part of Approvals) | `components/app-layout.tsx:57-61` | 8 links (555 px) in a ~100 px strip because of the 159 px search button | x=371-555 |
| 10 | `/` at 320 px only | `span.font-mono.text-xs` in the pending list | `routes/pulse.tsx:45-46` | non-shrinking `Mono` in a flex row | page scrollWidth 328 vs 320 |

Things that looked suspicious but are not culprits: `div.lines-content.monaco-editor-background` (Monaco's virtual width), `a.sr-only-title` ("Skip to content", off-screen by design), `svg` children inside `overflow:hidden` icons.

## Recommended breakpoints

Today the UI uses Tailwind's defaults and only three of them: `sm` 640 (dialog sheet vs. centered), `md` 768 (sidebar, settings grid, secrets master/detail) and `lg` 1024 (operator name in the header). Everything below 768 is treated as one case.

| Breakpoint | Use | Notes |
| --- | --- | --- |
| **base, 320-639** | Phone, one column. Design to a 320 px floor (272 px of content with the current 24 px page padding; use `p-4` = 288 px). | Mobile nav (bottom bar or menu sheet), tables become stacked cards, dialogs are full-screen sheets (as in the access dialogs), inputs 16 px, 44 px tap targets. |
| **`sm` 640** | Large phones in landscape / small tablets. | Keep as the dialog switch (sheet → centered). Two-up toolbars; secrets list/detail may still stack. |
| **`md` 768** | Tablet portrait. | Today's sidebar switch is too early: the 224 px sidebar leaves ~496 px content at 768, which already clips Pulse (718 px table), Audit (966) and Policy (670). Either move the sidebar to `lg`, or use a collapsed icon rail between `md` and `lg`. |
| **`lg` 1024** | Desktop; full sidebar. | Content 752 px; Audit's 8-column table still overflows here, so it needs a column-priority or scroll container regardless of breakpoint. |
| `xl` 1280 | Wide; current `max-w-6xl` (1152) container. | Audit's table fits at ≥ ~1280 only. |

Cross-cutting rules the responsive work should apply, ordered by impact:

1. Fix the Settings grid (`grid-cols-1`/`min-w-0`): the only page-level horizontal scroll at 375 px.
2. Replace the three `overflow-hidden` table cards (Pulse, Agents, Audit) with `overflow-x-auto`, or a stacked card list below `md`/`lg`.
3. Rework the mobile header nav and the search-button label (`max-sm:sr-only-title` is a no-op).
4. Give `UpdatePolicyDialog` (and `DeleteDialog`) the `max-h` + `overflow-y-auto` or sheet treatment the other dialogs have.
5. Add `break-all`/`min-w-0` for `Mono`/`code` request lines (Approvals, Pulse pending list).
6. Raise form controls to 16 px below `sm` (`Input`, `inputCls`, `selectCls`, textareas, tree selects).
7. Tap targets: nav links, icon buttons, `size-5` "create secret" buttons, link-only controls.
8. Use `dvh`/`svh` instead of `vh` for the shell and dialogs (verify on iOS Safari).

## Overflow probe

```js
(() => {
  const W = innerWidth
  return {
    scrollWidth: document.documentElement.scrollWidth,
    culprits: [...document.querySelectorAll('body *')]
      .filter((e) => { const r = e.getBoundingClientRect(); return (r.width || r.height) && (r.right > W + 0.5 || r.left < -0.5) })
      .map((e) => ({ el: e.tagName.toLowerCase() + '.' + String(e.className).split(/\s+/).slice(0, 4).join('.'), right: Math.round(e.getBoundingClientRect().right) })),
  }
})()
```

Run in DevTools at each width; an element whose nearest `overflow:auto|hidden` ancestor is itself within the viewport is contained (rows 3-8 above) and is a content-reachability problem rather than a page-scroll problem.

## Resolution (responsive pass)

Before/after screenshots at 375px: `docs/mobile-screenshots/before` and `docs/mobile-screenshots/after`. Regenerate with
`TV_SHOTS=<dir> npx playwright test e2e/mobile-layout.spec.ts -g screenshots` (run from `ui/`).

| # | Finding | Resolution |
| --- | --- | --- |
| 1, 2 | Settings grid and passkey table widen the page | `grid-cols-1`, `min-w-0` on `Section`; passkeys table stacks below `md` (earlier foundation commit added the scroll wrapper). |
| 3, 4, 5 | Pulse, Agents and Audit tables clipped | Tables use `table.tv-stack` (index.css): below `md` each row is a labelled card (`data-label` on each cell, header kept for screen readers). From `md` up they are unchanged tables inside `overflow-x-auto`. |
| 6 | Approvals request line overflow | `break-all` on the request `code`; action buttons wrap and fill the row on phones; keyboard hint hidden on touch and below `md`. |
| 7, 8 | Policy tables scroll with a 261px action group | Stacked cards below `md`; the action group wraps. |
| 9 | Mobile nav strip showed about 100px of 8 links | Replaced by a menu button and a left drawer (Radix Dialog: focus trap, Escape, `aria-modal`, scroll lock, closes on route change and when the viewport reaches `md`). The search button is icon-only below `sm`. |
| 10 | Pulse pending list overflow at 320 | Row stacks below `sm`; `Mono` wraps with `overflow-wrap: anywhere`. |
| Modals | Update policy / Delete had no `max-h` or scroll | New `sheet()` helper (`components/ui/sheet.ts`): bottom sheet below `sm`, scrolls internally, safe-area padding, `dvh`. Used by Update policy, Delete, Add agent. The Update policy Save/Cancel bar is sticky. The access dialogs, command palette and agent drawer now respect the safe areas. |
| Inputs 12/14px | iOS focus zoom | 16px below `md` (foundation commit); controls are also 44px tall below `md` (`Button`, `Input`, `inputCls`, `selectCls`, tree selects). |
| Tap targets | 20-36px | `Button`/`Input`/selects 44px below `md`; secret-tree rows 44px; the 20px "create secret" button keeps its look and gets a 44px hit area (`.tv-tap`). |
| `100vh` | iOS toolbar | `min-h-dvh`/`h-dvh` on the shell and auth screens; `dvh` in dialogs. |

Justified exceptions: native checkboxes and radios keep their drawn size (their labels are the tap target); in-sentence text links on the login screens are 44px tall below `sm`; Monaco on `Policy > Advanced` is unchanged and still needs a desktop for comfortable editing. iOS Safari behaviour is not verified (no WebKit on the build host).
