# Modern Web Application — UI/UX Design & Implementation Guidelines

**Version:** 1.0  
**Edition:** November 2026  
**Audience:** Product designers, frontend developers, architects, QA engineers, and AI coding agents  
**Scope:** Enterprise web applications, SaaS products, CRM, ERP, HRMS, analytics portals, administration interfaces, and other data-intensive applications  
**Framework:** Agnostic (suitable for Angular, React, Vue, Svelte, and server-rendered applications)

---

## 0. Instructions for AI Tools and Implementation Agents

Treat this document as the **default product-wide UI/UX specification**. Apply it consistently to all new screens, components, and workflows. Do not interpret illustrative colors, metrics, data, or layouts as mandatory business requirements.

### Priority order

1. **Accessibility, usability, and security** take precedence over decoration.
2. **Explicit product requirements and an approved product design system** take precedence over example values in this document.
3. **Existing reusable components and tokens** take precedence over introducing duplicate components or hardcoded styles.
4. **Consistency across the application** takes precedence over one-off visual experimentation.
5. **Content clarity and efficient workflows** take precedence over excessive animation or visual novelty.

### Required agent workflow

1. Inspect the existing application's design tokens, component library, routes, application shell, state management, and accessibility patterns before implementing new UI.
2. Identify the user's task, data requirements, validation rules, loading/error states, responsive needs, and authorization constraints.
3. Reuse established patterns; add reusable primitives only when an existing component cannot fulfill the requirement.
4. Implement semantic markup, keyboard behaviors, focus handling, accessible names, and robust form feedback.
5. Test at representative viewport sizes, zoom levels, keyboard-only usage, light/dark themes where supported, and with realistic datasets.
6. Validate the completed interface against the Definition of Done at the end of this document.
7. Document any intentional deviations and why they were necessary.

**Never:** invent business data, silently discard user input, rely on color alone to communicate meaning, use placeholder text instead of labels, use inaccessible clickable containers, or expose protected data simply because the UI hides it.

---

## 1. Core Design Principles

| Principle | Requirement |
|---|---|
| Simplicity | Remove unnecessary controls, decoration, and decisions. |
| Consistency | Similar elements look and behave alike everywhere. |
| Clarity | Each page conveys purpose, status, and primary next action immediately. |
| Efficiency | Reduce repetitive entry, unnecessary navigation, and excessive clicks. |
| Accessibility | Design for keyboard users, assistive technologies, zoom, and diverse abilities. |
| Responsiveness | Adapt layout and interactions to available space and input method. |
| Feedback | Expose meaningful loading, success, failure, progress, and pending states. |
| Predictability | Actions produce understandable results and preserve user context. |
| Personalization | Offer useful preferences without weakening sensible defaults. |
| Performance | Keep interactions responsive with large and complex datasets. |
| Recoverability | Support undo, confirmation, retry, and unsaved-work protection where needed. |
| Trust | Protect data, communicate permissions, and avoid manipulative UX patterns. |

### Design intent

A modern enterprise application should feel **cohesive, content-first, calm, trustworthy, and efficient**. Visual design should support task completion rather than compete with the content.

---

## 2. Visual Foundations

### 2.1 Color system

Use **semantic tokens**, not scattered hex values. The following is an **illustrative light theme**, not a mandatory brand identity:

| Token | Example | Purpose |
|---|---|---|
| `color.primary` | `#2563EB` | Primary actions, selected states, key links |
| `color.secondary` | `#475569` | Secondary emphasis |
| `color.accent` | `#0D9488` | Restrained accent use |
| `color.background` | `#F8FAFC` | Overall app background |
| `color.surface` | `#FFFFFF` | Cards, panels, dialogs |
| `color.text` | `#0F172A` | Main text |
| `color.textMuted` | `#64748B` | Supporting text |
| `color.border` | `#CBD5E1` | Boundaries, fields, dividers |
| `color.success` | `#15803D` | Successful states |
| `color.warning` | `#B45309` | Cautionary states |
| `color.error` | `#B91C1C` | Errors and destructive status |
| `color.info` | `#0369A1` | Informational messages |

**Rules**

- Use a small number of intentional colors; prefer neutral backgrounds and surfaces.
- Use semantic colors consistently for success, warning, error, and information.
- Never use color as the only indicator of meaning; provide text, shape, or icons as needed.
- Ensure contrast in **all** states, including disabled, hover, focus, selected, and dark theme.
- Maintain separate light/dark theme token values while preserving semantic names.
- Validate actual foreground/background color pairs; individual palette hex values do **not** guarantee accessibility.
- Avoid uncontrolled gradients, glassmorphism, glows, and decorative shadows in data-heavy interfaces.

### 2.2 Typography

**Default family:** `Noto Sans`, with suitable system fallbacks. Avoid unnecessary mixing of font families.

| Role | Suggested size | Suggested weight |
|---|---:|---:|
| Page title | 24–32 px | 600–700 |
| Section heading | 18–22 px | 600 |
| Card heading | 16–18 px | 600 |
| Body | 14–16 px | 400 |
| Form label | 13–14 px | 500 |
| Table content | 13–14 px | 400 |
| Helper / caption | 12–13 px | 400 |
| Button | 14–16 px | 500–600 |

**Rules**

- Target roughly `1.5` line height for body text; adapt headings as appropriate.
- Favor readable body text; do not use tiny text to fit more controls on screen.
- Use a disciplined type scale and predictable hierarchy.
- Prefer sentence case for labels, menus, and buttons unless product language requires otherwise.
- Use `font-variant-numeric: tabular-nums` where numerical alignment matters.
- Ensure browser text resizing, localization, and long labels do not break layouts.

### 2.3 Spacing and geometry

Use a **4 px base scale**: `4, 8, 12, 16, 24, 32` px, extending to `40, 48, 64` when necessary.

| Usage | Suggested spacing |
|---|---|
| Related controls | 8–12 px |
| Card padding | 16–24 px |
| Section separation | 24–32 px |
| Form control height | 40–44 px typical |
| Touch-first targets | Prefer 44×44 px or larger |
| Corner radii | 6–12 px typical |

Use subtle borders and restrained shadows to communicate depth; do not depend on shadows as the only separator.

### 2.4 Elevation and surfaces

- Use backgrounds and borders before adding shadows.
- Define a small elevation scale (e.g., base, raised, overlay).
- Popovers, menus, and dialogs must layer predictably and not clip behind scrolling containers.
- Provide a visible separation between interactive overlays and their context.

### 2.5 Iconography

- Use one consistent SVG icon family throughout the application.
- Match icon stroke, size, visual weight, and alignment.
- Icons that trigger actions require accessible names.
- Do not use icons alone if meaning is ambiguous; combine them with labels or accessible tooltips.
- Decorative icons should not be announced unnecessarily by assistive technologies.

---

## 3. Application Shell and Navigation

### 3.1 Recommended enterprise shell

A typical enterprise application consists of:

1. **Global top bar:** logo/product context, global search (if needed), notifications, help, user profile, organization/workspace switcher.
2. **Primary side navigation:** sections/modules, active-state indicator, grouped hierarchy, optional collapse.
3. **Main content area:** breadcrumbs when useful, title, summary, page-specific actions, primary content.
4. **Contextual panels:** filters, inspectors, details, or editing drawers when justified.

### 3.2 Navigation rules

- Make the current location obvious.
- Use side navigation for many enterprise modules; use simpler top navigation for smaller applications when appropriate.
- Keep top-level categories understandable and stable.
- Do not bury frequently used actions in overflow menus.
- Use breadcrumbs for deep hierarchies, not as a substitute for clear navigation.
- Support keyboard navigation and accessible disclosure states for nested items.
- Preserve list filters, sort order, pagination, and relevant scroll position when returning from details.
- Support predictable browser back/forward behavior and deep links.
- Collapse navigation on narrow screens using an accessible drawer and focus management.
- Make active organization, tenant, or workspace explicit in multi-tenant applications.

### 3.3 Page structure

Recommended order:

1. Context (optional breadcrumbs).
2. Page title and concise description if helpful.
3. Primary action and critical context.
4. Search/filter/toolbar region.
5. Main content.
6. Pagination, supplemental context, or secondary actions.

The main page should not depend on users finding hidden controls to complete core tasks.

---

## 4. Responsive and Adaptive Design

Use responsive behavior based on **available space and content requirements**, not solely on device names.

| Viewport | Starting layout guidance |
|---|---|
| `<640 px` | Single column; navigation drawer; compact actions |
| `640–1023 px` | Adaptive columns; reduced sidebar; responsive panels |
| `1024–1439 px` | Standard desktop shell; multiple content columns |
| `≥1440 px` | Expanded workspace and more comfortable data density |

These are **starting breakpoints**, not universal requirements. Prefer container queries where components need to respond to their own available width.

**Responsive rules**

- Avoid arbitrary horizontal overflow on pages and forms.
- Allow intentional horizontal scrolling for dense grids with clear affordances.
- Rearrange complex sections rather than merely scaling them down.
- Keep primary actions accessible on narrow screens.
- Preserve critical information rather than hiding it indiscriminately.
- Test at 200% text resize and relevant reflow/zoom conditions.
- Support touch, mouse, and keyboard input without relying exclusively on hover.
- Test portrait/landscape and long translated text if applicable.

---

## 5. Component Standards

### 5.1 Buttons

**Roles:** primary, secondary, tertiary/ghost, destructive, icon-only, link-style when appropriate.

**States:** default, hover, focus-visible, active/pressed, loading, disabled.

**Rules**

- Generally use one primary action within a logical action group.
- Name actions by their outcome: `Save changes`, `Create customer`, `Export report`.
- Make destructive actions explicit and distinguishable.
- Prevent duplicate submissions while requests are pending.
- Keep loading labels and/or progress accessible.
- Avoid disabled actions with no explanation when a reason can be provided.
- Do not attach click behavior to arbitrary noninteractive containers when a button or link is appropriate.

### 5.2 Inputs and forms

Forms must support:

- Persistent, visible labels (placeholders are hints, not labels).
- Required/optional indication where useful.
- Helper text and examples where needed.
- Input types, autocomplete, and input masks suited to the data.
- Validation feedback close to the relevant control.
- Clear accessible associations among label, help, error, and field.
- Keyboard navigation and visible focus.
- Prevention of duplicate submission.
- Preservation of valid input after errors.
- Unsaved-change warnings or draft recovery for important workflows.
- Date, time zone, locale, and currency handling without ambiguity.

**Validation timing:** validate on submit, on blur when helpful, and after the user can meaningfully correct input. Avoid disruptive errors while a user is still typing.

**Long forms:** group related inputs; use sections or steps only when they clarify the workflow. Show progress, keep context, and avoid unnecessary repeated information.

### 5.3 Selectors, autocomplete, and date controls

- Use simple selects for short, stable option sets.
- Use searchable comboboxes for large datasets.
- Support arrow keys, enter, escape, and appropriate screen-reader semantics.
- Explain when selection limits or dependencies exist.
- Provide unambiguous date formats; distinguish local date from date-time and UTC instants.
- For ranges, clearly show inclusive/exclusive bounds where material.

### 5.4 Cards and panels

- Each card should have a coherent purpose.
- Keep heading, content, actions, and status visually structured.
- Avoid nested cards unless hierarchy genuinely requires them.
- Use uniform padding and corner styling.
- Avoid making the entire card clickable when it contains competing interactive elements.

### 5.5 Tables and data grids

Enterprise tables should support the required subset of:

- Sorting and clear sort direction.
- Search and domain-relevant filters.
- Server-side pagination for large datasets.
- Virtualization when rendering volume warrants it.
- Column visibility, order, and density preferences where valuable.
- Row selection and bulk actions with explicit counts/scope.
- Consistent empty, loading, partial, and error states.
- Accessible headers and keyboard interaction.
- Correct numeric alignment, tabular numerals, units, and localization.
- Clear labels for status and action columns.
- Export permissions and safe handling of sensitive data.

**Rules**

- Preserve filter/sort/page state in URL or equivalent navigation state where useful.
- Use stable row identifiers.
- Do not lose selected data silently when data refreshes.
- Keep row actions discoverable and keyboard-accessible.
- Make bulk action scope explicit: current page, filtered result set, or selected rows.
- Prefer explicit density modes (comfortable/compact) rather than shrinking typography indiscriminately.
- On small screens, choose between horizontal scroll, prioritized columns, and focused detail layouts based on actual usage.

### 5.6 Dialogs, drawers, popovers, and menus

| Pattern | Use for |
|---|---|
| Modal dialog | Important decisions or short blocking tasks |
| Side drawer | Contextual details or edits while preserving page context |
| Popover | Small nonblocking contextual content |
| Menu | Compact collection of related actions |
| Dedicated page | Long forms, complex workflows, or content-heavy editing |

**Required behaviors**

- Correct keyboard focus placement, trapping when appropriate, and restoration on close.
- Escape-to-close when safe and expected.
- Accessible title and purpose.
- No unintentional data loss on dismissal.
- No excessive nested dialogs.
- Correct overlay stacking and scrolling behavior.

### 5.7 Notifications and status

- Use concise toasts for lightweight noncritical confirmations.
- Use inline errors when the user must act on a field or local section.
- Use persistent banners/notices for important ongoing conditions.
- Use alert dialogs only for truly critical attention or confirmation.
- Ensure announcements are available to assistive technology where appropriate.
- Do not make transient toasts the only record of important failures.

---

## 6. Interaction and Workflow Patterns

| Situation | Expected behavior |
|---|---|
| Initial load | Skeleton or meaningful progress indicator |
| Search has no results | Helpful empty state, explanation, reset/next action |
| Save succeeds | Nonblocking confirmation and updated state |
| Validation fails | Field-specific, actionable error explanation |
| Network fails | Nontechnical message, retry where safe, retained user work |
| Delete | Confirmation for high-impact operations or recoverable undo |
| Long-running operation | State, progress when measurable, cancellation if supported |
| Unsaved data | Prompt before navigation or auto-draft recovery |
| Session expires | Explain issue, guide reauthentication, preserve safe work |
| Unauthorized action | Clear access-denied message; enforce permissions server-side |
| Background refresh | Do not unexpectedly overwrite in-progress user edits |
| Concurrent edit | Explain conflict; allow review, merge, or safe reload |

### 6.1 Reduce unnecessary work

- Autofill known context where safe and appropriate.
- Use sensible defaults while keeping consequential choices visible.
- Keep destructive steps intentional, but avoid confirmations for routine reversible actions.
- Show progressive disclosure for infrequent advanced settings.
- Support efficient keyboard use in repeated data-entry workflows.

### 6.2 Search and filtering

- Make search scope explicit (current page, module, entire app).
- Offer useful filtering dimensions, an easy reset, and saved views when warranted.
- Distinguish *no records exist* from *no records match the current filters*.
- Do not discard filters after a detail-page round trip.
- For expensive searches, debounce thoughtfully or use explicit submit.

### 6.3 Error messages

A good error explains: **what happened**, **what it affects**, and **what the user can do next**. Avoid showing raw stack traces, database errors, or internal technical details to end users.

---

## 7. Dashboards and Data Visualization

### 7.1 Design goals

Dashboards should reveal decisions, trends, exceptions, and next actions—not simply maximize chart count.

### 7.2 Recommended composition

1. Page title, scope, time period, and main filters.
2. Headline KPIs with units and comparison periods.
3. A small set of relevant charts.
4. Drill-down tables or detailed views.
5. Optional user-configurable widgets or saved layouts.

### 7.3 Visualization rules

- Use **line charts** for trends over time.
- Use **bar charts** for category comparisons.
- Use **tables** for exact values and dense detail.
- Use pie/donut charts sparingly and only for simple part-to-whole comparisons.
- Clearly show chart axes, units, legends, definitions, and time periods.
- Prefer restrained palettes, readable labels, and direct annotations where possible.
- Provide accessible descriptions or tabular alternatives for meaningful data.
- Explain missing, delayed, estimated, or partial data.
- Support drill-down when users need to investigate metrics.
- Never misrepresent scale through misleading chart axes or 3D embellishment.

### 7.4 Customizable dashboards

If customization is part of the product:

- Supply strong default widgets/layouts.
- Allow rearranging and resizing with keyboard-accessible alternatives.
- Save per-user preferences with sensible reset behavior.
- Define widget loading, empty, permission-denied, and failure states.
- Apply permission checks to widget data APIs, not only widget visibility.

---

## 8. Accessibility Requirements

**Baseline target: WCAG 2.2 Level AA** for applicable web content and UI components.

| Area | Requirement |
|---|---|
| Normal text | Contrast ratio at least **4.5:1**, subject to WCAG exceptions |
| Large text | Contrast ratio at least **3:1**, subject to WCAG exceptions |
| Non-text UI | Contrast ratio at least **3:1** for applicable UI component information and graphical objects |
| Pointer target size | WCAG 2.2 AA **24×24 CSS px minimum** or qualifying exception/spacing |
| Touch target preference | Design toward **44×44 CSS px** or larger where practical |
| Keyboard | Complete workflows operable without a mouse |
| Focus | Visible, logical, and not obscured |
| Screen readers | Correct names, roles, values, and meaningful announcements |
| Zoom and resizing | Support applicable resizing and reflow requirements |
| Motion | Respect `prefers-reduced-motion` and avoid unnecessary animation |
| Authentication | Meet accessible-authentication requirements and avoid unnecessary cognitive barriers |

**Implementation requirements**

- Prefer native HTML controls and semantic elements first.
- Use ARIA only when necessary; do not replace semantics with arbitrary attributes.
- Use headings in a meaningful hierarchy.
- Associate labels and error text with form fields.
- Do not trap keyboard focus outside intentional modal flows.
- Provide skip navigation where relevant.
- Ensure hover-only affordances have keyboard and touch equivalents.
- Make state and errors perceivable independently of color.
- Verify dynamic announcements without overwhelming assistive technology users.
- Test accessibility manually as well as with automated scanners.

**Reference:** W3C Web Content Accessibility Guidelines 2.2 — https://www.w3.org/TR/WCAG22/

---

## 9. Performance and Responsiveness

For real-user monitoring, the commonly used **Core Web Vitals** good-experience thresholds are:

| Metric | Target | Meaning |
|---|---|---|
| Largest Contentful Paint (LCP) | `≤ 2.5 s` | Loading |
| Interaction to Next Paint (INP) | `≤ 200 ms` | Interaction responsiveness |
| Cumulative Layout Shift (CLS) | `≤ 0.1` | Visual stability |

These are assessed at the **75th percentile** of eligible page visits rather than promised for every individual load.

**Engineering guidance**

- Implement route/feature lazy loading when beneficial.
- Optimize images, fonts, and delivered assets.
- Prevent unnecessary component re-renders.
- Reserve space for asynchronous content to avoid layout jumps.
- Use pagination and/or virtualization for large tables.
- Avoid blocking the main thread with expensive transformations.
- Show clear asynchronous loading and completion feedback.
- Measure actual usage on representative devices and networks.
- Optimize perceived performance without hiding real process status.

**References:**

- Web Vitals — https://web.dev/articles/vitals
- Core Web Vitals thresholds — https://web.dev/articles/defining-core-web-vitals-thresholds

---

## 10. Enterprise-Specific UX

| Capability | Expected experience |
|---|---|
| Role-based access | Show allowed actions clearly; enforce access on backend |
| Multi-organization / tenant | Indicate active context and make switching explicit |
| Long workflows | Auto-save/drafts where safe; recover interrupted sessions |
| Rich filters | Save, clear, restore, and share filtered views where appropriate |
| Bulk actions | Selection count, exact scope, progress, and summary |
| Audit history | Show who changed what and when, subject to authorization |
| Concurrent edits | Detect conflicts and provide resolution workflow |
| Uploads | Validation, progress, status, safe retry, error details |
| Internationalization | Locale-aware formats, adaptable lengths, RTL if required |
| Preferences | Theme, density, and relevant personal settings |
| Session security | Visible expiration messaging and safe reauthentication |
| Sensitive information | Mask secrets/PII as required; never rely on UI hiding for security |

### 10.1 Security and privacy considerations

- Never expose tokens, secrets, confidential identifiers, or hidden fields to unauthorized clients.
- Separate UI affordances from actual authorization decisions.
- Give users context before consequential or irreversible operations.
- Prevent accidental information disclosure through toast messages, logs, exports, search, or tooltips.
- Minimize sensitive information shown by default.
- Handle session timeout and reauthentication predictably.

---

## 11. Design System Architecture

Build the UI as a hierarchy:

```text
Design Foundations
  ├── Color, Typography, Spacing, Radius, Elevation, Motion
  ↓
Semantic Tokens & Themes
  ├── Light/Dark, Density, Branding, State Colors
  ↓
Reusable Components
  ├── Button, Input, Select, Table, Dialog, Navigation, Chart
  ↓
Application Patterns
  ├── List/Detail, CRUD, Dashboard, Search, Multistep Workflow
  ↓
Business Modules
  └── CRM, ERP, HRMS, SaaS, Administration, Analytics
```

### 11.1 Component contract

Every shared component should document:

- Purpose and appropriate usage.
- Public API: inputs, outputs/events, slots/composition, and defaults.
- Visual variants and dimensions.
- Interaction states and error/loading/empty behavior.
- Keyboard and assistive-technology behavior.
- Responsive behavior.
- Theming/token use.
- Localization requirements.
- Test coverage and examples.

### 11.2 Example CSS token layer

```css
:root {
  --font-family: "Noto Sans", system-ui, -apple-system, "Segoe UI", sans-serif;

  --color-primary: #2563eb;
  --color-background: #f8fafc;
  --color-surface: #ffffff;
  --color-text: #0f172a;
  --color-text-muted: #64748b;
  --color-border: #cbd5e1;

  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-6: 24px;
  --space-8: 32px;

  --radius-sm: 4px;
  --radius-md: 8px;
  --radius-lg: 12px;

  --control-height: 40px;
  --sidebar-width: 256px;
  --header-height: 64px;

  --motion-fast: 120ms;
  --motion-normal: 200ms;
}

@media (prefers-reduced-motion: reduce) {
  :root {
    --motion-fast: 0ms;
    --motion-normal: 0ms;
  }
}
```

> This is a foundation example, not an exhaustive token schema. Create theme-specific overrides using semantic tokens, and verify contrast for actual component states before production use.

### 11.3 Motion guidelines

- Prefer subtle transitions with purpose: indicate state, spatial continuity, or completion.
- Avoid decorative motion in dense business workflows.
- Keep animations short and interruptible where appropriate.
- Do not block input during unnecessary transitions.
- Respect user reduced-motion settings.

---

## 12. Recommended Default Baseline

| Category | Recommendation |
|---|---|
| Design style | Modern, minimalist, content-first |
| Typography | Noto Sans |
| Layout | Responsive application shell |
| Navigation | Sidebar, top bar, contextual breadcrumbs where useful |
| Spacing | 4 px scale |
| Corner radius | Mostly 6–12 px |
| Theme | Light and dark when supported |
| Density | Comfortable default; compact optional |
| Accessibility | WCAG 2.2 AA |
| Iconography | Consistent SVG family |
| Motion | Restrained and reduced-motion aware |
| Feedback | Inline validation + appropriate notifications |
| Dashboard | Useful preset widgets; customization if needed |
| Data tables | Accessible, filtered/sortable, scalable |
| Preferences | Persist relevant per-user settings |
| Components | Reusable, semantic, token-driven |

---

## 13. Definition of Done / UI/UX Quality Checklist

Before approving any new or modified screen, confirm:

### Visual and consistency

- [ ] Uses existing design tokens and component patterns.
- [ ] Typography, spacing, and visual hierarchy are consistent.
- [ ] Primary and secondary actions are correctly differentiated.
- [ ] All supported themes render correctly.
- [ ] No accidental overflow, clipping, or inconsistent alignment.

### Navigation and usability

- [ ] The page has an obvious purpose and next action.
- [ ] Navigation and browser history behave predictably.
- [ ] Filters/sort/page state are preserved when appropriate.
- [ ] Critical workflows do not require unnecessary steps.
- [ ] Destructive actions are appropriately safeguarded.

### Accessibility

- [ ] Keyboard-only workflows work completely.
- [ ] Focus is visible, ordered, and restored appropriately.
- [ ] Inputs have labels and associated validation feedback.
- [ ] Relevant WCAG 2.2 AA criteria are assessed.
- [ ] Color is not the only carrier of state or meaning.
- [ ] Zoom, text resize, and responsive reflow are tested.
- [ ] Accessible names, roles, and dynamic announcements are verified.

### States and data handling

- [ ] Loading, success, empty, error, and permission-denied states are implemented.
- [ ] Failed requests do not unexpectedly discard valid input.
- [ ] Duplicate submissions are prevented.
- [ ] Long operations show adequate progress/status.
- [ ] Tables handle required sorting, filtering, pagination, and bulk-action scope.
- [ ] Empty dataset and no-search-match cases are distinguished.

### Engineering and quality

- [ ] Performance is measured on realistic datasets and representative devices.
- [ ] Shared components are reused and documented.
- [ ] Responsive behavior is tested at required sizes.
- [ ] Authorization and sensitive-data handling are checked.
- [ ] Relevant automated and manual tests pass.
- [ ] Intentional deviations are documented.

---

## 14. AI Implementation Output Contract

When asked to build or redesign a screen using these guidelines, an AI agent should provide:

1. **Screen intent:** user goals and principal tasks.
2. **Layout description:** shell, sections, navigation, responsive adaptation.
3. **Component inventory:** reusable primitives and product-specific components.
4. **State matrix:** default/loading/empty/error/success/disabled/permission scenarios.
5. **Interactions:** navigation, keyboard behavior, validation, submission, destructive actions.
6. **Accessibility notes:** semantic structure, focus, screen reader labels, contrast.
7. **Design-token usage:** no unjustified magic values or duplicated styles.
8. **Testing evidence:** viewport checks, accessibility checks, interaction checks, relevant performance checks.
9. **Open questions / deviations:** only unresolved product decisions, not guesses presented as facts.

### Ready-to-use prompt for an AI coding assistant

> Implement the requested web application UI using `modern_web_application_ui_ux_guidelines.md` as the default UI/UX specification. Inspect the existing project structure, tokens, component library, and patterns first. Reuse them wherever suitable. Deliver responsive, accessible, semantically correct, production-quality UI with complete loading, empty, error, validation, and permission states. Do not hardcode business data, introduce unnecessary dependencies, or bypass backend authorization. Check the implementation against the document's Definition of Done and report any deviations or unresolved requirements.

---

## 15. External Standards and References

- **WCAG 2.2:** https://www.w3.org/TR/WCAG22/
- **WAI Authoring Practices Guide (accessible component patterns):** https://www.w3.org/WAI/ARIA/apg/
- **Web Vitals:** https://web.dev/articles/vitals
- **Core Web Vitals thresholds:** https://web.dev/articles/defining-core-web-vitals-thresholds

---

**Outcome:** A single framework-independent, AI-consumable design and implementation standard that promotes a consistent, readable, responsive, accessible, performant, and secure enterprise web application.
