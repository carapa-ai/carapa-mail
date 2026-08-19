---
trigger: model_decision
description: Use when creating or changing UI components, especially repeated elements, dialogs, alternate render paths, and visually similar states.
---

# UI DOM Inspectability

- Give significant UI regions and distinct render paths stable, semantic DOM markers so they can be identified immediately in browser DevTools.
- Use a descriptive `id` for a singleton element when it is guaranteed to occur only once in the document.
- Use `data-ui="<semantic-name>"` for components that may repeat, plus a stable entity attribute such as `data-message-id`, `data-task-id`, or `data-run-id` when available.
- Mark alternate renderers or lifecycle states explicitly, such as `data-ui="task-transcript-message"` and `data-ui="task-live-transcript"`.
- Name markers after product/domain roles and keep them stable across styling or layout changes.
- Never emit duplicate HTML `id` values. Use `data-ui` plus an entity identifier for reusable components and list items.
- Do not rely on width, typography, generated classes, DOM position, or other incidental styling to distinguish component roles.
- When changing complex UI, inspect the rendered DOM and confirm important regions, alternate paths, and repeated entities are unambiguous.
