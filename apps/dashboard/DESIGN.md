# ARGUS interface system

ARGUS is an incident workbench, not a marketing template. The product should feel like a quiet, precise instrument: the graph, incident evidence, operator decision and recovery outcome carry the visual weight. The public site explicitly separates the synthetic laboratory from a self-hosted enterprise installation.

## Design decisions

- **Canvas and surfaces:** graphite `#0d131a`, raised surface `#141d26`, fine boundary `#303c48`. Bright text `#edf2f6`, muted text `#b0bdc8`. The navigation is calmer than the workspace. Flat planes, dividers and spacing replace nested card grids and decorative shadows.
- **Color:** cool cyan `#9bdcff` means actionable navigation or focus, not proof of health. Green, amber, and red retain specific status meanings and always have a textual label. Do not add glowing status dots, colored ornaments, gradient text or purple blobs. Use the existing light-mode tokens where the demo supports a light appearance.
- **Type:** native platform sans-serif, clear scale and weight hierarchy, compact operational labels, tabular numeric values and monospaced identifiers only when they are actual identifiers. Marketing headlines may be large; product forms and data must stay legible. Avoid tiny uppercase labels as decoration.
- **Rhythm:** 4/8-pixel spacing increments, larger separations for major sections, a compact navigation rail, predictable form controls and content-aligned edges. Keep primary actions visually distinct from the rest; use a plain link for secondary navigation. Avoid excessive pills, rounded rectangles, icons duplicated beside every text line, and stock value propositions.
- **Data semantics:** illustrative architecture is labelled as such and contains no live metric claims. Real values describe the recorded sample with its timestamp, age, and policy-based freshness when available. Unknown and stale data is never painted as healthy. No real credentials are requested on the public deployment.
- **Interaction:** retain the user's full feature set, keyboard focus, responsive navigation, a clear retry path for backend failures, explicit loading and empty states, and motion reduction for users who request it. Risky actions keep their existing approval gates. The goal is a premium, future-focused design from thoughtful information architecture rather than decorative effects.

References for design review: Apple Human Interface Guidelines (Design principles, Typography, Layout and Color); Nielsen Norman Group's Visual Hierarchy and Visual Design Principles; Anthropic's public frontend-design guidance; and Impeccable's published design guidance. They inform general design quality; this is ARGUS's own visual system, not a copy of Apple or another brand's UI.
