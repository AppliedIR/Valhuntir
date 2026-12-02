# Diagram sources

Each diagram is one Mermaid file here. The documentation pages include these
files, and the exported images in `docs/images/diagrams/` are rendered from
the same files, so a change is made once.

Every file is included by at least one page. The exported images are for
slides: pages include the `.mmd` sources, never the images.

| File | Diagram | Included in | Exports, for slides (`docs/images/diagrams/`) |
|------|---------|-------------|------------------------------------------------|
| `d-a-system-context.mmd` | System context: the components and how they connect | `architecture.md` | `d-a-system-context.svg`, `.png` |
| `d-a-overview.mmd` | System overview | `index.md` | `d-a-overview.svg`, `.png` |
| `d-b-tool-call.mmd` | One tool call, from the AI client to the tool and back | `architecture.md` | `d-b-tool-call.svg`, `.png` |
| `d-c-evidence-path.mmd` | Evidence: register, ingest, indices, queries | `user-guide.md` | `d-c-evidence-path.svg`, `.png` |
| `d-d-finding-lifecycle.mmd` | A finding's life, from draft to report | `concepts.md` | `d-d-finding-lifecycle.svg`, `.png` |
| `d-e1-solo.mmd` | Deployment: solo analyst | `architecture.md` | `d-e1-solo.svg`, `.png` |
| `d-e2-sift-windows-remnux.mmd` | Deployment: SIFT, Windows and REMnux | `architecture.md` | `d-e2-sift-windows-remnux.svg`, `.png` |
| `d-e3-remote-client.mmd` | Deployment: remote client | `architecture.md` | `d-e3-remote-client.svg`, `.png` |
| `d-e4-multi-examiner.mmd` | Deployment: multi-examiner | `architecture.md` | `d-e4-multi-examiner.svg`, `.png` |
| `d-f1-install.mmd` | Install | `deployment.md` | `d-f1-install.svg`, `.png` |
| `d-f2-update.mmd` | Update | `updating.md` | `d-f2-update.svg`, `.png` |
| `d-f3-windows-join.mmd` | Windows join | `deployment.md` | `d-f3-windows-join.svg`, `.png` |
| `d-g-case-folder-audit.mmd` | Case folder and audit trail | `concepts.md` | none yet |

## Style

Every flowchart uses the same classes, defined at the end of each file, and
has the same legend:

| Class | Used for |
|-------|----------|
| `human` | A person |
| `onbox` | A Valhuntir component |
| `optional` | An optional Valhuntir component |
| `store` | A data store |
| `otherhost` | Another host or service |
| `untrusted` | Untrusted input |

`mermaid-config.json` sets the theme and font for the exported images. The
site uses its own light and dark palette.

## Rendering the images

Use mermaid-cli (`@mermaid-js/mermaid-cli`). From the repository root, for each
diagram:

```bash
mmdc -c docs/diagrams/mermaid-config.json -b white --size 2400 \
  -i docs/diagrams/d-a-system-context.mmd \
  -o docs/images/diagrams/d-a-system-context.svg
mmdc -c docs/diagrams/mermaid-config.json -b white --size 2400 \
  -i docs/diagrams/d-a-system-context.mmd \
  -o docs/images/diagrams/d-a-system-context.png
```

Commit the `.mmd` change and both images together.
