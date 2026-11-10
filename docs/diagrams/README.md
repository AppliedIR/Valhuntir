# Diagram sources

Each diagram is one Mermaid file here. The documentation pages include these
files, and the exported images in `docs/images/diagrams/` are rendered from
the same files, so a change is made once.

| File | Diagram |
|------|---------|
| `d-a-system-context.mmd` | System context: the components and how they connect |
| `d-a-overview.mmd` | System overview, for slides |
| `d-b-tool-call.mmd` | One tool call, from the AI client to the tool and back |
| `d-d-finding-lifecycle.mmd` | A finding's life, from draft to report |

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
