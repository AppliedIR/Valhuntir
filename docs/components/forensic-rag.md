# forensic-rag

## Purpose

- forensic-rag searches a local knowledge base for incident response by meaning, not only by keyword.
- The knowledge base is built from 23 public sources (among them Sigma, MITRE ATT&CK, Atomic Red Team, LOLBAS, GTFOBins, KAPE, Velociraptor, Chainsaw and Hayabusa), bundled reference material, and documents the examiner adds.

## Where it runs

- On the SIFT workstation, as a subprocess the [gateway](gateway.md) starts and talks to over stdio.
- Clients reach it through the gateway at `/mcp/forensic-rag-mcp`.
- It starts as `python -m rag_mcp`; the package also installs a `rag-mcp` command.
- It keeps the embedding model and the index in memory; the project's README puts the model at about 2 GB of RAM once loaded.
- The index loads on the first tool call, not at start.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#forensic-rag-mcp).

- MCP tools: `search_knowledge`, `list_knowledge_sources`, `get_knowledge_stats`.
- Maintenance commands: `python -m rag_mcp.build`, `python -m rag_mcp.refresh`, `python -m rag_mcp.status` and `python -m rag_mcp.scripts.download_index`.

## What it reads and writes

- It reads a ChromaDB index in its data folder: the shipped knowledge, and a separate store for the examiner's own documents.
- Downloading the index, or rebuilding it, doesn't replace the examiner's store: it first brings that store in line with the examiner's knowledge folder and commits it.
- A build or refresh fetches the online sources over HTTPS, from GitHub and the other publishers' sites.
- The examiner's documents come from its `knowledge/` folder: `.txt`, `.md`, `.json` and `.jsonl` files up to 10 MB each.
- It writes an audit entry for every tool call, errors included, to `audit/forensic-rag-mcp.jsonl` in the case.

## Data it owns

- The index, and the cached source files it was built from.
- Bundled reference material in two folders, AppliedIR and SANS, included with the rights holders' permission.
- A list of each source with its repository, licence and record count, in `ATTRIBUTION.md`.

## Dependencies

- ChromaDB and sentence-transformers; the default embedding model is `BAAI/bge-base-en-v1.5`.
- git, to fetch source repositories.
- sift-common, for audit and server instructions.
- The `mcp` Python SDK, PyYAML, toml and zstandard.

## Configuration

- `RAG_INDEX_DIR`: the index folder. `RAG_KNOWLEDGE_DIR`: the examiner's documents folder.
- `RAG_MODEL_NAME`: the embedding model, one of five allowed: three BGE models and two sentence-transformers models.
- `RAG_MAX_TOP_K`: the most results a search can return, 50 by default.
- `GITHUB_TOKEN`: sent to GitHub when set, for building and downloading.

## Security controls

- Only the five allowed embedding models are accepted, and a model that differs from the index's is refused before anything is written.
- A query is at most 1,000 characters; filters have their own limits.
- Fetching is limited to a fixed list of hosts, over HTTPS, with a size limit and a timeout; a host given as an IP address is refused.
- A downloaded index is checked against its SHA-256 checksums before it is unpacked, and only plain files and folders inside the target are extracted.
- Every result carries a caveat that relevance scores are similarity, not confidence.

## Limits and known gaps

- Results are reference knowledge, not evidence from the case; detection rules need checking in the environment they're used in.
- A full rebuild starts the shipped index from scratch.
- A release without a checksums file isn't used: the index download takes the newest release that has one, or, for a named release that lacks it, downloads nothing.
- With an empty index, search returns nothing.
