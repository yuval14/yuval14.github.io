# Research Intelligence Platform

[Open the platform](https://yuval14.github.io/research-intelligence.html) | [Candidate refresh workflow](https://github.com/yuval14/yuval14.github.io/actions/workflows/research-intelligence.yml) | [Quality observatory](https://yuval14.github.io/portfolio-quality.html)

## Architecture and authority

The platform adds a metadata layer to the existing portfolio; original GitHub files remain authoritative. The initial published snapshot indexes six substantive research repositories. The profile and personal website are portfolio navigation and observatory layers, not research-content sources. The separate quality observatory continues to cover all eight repositories.

The model records a stable document ID, repository, branch path, immutable source revision, verified Git blob fingerprint, title, document kind, topic labels, standard-name mentions, external URL and DOI occurrence signals, and explicitly recorded review dates. It does not publish copied document bodies, private data, credentials, source query strings, or claim-level assertions. A metadata sensitivity check uses the existing publication-gate findings function; it is heuristic and does not grant security clearance.

- Explore: lexical ranking with curated multilingual concept aliases, topic and repository filtering, version-pinned citations and BibTeX/RIS exports.
- Knowledge graph: typed repository membership, topic classification and framework-mention edges. Edges do not assert causality, corroboration or equivalence.
- Standards crosswalk: co-occurrence of named frameworks and topics, linked to source documents. It is not a control-level compliance mapping.
- Research integrity: reference and review-date signals, queues for follow-up, and exportable records. No automated claim of source authority, evidence strength, claim-level citation coverage or reproducibility.
- Horizon and gaps: underrepresented topics and changes in source fingerprints against the published baseline. This is internal corpus surveillance, not a comprehensive multilingual literature or patent search.
- Machine-readable data: static JSON endpoints and local read-only MCP tools.

## Read-only data and MCP

Start at [the catalog manifest](https://yuval14.github.io/research-intelligence/index.json). Its shard references enumerate documents by repository. Additional files provide the [knowledge graph](https://yuval14.github.io/research-intelligence/graph.json), [topic taxonomy](https://yuval14.github.io/research-intelligence/topics.json), [framework crosswalk](https://yuval14.github.io/research-intelligence/standards.json), [metrics](https://yuval14.github.io/research-intelligence/metrics.json) and [changes](https://yuval14.github.io/research-intelligence/changes.json). These are versioned static read-only JSON endpoints, not a hosted query API.

To use the local MCP server, clone the repository, create a dedicated Python 3.11+ virtual environment, and install the pinned dependency:

```bash
python -m venv .venv
python -m pip install -r requirements-research-mcp.txt
python scripts/research_mcp.py
```

Activate the virtual environment or use its Python executable before installation and startup. Configure an MCP client for stdio with the absolute path to that Python executable and the absolute path to `scripts/research_mcp.py`. It exposes four read-only tools: search_research, related_research, standards_crosswalk and research_signals. The server only reads the checked-out JSON snapshot. It exposes no network listener, secret, credential, shell execution, source modification or publishing capability.

The implementation uses the [MCP Python SDK](https://py.sdk.modelcontextprotocol.io/). The pinned SDK is a local optional dependency; it is not installed in the hosted refresh workflow.

## Refresh and publication governance

A GitHub Actions workflow checks the published metadata baseline, clones the current public source branches and generates a sensitivity-checked **candidate** each Monday at 05:17 UTC, on changes to intelligence components, and on manual dispatch. Candidates link to immutable source versions and include additions, modifications and removals relative to the published baseline. Download the artifact and review its metadata, then publish approved files in a separate commit. The workflow has read-only permissions and cannot publish itself. The new platform is not added to the search-discovery allowlist; noindex does not provide access control.

Review signals are triage aids, not academic findings. A topic with zero or two indexed documents is a portfolio coverage signal, not proof of a scientific gap or novelty. A missing review date is unknown, not a stale document; a recorded date older than 180 days flags a suggested review, not technical invalidity. Mention counts are not quality scores, and URL/DOI signals do not verify references. The source document's own status and limitations take priority. The concept search is deterministic and alias-based, not an embedding model or neural retrieval.

Future extensions requiring separate work include externally validated literature and patent novelty review, independently assessed claims and evidence, control-level crosswalks, research-impact bibliometrics, and a hosted/authenticated service if required.
