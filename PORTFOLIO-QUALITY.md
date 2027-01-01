# Research Portfolio Quality Observatory

[Open the live observatory](https://yuval14.github.io/portfolio-quality.html) |
[Workflow runs and audit reports](https://github.com/yuval14/yuval14.github.io/actions/workflows/portfolio-quality.yml)

The central audit covers the eight public repositories in the portfolio. It runs weekly on Monday at 04:37 UTC, when observatory files are changed, and on manual dispatch. The workflow has read-only repository permissions. It never edits source repositories, approves sensitive content, publishes findings automatically, or replaces the existing publication gate, security observatory, or detection-quality checks.

## Ownership map

| Repository | Primary responsibility |
| --- | --- |
| [Artificial Intelligence Cyber Shield](https://github.com/yuval14/Artificial-Intelligence-Cyber-Shield) | AI security, governance, safety, assurance and agent security |
| [Cyber Attribution](https://github.com/yuval14/Cyber-Attribution) | Attribution, evidence evaluation, CTI and research data |
| [Cybersecurity Detection Engineering](https://github.com/yuval14/Cybersecurity-Detection-Engineering) | Detection engineering, operational hunting and detection assurance |
| [AI Security Tooling](https://github.com/yuval14/AI-Security-Tooling) | Practical workbooks, assessment tools and supporting evidence |
| [Managing the Cyber Frontline](https://github.com/yuval14/Managing-the-Cyber-Frontline) | Cyber management and leadership; forthcoming book |
| [Military Strategy Books](https://github.com/yuval14/Military-Strategy-Books) | Bibliography and strategic thought |
| [Profile](https://github.com/yuval14/yuval14) | Portfolio navigation |
| [Research website](https://github.com/yuval14/yuval14.github.io) | Portfolio landing pages, discovery and centralized observatories |

The detailed [cross-repository content ownership map](https://github.com/yuval14/Cybersecurity-Detection-Engineering/blob/main/CONTENT-OWNERSHIP.md) remains authoritative for overlapping AI and detection topics. Prefer navigation links to duplicated substantive content.

## Audit and interpretation

- Inspect tracked UTF-8 Markdown, HTML, JSON, XML, text and citation files. Verify relative paths, known default-branch GitHub targets, project Pages source paths, and static anchors.
- Check the AI Shield research index for indexed file existence, coverage, duplicate paths and matching headline counts. Other repositories retain their own domain-specific checks.
- Flag substantial identical normalized sections across repositories for manual review. This is not semantic duplicate detection.
- External HTTP checks use bounded concurrency (12 workers, at most two per original host), a fixed maximum of 5,000 distinct URLs, no credentials, and validated redirects. Only two consecutive 404/410 outcomes count as confirmed HTTP failures. Transient HTTP 408/425/429/500/502/503/504 and connection/DNS failures are retried within a three-attempt budget; long Retry-After requests are respected by stopping the check. Access denials and policy-invalid destinations are not retried or bypassed. Unresolved outcomes remain inconclusive. Placeholder and credential-bearing URLs are excluded. HTTP success does not validate source quality.
- The external job can be disabled for manual dispatch. An omitted or incomplete external check is not a passing external audit. Detailed artifacts remain attached to the corresponding run for 30 days; the dashboard displays workflow status, not sensitive findings.
- Review and repair the authoritative sources; do not silently delete duplicated material or disable security gates to obtain a passing status. If a publisher has suspended dataset access and its project site is unreliable in CI, link to a verified scholarly description or official archival copy, label it as a related publication rather than a dataset download, retain dataset identity and access restrictions, and record the original availability issue.

## Evidence

The workflow records repository commit fingerprints, generation timestamp, per-repository counters, error and warning records, external check outcomes, duplication candidates, and known limitations. Download the Markdown and JSON files from the run's artifacts. The GitHub job summary provides aggregate numbers. The central observatory is excluded from the search-discovery allowlist; noindex is not access control.

A source-level audit cannot prove that all Pages deployments render correctly, that dynamic anchors work, that an external resource is trustworthy, or that binary workbooks and PDF contents are valid. It is not a security certification.
