# Secure search discovery maintenance

The canonical policy is [publication-policy.json](publication-policy.json). It explicitly lists PUBLIC source files, reviewed Git blob fingerprints and approved portal URLs. The initial fingerprint baseline was created from existing public content, not a formal human security clearance.

The workflow checks source fingerprints, scans for selected credential formats, private keys, emails, private IPv4 addresses, internal hostnames and classification markers, generates discovery artifacts, scans outputs and checks links. Failures block artifact upload and IndexNow. Logs show finding categories and file paths rather than matched values. Notifications also inspect public pages and declared portal dependencies; any failed check blocks the notification batch.

## Human review and publication

1. Review proposed content locally before putting it in a public repository. Never commit sensitive material.
2. Review any changed approved source and its diff. Update only the corresponding Git blob SHA in the policy after authorization (git hash-object path). New pages require explicit PUBLIC classification and policy entry; unlisted pages are not included by the generator.
3. Run the workflow and review generated-discovery artifacts and diffs. Publish approved generated files to main by a human-reviewed commit. GitHub Pages retains its existing branch deployment.
4. If publication is incorrect, revert the affected commit and assess exposure and cache removal. Reverting does not erase Git history or copies.

The checks are heuristic, not a DLP certification. They cannot determine classification, catch all secrets or infer sensitive meaning. Public repositories are already public; this gate controls discovery generation and notification, not all GitHub Pages publication. It does not enforce branch protection, review rules, or prevent manual changes. IndexNow verification keys and search-engine ownership files are intended to be public; they are not included in discovery outputs. No indexing is guaranteed.
