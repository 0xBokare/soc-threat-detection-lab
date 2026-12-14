[Project index](README.md) · [Audit](reports/repository-audit.md)

# Security and evidence handling

This is a public record of authorized exercises. Only run tests on isolated systems you own or have explicit permission to assess. No production support or automatic response is provided. Review scripts and examples before use. Keep packages maintained and follow vendor advisories.

## Reporting exposure

Use GitHub's private vulnerability reporting option in the Security tab if enabled. Otherwise use a private contact channel on the [maintainer profile](https://github.com/0xBokare) to request a secure handoff. Provide a path, commit and brief impact summary. Do not post secrets, unredacted captures or private logs in an issue. For a real credential exposure, revoke or rotate it immediately, review access and coordinate cleanup of history and copies.

## Publication boundary

Keep original media, complete exports, installation archives, account secrets, enrollment files and backups outside the checkout. Restrict private evidence access, record collection times and hash originals before editing a copy. Review pixels, browser tabs, metadata, command arguments, global addresses, MAC addresses and personal details. Recheck the rendered publication and hash any derivative. A Git ignore rule cannot protect tracked material.

Private lab addresses, the lab account spelling, machine names, process identifiers, timestamps and alert IDs support cross-source analysis. Setup images also expose version information, a masked login field and incidental desktop context. Five setup captures with global addresses or hardware identifiers were withheld. See the [setup inventory](screenshots/README.md). Avoid capturing unrelated windows in future.

### Historical redaction

[Case 002, client session](investigations/02-ssh-authentication-failures/evidence/04-client-session.png) came from `scenario-3/4.png`. Before initial publication, ImageMagick masked the global IPv6 address with an opaque black rectangle from (104, 110) through (412, 124) and stripped metadata. The private IPv4 address remains visible. The original stays outside Git.

| Copy | SHA-256 |
|---|---|
| Original PNG | `c627fbfd9c4b9609eff469e1ba0f370c9e9f249a3403d91042970a65d8ff4047` |
| Published PNG | `5094402e779559b60ce5cd4fe8e8a10ad20eb7c768e0fb91afec32c97f241931` |

The [manifest](validation/evidence-manifest.csv) covers the published copies, including reformatted alert JSON. It cannot establish original log authenticity or completeness. Preserve the historical CSV. Record any future transformations, reason and both hashes in a separately reviewed change. The portfolio upgrade leaves the archived files intact.

## Third-party material

The [MIT license](LICENSE) covers the author's original work. Vendor UI captures, documentation excerpts, names and marks remain subject to their owners' terms. Links credit Wazuh, OISF, Microsoft, Oracle and MITRE in the relevant chapters. The repository does not distribute operating system images, installers, proprietary binaries or complete vendor rule packs. Check permissions separately before redistributing third-party material.
