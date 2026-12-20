# License Compliance — GRIM Network Intelligence Engine

## GRIM's own code: MIT

All original GRIM Network code is MIT-licensed,
Copyright (c) 2026 MirzaCyberHub (Usman Mirza). Anyone may use, modify and
reupload it, provided the copyright/credit notice is retained. See `LICENSE`.

## Nmap: adapter-only, never bundled

Nmap is licensed under the **Nmap Public Source License (NPSL) v0.95**, a
GPLv2-based copyleft license with additional terms. GRIM Network's posture is
designed to stay clearly outside NPSL copyleft/OEM obligations:

- **No Nmap source code** is copied, modified or redistributed in this project.
- **No Nmap binary** is bundled, and GRIM **never auto-downloads or installs**
  Nmap.
- **No Nmap data files** are redistributed — in particular not
  `nmap-os-db`, `nmap-service-probes`, or NSE scripts.
- The optional adapter only **invokes a copy of Nmap that the end user
  installed themselves** (e.g. from their Linux distribution) and parses its
  output. This frontend/parser use of an end-user-installed copy is the use
  case the NPSL's official annotation carve-out is intended to cover.
- If you install Nmap, it remains under the NPSL; your obligations for that
  copy are between you and the Nmap Project.

Consequences of this posture, accepted by design: features that would require
bundling Nmap data files (full OS fingerprint DB matching, full service-probe
parity, NSE script library) are **unsupported or adapter-only**, never
reimplemented by copying upstream data. See COMPATIBILITY_MATRIX.md.

## Trademark / affiliation

GRIM Network Intelligence Engine is an independent project by MirzaCyberHub.
It is **not** Nmap, is not affiliated with or endorsed by the Nmap Project,
and makes no claim on the Nmap trademark. "Nmap-compatible" describes
functional/CLI overlap measured in the compatibility matrix — nothing more.

## Other dependencies

v0.1.0 has **zero runtime dependencies** beyond the Python 3.10+ standard
library (PSF License). Build uses setuptools (MIT) at build time only.
Any future dependency must be inventoried here with name, version, license
and provenance before integration; unlicensed or incompatible code is never
integrated.
