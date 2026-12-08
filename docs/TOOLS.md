# Tools and provenance

| Tool | Recorded version / use |
|---|---|
| Wireshark / TShark / Capinfos | 4.6.6; offline network analysis |
| Autopsy | 4.22.1; independent USB examination |
| FTK Imager | 4.7.1.2; installed, no finding attributed to its use |
| PowerShell | 5.1.26100.10068; scripting and hashes |
| C# / .NET | custom binary examination and carving |
| Python / Pillow | archive inspection, decoding, validation, exhibit; original versions not recorded |
| WSL / GCC / GNU Make | reported Ubuntu 26.04.1 LTS; GCC 15.2.0; Make 4.4.1 |
| JPSeek 0.3 | failed extraction; source commit 33a11e1bad146f5e9c0d3fe6475812a1cedb9b7e |
| JPSeek Rev 0.51 | successful extraction in isolated Windows Sandbox |
| GnuPG | legacy signature inspection; signature unverified |
| Windows Sandbox / Edge | isolated recovery and local image examination |

## Legacy software provenance (recorded examination)

JPSeek Rev 0.51 executable SHA-256: `ad2c54554a8e7871062c4b3a68fdfadb105f4d922e8ffc997e8a5884c0125f40`.
Outer archive SHA-256: `906e6080dac971acf27b42a1942702dab27ef4e60dbb4dc61077da429c5eeb67`.
Inner archive SHA-256: `a2a488207e121fc28964e4587c8c3714f68a5f74baff2449389eacd1b475a89f`.
Archive CRC and embedded version checks passed; the detached signature was not verified. The original examination reported an obsolete PGP v3 key. No legacy binary is distributed here. Use an institution-approved, isolated environment for any additional examination; do not bypass security protections.

References recorded in the corrected report (not newly verified for this repository):
- Joel-Fah, *Digital Forensics Investigation: The Rhino Hunt Challenge*, GitHub repository `Joel-Fah/rhino-hunt` (external extraction lead).
- `h3xx/jphs` (legacy JPSeek 0.3 source).
- GWDG software archive, `pub/linux/misc/ppdd/` (legacy tool provenance).

This repository's Python reproduction utility is new and separate from these tools.
