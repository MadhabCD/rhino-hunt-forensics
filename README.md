# Rhino Hunt — Digital Forensics Case Study

Offline network and storage evidence analysis for an educational, simulated forensic investigation. This repository separates the recorded examination from a newly written, case-specific reproduction utility.

**Recorded case outcome:** 9 visually distinct rhinoceros image artifacts, 695,221 bytes. Four were recovered from network traffic, four from USB file carving, and one from JPEG steganography. Meeting a numerical recovery target does not establish individual attribution, possession or guilt.

## Results at a glance

| Source / method | Image IDs | Count | Bytes |
|---|---|---:|---:|
| Network FTP | R001–R002 | 2 | 162,602 |
| Network HTTP | R003–R004 | 2 | 238,328 |
| USB carving | R005–R008 | 4 | 252,986 |
| USB steganography | R009 | 1 | 41,305 |
| **Total (recorded examination)** | | **9** | **695,221** |

**Repository validation:** the new Python utility was tested on the locally supplied case archive and independently reproduced R001–R008 (653,916 bytes), with all four source entries matching their reference sizes, MD5 and SHA-256 values. R009 was recovered and validated during the original examination; its actual JPEG is not bundled here. To validate the ninth image in this utility, provide your locally preserved `R009_U004_Steganography.jpg`. The utility does not independently perform steganographic extraction.

## Repository contents

- `src/forensics.py` — read-only archive audit, targeted TCP reassembly/HTTP body extraction, known-offset USB recovery, optional ninth-image import, inventory and exhibit generation.
- `data/source_manifest.csv` — evidence baselines; all four were rechecked against the supplied archive.
- `data/image_manifest.csv` — nine image records, source locators, dimensions, sizes and SHA-256 values. R001–R008 were rechecked during packaging; R009 is from the recorded examination.
- `docs/` — methodology, tool provenance, limitations, workflow and release checklist.
- `tests/` — synthetic tests that require no case evidence.
- `.github/workflows/ci.yml` — runs the synthetic tests on GitHub Actions.
- `private/` — ignored local companion folder; not part of the intended Git commit.

## Quick start (Windows PowerShell)

Install Python 3.10+ if needed. From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Keep the instructor-provided case archive and preserved images local. Substitute your actual paths below; never add source evidence to Git.

```powershell
.\.venv\Scripts\python.exe src/forensics.py audit --archive "D:/DFSC5316_Final/01_Original_Evidence/RHINOS.zip"
```

For the eight directly reproducible images:

```powershell
.\.venv\Scripts\python.exe src/forensics.py recover --archive "D:/DFSC5316_Final/01_Original_Evidence/RHINOS.zip" --output results/eight
```

For all nine, using the already-preserved R009 file:

```powershell
.\.venv\Scripts\python.exe src/forensics.py recover --archive "D:/DFSC5316_Final/01_Original_Evidence/RHINOS.zip" --ninth "D:/DFSC5316_Final/06_Recovered_Images/R009_U004_Steganography.jpg" --output results/nine
.\.venv\Scripts\python.exe src/forensics.py exhibit --artifacts results/nine --output results/Exhibit_A.png
```

Use a new output directory for each run. The program rejects source hash mismatches, gaps or conflicting TCP overlaps, unexpected image sizes/dimensions/formats, and exact image duplicates. It reads the source archive without modifying it. Outputs include image files, `inventory.csv` and `audit.json`. Inspect the exhibit manually: different hashes do not prove visual distinctness.

## Scope, provenance and release

This is a case-specific educational reproduction, not a general-purpose forensic acquisition or carving tool. The original examination used Wireshark/TShark, Autopsy, PowerShell, C#, Python/Pillow and legacy JPSeek. The new utility uses known evidence locators and is not a claim that the original examiner ran this exact code. ChatGPT provided technical guidance, scripts, report drafting and repository preparation.

Keep the repository **private** while assessment is ongoing, and obtain course/institutional permission before making any case-specific solution or report public. No raw packet captures, disk image, recovered image binaries, credentials, external executable, or assignment prompt is committed. The full corrected report is a private companion, not a public case artifact. Third-party images and software have their own rights; no redistribution license is asserted. See [release checklist](docs/RELEASE_CHECKLIST.md).
