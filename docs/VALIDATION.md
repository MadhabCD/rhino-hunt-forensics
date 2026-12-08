# Package validation

The new repository utility was executed locally against the supplied `RHINOS.zip` during packaging. The four archive entries matched their recorded sizes, MD5 and SHA-256 values. R001–R008 were independently recovered and fully decoded (8 distinct hashes, 653,916 bytes). R003 and R004 hashes in the portable manifest were computed from these reconstructed HTTP payloads. Their original Step 96 CSV hash entries were not available for separate comparison. R009's reference SHA-256 is from the documented local recovery; the actual ninth file was not available to this package's runtime. No new nine-image extraction claim is made.

The test run's machine-readable audit is in `data/reproduction_audit.json`. Nine synthetic unit tests passed, and eight-image exhibit generation completed using Python/Pillow. The GitHub Actions workflow is configured but has not been run remotely.

The corrected PDF is included for local review in `private/` only. It contains display derivatives, not original recovered image files; keep it out of Git. The actual raw evidence, original artifacts, legacy executables and authentication information are intentionally omitted. This repository does not contain the original complete Step 1–96 scripts or records; the included code is a newly tested reproduction utility based on the recorded locators.
