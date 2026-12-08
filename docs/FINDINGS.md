# Case findings and limitations

This summary is based on the corrected examination report and recorded outputs. It is a simulated case, not an allegation about a real person.

| Finding | Recorded result |
|---|---|
| Source evidence | Three network captures and one USB image |
| USB filesystem | FAT16; 4,096-byte clusters; 63,287 complete clusters marked free |
| Carved image files | Nine files: seven JPEGs and two GIFs; one JPEG duplicate |
| Directly carved rhinoceros images | Four |
| Network rhinoceros images | Four |
| Additional steganographic image | One, R009, 384 × 256 JPEG, 41,305 bytes |
| Total distinct image artifacts | Nine, including drawings and photographs |
| Total recovered image bytes | 695,221 |

The source examination observed network file activity, a relevant correspondence, and a ZIP-entry/USB-image relationship based on matching uncompressed size and CRC32. The encrypted archive was not decrypted. The account provider, account password, physical location of the missing hard drive and identity of the person controlling the sessions were not established. Disk-management executable metadata did not prove execution. Storage patterns did not establish the exact wiping or formatting operation or intent. The scenario's date and historical capture dates are inconsistent. A numerical image threshold does not establish guilt or individual attribution.

## Ninth image

- Image ID: R009; artifact ID: U004-H01.
- Carrier: U004_Carved.jpg, E004 RHINOUSB.dd; carrier offset 53,375,488; size 415,534 bytes.
- Carrier SHA-256: `8cdb89c6778d3409a80355bf2b9c644c1bf0c5e31c43047080da9ea5a859de07`.
- Recovered SHA-256: `6dbf775b8999a006ffa74c65127e5add64234184bd2f425b2ad644e8c0d19345`.
- Recovered MD5: `87018ef0cfdb91e818d92efeb9c19338`.
- Recorded validation: repeat extraction hash match, JPEG/EXIF header, Pillow full decode, no exact duplicate, visual distinctness.

## Limitations

The carrier/extraction lead was external; the hidden file was locally recovered, not obtained from a solution site. JPSeek Rev 0.51's detached signature could not be verified. Reproducible results support the particular extraction, not general tool certification. The new repo utility has independently reproduced only the first eight images; R009's actual binary must be provided locally. The historic source audit predates follow-up extraction. Neither different hashes nor automated decoding by themselves prove visual uniqueness.
