# Examination methodology

## Recorded examination (December 5–8, 2026)

1. Verify source and working-copy sizes, MD5 and SHA-256. The recorded Step 78 audit found 24 matching checks (8 files × 3 checks); this audit preceded the follow-up steganographic recovery.
2. Examine the network captures offline, reconstruct selected FTP transfers and extract HTTP image objects. Examine the USB image's FAT16 structures and unallocated space. Validate candidate JPEG and GIF structures and decode recovered images.
3. Remove binary duplicates and visually equivalent thumbnails. Do not count an encrypted archive entry a second time when it corresponds to a carved image based on matching size and CRC32; that is corroboration, not proof of SHA-256 identity.
4. Review a published steganography lead. The legacy JPSeek 0.3 attempt failed; Rev 0.51 produced a readable 41,305-byte JPEG from carrier U004. The successful extraction was repeated in Windows Sandbox and produced the same SHA-256. The carrier offset is not the byte offset of the hidden JPEG.
5. Preserve the output separately; verify full image decoding, size, hash and visual distinctness. Update the inventory and exhibit. The recorded final inventory contained nine image records and 695,221 total image bytes.

## New reproduction utility

The included program independently checks the four archive entries, then reconstructs the four selected network images by known packet ranges and TCP port direction. It reads the four known USB image ranges directly from the archive's disk image entry. This is targeted recovery using validated locators, not a blind signature search. It is restricted to this specific classic Ethernet/IPv4 TCP PCAP format and the supplied evidence baselines. HTTP reconstruction supports the case's unencoded Content-Length response bodies. Sequence wraparound, other capture formats, arbitrary fragmentation and encrypted traffic are not supported.

R009 is validated only when supplied as a local file. The script neither downloads nor runs JPSeek, and does not recreate the prior steganographic extraction. It never accesses live investigated systems, parses login secrets or runs evidence executables. The generated exhibit is a display derivative, not the original evidence or the registered historical exhibit; its hash will differ.

## Evidence controls

Keep originals and working copies separate. The source archive is read-only in the utility. Output must be a new directory. Compare final results with local examination records. Hash matches establish byte consistency, not pre-acquisition authenticity. Record timestamps and tool versions locally; distinguish observed facts from interpretations. Preserve the original Step 77 and Step 96 inventories separately from this portable manifest.
