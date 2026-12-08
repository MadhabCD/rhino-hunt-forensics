"""Offline, case-specific recovery and validation for the supplied Rhino Hunt archive.

This is a new reproducibility utility, not the original examination scripts.
It does not decode authentication fields, execute evidence or download tools.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import io
import json
import struct
import zipfile
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont, ImageOps

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'

def read_csv(name):
    with (DATA / name).open(encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f))

def hashes(data):
    return hashlib.md5(data).hexdigest(), hashlib.sha256(data).hexdigest()

def audit_archive(z):
    results = []
    for row in read_csv('source_manifest.csv'):
        name = row['filename']
        if z.namelist().count(name) != 1:
            raise ValueError(f'Missing or ambiguous evidence entry: {name}')
        md5, sha = hashlib.md5(), hashlib.sha256()
        length = 0
        with z.open(name) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                length += len(chunk)
                md5.update(chunk); sha.update(chunk)
        ok = (length == int(row['size_bytes']) and md5.hexdigest() == row['md5']
              and sha.hexdigest() == row['sha256'])
        results.append({'filename': name, 'size_bytes': length, 'md5': md5.hexdigest(),
                        'sha256': sha.hexdigest(), 'match': ok})
    if not all(r['match'] for r in results):
        raise ValueError('Source evidence mismatch; recovery stopped.')
    return results

def tcp_segments(pcap, start, end, src_port, dst_port):
    """Select one known payload direction; classic little-endian Ethernet PCAP only."""
    if len(pcap) < 24 or pcap[:4] != b'\xd4\xc3\xb2\xa1' or struct.unpack_from('<I', pcap, 20)[0] != 1:
        raise ValueError('Unsupported capture: expected classic Ethernet PCAP')
    pos, frame = 24, 0
    peers = set()
    segments = []
    while pos < len(pcap) and frame < end:
        if pos + 16 > len(pcap): raise ValueError('Truncated record header')
        _, _, caplen, _ = struct.unpack_from('<IIII', pcap, pos)
        pos += 16
        if pos + caplen > len(pcap): raise ValueError('Truncated record')
        packet = pcap[pos:pos+caplen]; pos += caplen; frame += 1
        if frame < start or len(packet) < 34 or packet[12:14] != b'\x08\x00': continue
        ip = packet[14:]
        if ip[0] >> 4 != 4 or ip[9] != 6: continue
        ihl = (ip[0] & 15) * 4
        total = int.from_bytes(ip[2:4], 'big')
        if ihl < 20 or total < ihl+20 or total > len(ip): continue
        tcp = ip[ihl:total]
        sp, dp, seq = struct.unpack_from('!HHI', tcp)
        if (sp, dp) != (src_port, dst_port): continue
        if int.from_bytes(ip[6:8], 'big') & 0x3fff: raise ValueError('Fragmented IP packet')
        off = (tcp[12] >> 4) * 4
        if off < 20 or off > len(tcp): raise ValueError('Invalid TCP header')
        payload = tcp[off:]
        if payload:
            peers.add((ip[12:16], ip[16:20]))
            segments.append((seq, payload))
    if len(peers) != 1 or not segments:
        raise ValueError('Expected exactly one payload direction')
    return segments

def reassemble(segments):
    """Sequence-order reconstruction. Reject gaps and conflicting overlaps."""
    ordered = sorted(segments, key=lambda s: s[0])
    if not ordered: raise ValueError('No TCP data')
    origin = ordered[0][0]; result = bytearray()
    for seq, payload in ordered:
        offset = seq - origin
        if offset > len(result): raise ValueError('TCP sequence gap')
        overlap = min(len(payload), len(result) - offset)
        if result[offset:offset+overlap] != payload[:overlap]:
            raise ValueError('Conflicting TCP overlap')
        result.extend(payload[overlap:])
    return bytes(result)

def http_body(payload):
    header, sep, body = payload.partition(b'\r\n\r\n')
    if not sep or not header.startswith(b'HTTP/1.'):
        raise ValueError('Missing HTTP response header')
    status = header.split(b'\r\n', 1)[0].split()
    if len(status) < 2 or status[1] != b'200': raise ValueError('Unexpected HTTP status')
    fields = {}
    for line in header.split(b'\r\n')[1:]:
        k, sep, v = line.partition(b':')
        if sep: fields[k.lower().strip()] = v.strip()
    if b'transfer-encoding' in fields or fields.get(b'content-encoding', b'identity').lower() != b'identity':
        raise ValueError('Encoded HTTP body not supported')
    if b'content-length' not in fields or int(fields[b'content-length']) != len(body):
        raise ValueError('HTTP Content-Length mismatch')
    return body

def image_record(data, row):
    md5, sha = hashes(data)
    if len(data) != int(row['size_bytes']): raise ValueError(f"Size mismatch: {row['image_id']}")
    if row['sha256'] and sha != row['sha256']: raise ValueError(f"SHA-256 mismatch: {row['image_id']}")
    with Image.open(io.BytesIO(data)) as img:
        img.load()
        if (img.width, img.height) != (int(row['width']), int(row['height'])):
            raise ValueError(f"Dimensions mismatch: {row['image_id']}")
        if img.format != row['format'] or getattr(img, 'n_frames', 1) != 1:
            raise ValueError(f"Unexpected format/frames: {row['image_id']}")
    return {**row, 'md5': md5, 'sha256': sha, 'decoder_status': 'PASS'}

def recover(archive, output, ninth=None):
    rows = read_csv('image_manifest.csv')
    if output.exists(): raise FileExistsError(f'Choose a new output directory: {output}')
    records, artifacts = [], {}
    with zipfile.ZipFile(archive) as z:
        audit = audit_archive(z)
        pcaps = {n: z.read(n) for n in ('rhino.log', 'rhino2.log')}
        with z.open('RHINOUSB.dd') as usb:
            for row in rows:
                method = row['method']
                if method == 'steganography':
                    if ninth is None: continue
                    data = ninth.read_bytes()
                elif method == 'carving':
                    usb.seek(int(row['carrier_or_file_offset']))
                    data = usb.read(int(row['size_bytes']))
                else:
                    data = reassemble(tcp_segments(pcaps[row['source_file']], int(row['frame_start']), int(row['frame_end']), int(row['src_port']), int(row['dst_port'])))
                    if method == 'http': data = http_body(data)
                    elif method != 'ftp': raise ValueError('Unknown method')
                record = image_record(data, row)
                if any(r['sha256'] == record['sha256'] for r in records): raise ValueError('Exact duplicate detected')
                records.append(record); artifacts[row['output_filename']] = data
    output.mkdir(parents=True)
    for filename, data in artifacts.items(): (output / filename).write_bytes(data)
    with (output / 'inventory.csv').open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0])); writer.writeheader(); writer.writerows(records)
    summary = {'source_audit': audit, 'validated_images': len(records), 'total_image_bytes': sum(int(r['size_bytes']) for r in records),
               'unique_sha256': len({r['sha256'] for r in records}), 'ninth_imported': ninth is not None,
               'visual_uniqueness': 'Manual review required; hash comparison alone does not establish visual uniqueness.'}
    (output / 'audit.json').write_text(json.dumps(summary, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))
    return records

def exhibit(artifact_dir, output):
    if output.exists(): raise FileExistsError(f'Choose a new output file: {output}')
    with (artifact_dir / 'inventory.csv').open(encoding='utf-8', newline='') as f: rows = list(csv.DictReader(f))
    if len(rows) not in (8, 9): raise ValueError('Expected eight or nine validated image records')
    canvas = Image.new('RGB', (1800, 1720), 'white'); draw = ImageDraw.Draw(canvas)
    try:
        heading = ImageFont.truetype('DejaVuSans-Bold.ttf', 40); body = ImageFont.truetype('DejaVuSans.ttf', 24)
    except OSError:
        heading = ImageFont.load_default(size=40); body = ImageFont.load_default(size=24)
    draw.text((35, 25), 'RECOVERED RHINOCEROS IMAGES', font=heading, fill='black')
    draw.text((35, 82), f'{len(rows)} image artifacts | Display copies; visual review required', font=body, fill='black')
    for i, row in enumerate(rows):
        path = artifact_dir / row['output_filename']
        image_record(path.read_bytes(), row)
        x, y = 30+(i%3)*580, 135+(i//3)*520
        draw.rectangle((x,y,x+570,y+500), outline='gray', width=2)
        with Image.open(path) as img:
            image = ImageOps.contain(img.convert('RGB'), (530,365))
        canvas.paste(image, (x+(570-image.width)//2,y+10+(365-image.height)//2))
        draw.text((x+15,y+385), f"{row['image_id']} | {row['artifact_id']}", font=body, fill='black')
        draw.text((x+15,y+425), f"{row['evidence_id']} | {row['source_file']}", font=body, fill='black')
        draw.text((x+15,y+460), f"{row['width']} x {row['height']} | {int(row['size_bytes']):,} bytes", font=body, fill='black')
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as f: canvas.save(f, format='PNG', dpi=(300,300))
    print(f'Exhibit: {output}; SHA-256: {hashes(output.read_bytes())[1]}')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    a = subs.add_parser('audit'); a.add_argument('--archive', type=Path, required=True)
    r = subs.add_parser('recover'); r.add_argument('--archive', type=Path, required=True); r.add_argument('--output', type=Path, required=True); r.add_argument('--ninth', type=Path)
    e = subs.add_parser('exhibit'); e.add_argument('--artifacts', type=Path, required=True); e.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'audit':
        with zipfile.ZipFile(args.archive) as z: print(json.dumps(audit_archive(z), indent=2))
    elif args.command == 'recover': recover(args.archive, args.output, args.ninth)
    else: exhibit(args.artifacts, args.output)

if __name__ == '__main__': main()
