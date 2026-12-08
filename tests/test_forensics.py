import io
import unittest
from PIL import Image
from src.forensics import reassemble, http_body, image_record, hashes, tcp_segments, read_csv

class TestForensics(unittest.TestCase):
    def test_reassembly_out_of_order(self):
        self.assertEqual(reassemble([(103,b'def'),(100,b'abc'),(102,b'cd')]), b'abcdef')
    def test_duplicate_retransmission(self):
        self.assertEqual(reassemble([(100,b'abc'),(100,b'abc')]), b'abc')
    def test_gap_rejected(self):
        with self.assertRaisesRegex(ValueError,'gap'): reassemble([(1,b'a'),(3,b'b')])
    def test_conflict_rejected(self):
        with self.assertRaisesRegex(ValueError,'overlap'): reassemble([(1,b'ab'),(2,b'x')])
    def test_http_body(self):
        self.assertEqual(http_body(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc'),b'abc')
    def test_http_size_mismatch(self):
        with self.assertRaises(ValueError): http_body(b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc')
    def test_bad_capture(self):
        with self.assertRaises(ValueError): tcp_segments(b'bad',1,2,80,2000)
    def test_image_validation(self):
        f=io.BytesIO(); Image.new('RGB',(8,6)).save(f,format='JPEG'); data=f.getvalue()
        row={'image_id':'TEST','size_bytes':str(len(data)),'sha256':hashes(data)[1],'width':'8','height':'6','format':'JPEG'}
        self.assertEqual(image_record(data,row)['decoder_status'],'PASS')
        with self.assertRaisesRegex(ValueError,'SHA-256'): image_record(data,{**row,'sha256':'0'*64})
        with self.assertRaisesRegex(ValueError,'Dimensions'): image_record(data,{**row,'width':'9'})
    def test_manifest_totals(self):
        rows=read_csv('image_manifest.csv')
        self.assertEqual(len(rows),9)
        self.assertEqual(sum(int(r['size_bytes']) for r in rows),695221)
        self.assertEqual(len({r['sha256'] for r in rows}),9)
        self.assertTrue(all(len(r['sha256'])==64 for r in rows))

if __name__=='__main__': unittest.main()
