import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from disktrace.core import scan,compare,load_snapshot,save_json,FileEntry,Snapshot,Cancelled,size_text
from disktrace.cli import describe


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)/"test files"
        self.root.mkdir()
    def tearDown(self):
        self.temp.cleanup()
    def test_sizes_nested_and_unicode(self):
        (self.root/"тест").mkdir()
        (self.root/"тест"/"a.bin").write_bytes(b"abc")
        (self.root/"z").write_bytes(b"")
        s=scan(self.root)
        self.assertEqual(s.total_bytes,3)
        self.assertEqual(set(s.files),{"тест/a.bin","z"})
        self.assertEqual(s.errors,[])
    def test_hash_explicit(self):
        f=self.root/"a";f.write_bytes(b"abc")
        self.assertIsNone(scan(self.root).files["a"].sha256)
        self.assertEqual(scan(self.root,hash_limit=3).files["a"].sha256,hashlib.sha256(b"abc").hexdigest())
        self.assertIsNone(scan(self.root,hash_limit=2).files["a"].sha256)
    def test_growth(self):
        f=self.root/"a";f.write_bytes(b"a")
        first=scan(self.root);f.write_bytes(b"abcdefgh")
        r=compare(first,scan(self.root))
        self.assertEqual(r["observed_growth_bytes"],7)
        self.assertEqual(r["changes"][0]["change"],"grew")
        self.assertEqual(r["changes"][0]["attribution"],"unknown")
    def test_add_remove_shrink(self):
        (self.root/"removed").write_bytes(b"abc")
        (self.root/"shrank").write_bytes(b"abc")
        first=scan(self.root)
        (self.root/"removed").unlink()
        (self.root/"shrank").write_bytes(b"a")
        (self.root/"new").write_bytes(b"abcdef")
        r=compare(first,scan(self.root))
        self.assertEqual(r["observed_growth_bytes"],6)
        self.assertEqual(r["observed_shrink_bytes"],5)
        self.assertEqual(r["net_bytes"],1)
        self.assertIn("new",describe(r))
    def test_same_size_content_hash(self):
        f=self.root/"file";f.write_bytes(b"abc")
        b=scan(self.root,hash_limit=10)
        before=f.stat();f.write_bytes(b"def")
        os.utime(f,ns=(before.st_atime_ns,before.st_mtime_ns))
        a=scan(self.root,hash_limit=10)
        self.assertEqual(compare(b,a)["changes"][0]["change"],"content changed")
    def test_no_change(self):
        (self.root/"a").write_bytes(b"abc")
        a=scan(self.root)
        self.assertEqual(compare(a,a)["changes"],[])
    def test_symlink_skips(self):
        target=Path(self.temp.name)/"external";target.mkdir();(target/"secret").write_bytes(b"123")
        try: (self.root/"link").symlink_to(target,target_is_directory=True)
        except (OSError,NotImplementedError):self.skipTest("symlink not available")
        s=scan(self.root)
        self.assertEqual(s.skipped_links,1)
        self.assertEqual(s.files,{})
        with self.assertRaises(ValueError):scan(self.root/"link")
    def test_real_file_root_rejected(self):
        f=self.root/"x";f.touch()
        with self.assertRaises(ValueError):scan(f)
    def test_entry_limit_incomplete(self):
        for i in range(3):(self.root/str(i)).touch()
        s=scan(self.root,max_entries=1)
        self.assertEqual(len(s.files),1)
        self.assertTrue(s.errors)
    def test_cancel(self):
        with self.assertRaises(Cancelled):scan(self.root,cancel=lambda:True)
    def test_open_observation_local_linux(self):
        if not sys.platform.startswith("linux"): self.skipTest("Linux process open handle test")
        f=self.root/"a"
        with f.open("wb") as stream:
            stream.write(b"abc");stream.flush()
            s=scan(self.root,observe=True)
            hints=s.open_handles.get("a",[])
            self.assertTrue(any(x["pid"]==os.getpid() for x in hints),hints)
            self.assertTrue(any(x["handle"]=="writable" and x["pid"]==os.getpid() for x in hints),hints)
    def test_no_source_changes(self):
        f=self.root/"a";f.write_bytes(b"abc")
        st=f.stat()
        scan(self.root,hash_limit=10)
        self.assertEqual(f.read_bytes(),b"abc")
        self.assertEqual(st.st_mtime_ns,f.stat().st_mtime_ns)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.first=Snapshot("root","first",{"file":FileEntry(10,1)},[])
    def test_incomplete_removal_unknown(self):
        after=Snapshot("root","after",{},["denied"])
        r=compare(self.first,after)
        self.assertFalse(r["coverage_complete"])
        self.assertIsNone(r["net_bytes"])
        self.assertIsNone(r["changes"][0]["delta_bytes"])
        self.assertEqual(r["changes"][0]["change"],"not observed")
    def test_incomplete_baseline_add_unknown(self):
        r=compare(Snapshot("root","start",{},["denied"]),self.first)
        self.assertIsNone(r["changes"][0]["delta_bytes"])
    def test_handles_do_not_claim_writer(self):
        after=Snapshot("root","after",{"file":FileEntry(20,1)},[],open_handles={"file":[{"name":"app","pid":123,"created":10,"handle":"writable"}]})
        r=compare(self.first,after)["changes"][0]
        self.assertEqual(r["attribution"],"unknown")
        self.assertEqual(r["open_handle_observations"][0]["observed"],"after")
    def test_same_root_required(self):
        with self.assertRaises(ValueError):compare(self.first,Snapshot("other","t",{},[]))
    def test_export_and_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"snapshot.json"
            save_json(self.first.json(),p)
            self.assertEqual(load_snapshot(p),self.first)
            with self.assertRaises(FileExistsError):save_json({"overwrite":True},p)
    def test_reject_bad_entry(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"snapshot.json"
            raw=self.first.json();raw["files"]={"../evil":{"size":1,"mtime_ns":1}}
            save_json(raw,p)
            with self.assertRaises(ValueError):load_snapshot(p)
    def test_format(self):
        self.assertEqual(size_text(1024),"1.0 KiB")
        self.assertEqual(size_text(-1024),"-1.0 KiB")
        self.assertEqual(size_text(None),"unknown")


class CliTests(unittest.TestCase):
    def test_snapshot_compare_actual(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);folder=p/"input";folder.mkdir()
            (folder/"a").write_bytes(b"1")
            def cmd(*args):
                return subprocess.run([sys.executable,"-m","disktrace",*map(str,args)],capture_output=True,text=True,timeout=10)
            before=p/"before.json";after=p/"after.json";report=p/"report.json"
            self.assertEqual(cmd("snapshot",folder,before).returncode,0)
            (folder/"a").write_bytes(b"12345")
            self.assertEqual(cmd("snapshot",folder,after).returncode,0)
            x=cmd("compare",before,after,"--output",report)
            self.assertEqual(x.returncode,0,x.stderr)
            self.assertEqual(json.loads(report.read_text())["net_bytes"],4)
    def test_watch_actual_growth(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);folder=p/"input";folder.mkdir();report=p/"growth.json"
            (folder/"a").write_bytes(b"1")
            proc=subprocess.Popen([sys.executable,"-m","disktrace","watch",str(folder),"--seconds","0.5","--output",str(report)],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                self.assertIn("Baseline ready",proc.stdout.readline())
                (folder/"a").write_bytes(b"1234")
                out,err=proc.communicate(timeout=10)
                self.assertEqual(proc.returncode,0,err)
                self.assertEqual(json.loads(report.read_text())["net_bytes"],3)
            finally:
                if proc.poll() is None:proc.kill();proc.communicate()

if __name__=="__main__":unittest.main()
