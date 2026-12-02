import copy
import json
import math
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aap.canonical import jcs_bytes, evidence_bytes, evidence_digest, CryptoUnavailable
from aap.evidence import (event, inspect_journal, manifest_payload, checkpoint_payload,
                          verify_attestation, GENESIS, VERSION, ATTESTATION_VERSION,
                          ANCHOR_VERSION, TRUST_VERSION_12)

NOW = "2026-12-01T10:00:00Z"


class JCSTests(unittest.TestCase):
    def test_golden_and_unicode(self):
        self.assertEqual(jcs_bytes({"z":1e-6,"a":-0.0,"b":1e21}), b'{"a":0,"b":1e+21,"z":0.000001}')
        self.assertEqual(jcs_bytes({"\ue000":1,"\U0001f600":2}).decode(), '{"😀":2,"":1}')

    def test_unsafe_values(self):
        for value in (float("nan"), float("inf"), 2**53, "\ud800", {"\udfff":1}, {1:"x"}):
            with self.assertRaises(ValueError):
                jcs_bytes(value)

    def test_domain_separation(self):
        self.assertNotEqual(evidence_digest("manifest", {"x":1}), evidence_digest("checkpoint", {"x":1}))

    @unittest.skipUnless(shutil.which("node"), "Node reference unavailable")
    def test_cross_language_numbers(self):
        rng = random.Random(1201)
        values = [struct.unpack(">d", rng.getrandbits(64).to_bytes(8,"big"))[0] for _ in range(10000)]
        values = [v for v in values if math.isfinite(v)]
        result = subprocess.run(["node", "-e", "const v=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(JSON.stringify(v.map(x=>JSON.stringify(x))))"], input=json.dumps(values), text=True, capture_output=True, check=True, timeout=15)
        self.assertEqual([jcs_bytes(v).decode() for v in values], json.loads(result.stdout))
        print("AAP-12 binary64 comparison:", len(values))


class EvidenceCryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.keys = []
        for key, role in [("observer","manifest"), ("anchor","checkpoint"), ("observer2","manifest")]:
            private = cls.root / key
            subprocess.run(["/usr/bin/openssl","genpkey","-algorithm","Ed25519","-out",str(private)], check=True, capture_output=True, timeout=5)
            public = subprocess.check_output(["/usr/bin/openssl","pkey","-in",str(private),"-pubout","-outform","DER"], timeout=5)[-32:].hex()
            cls.keys.append(dict(key_id=key,role=role,algorithm="Ed25519",public_key=public,not_before="2026-12-01T00:00:00Z",expires_at="2026-12-02T00:00:00Z"))

    def sign(self, payload, role):
        message = self.root / "message"
        message.write_bytes(evidence_bytes(role,payload))
        signature = subprocess.check_output(["/usr/bin/openssl","pkeyutl","-sign","-rawin","-inkey",str(self.root / payload["key_id"]),"-in",str(message)], timeout=5)
        return {"payload":payload,"signature":signature.hex()}

    def snapshot(self, receipt=True):
        stages = [("adapter_ingress","local"),("identity_verified","verified"),("policy_evaluated","approval_required"),("approval_verified","verified"),("approval_consumed","consumed"),("dispatch_claimed","pending")]
        if receipt:
            stages.append(("dispatch_receipt","synthetic_read"))
        rows=[]; previous=GENESIS; attempt="a"*32; correlation="sha256:"+"1"*64
        for seq,(kind,detail) in enumerate(stages,1):
            row=event(seq,attempt,correlation,kind,detail,"2026-12-01T09:59:00.000000+00:00",previous)
            rows.append(row); previous=row["event_digest"]
        claims={attempt:(correlation,"succeeded" if receipt else "pending","synthetic_read" if receipt else None)}
        return dict(schema_version=VERSION,events=rows,assessment=inspect_journal(rows,claims),legacy_unobserved_count=0)

    def pair(self,snapshot,index,previous,observer="observer"):
        m=self.sign(manifest_payload(snapshot,"journal-1",observer,NOW),"manifest")
        c=self.sign(checkpoint_payload(m,"journal-1","anchor",NOW,index,previous),"checkpoint")
        return dict(manifest=m,checkpoint=c)

    def anchor(self,pair):
        c=pair["checkpoint"]; p=c["payload"]
        return dict(schema_version=ANCHOR_VERSION,journal_id="journal-1",index=p["index"],sequence=p["sequence"],head=p["head"],checkpoint_digest=evidence_digest("checkpoint-envelope",c))

    def setUp(self):
        self.before=self.snapshot(False); self.after=self.snapshot(True)
        self.first=self.pair(self.before,1,GENESIS)
        self.second=self.pair(self.after,2,evidence_digest("checkpoint-envelope",self.first["checkpoint"]),"observer2")
        self.chain=dict(schema_version=ATTESTATION_VERSION,chain=[self.first,self.second])
        self.pin=self.anchor(self.second)
        self.trust=dict(schema_version=TRUST_VERSION_12,journal_id="journal-1",as_of="2026-12-01T09:59:00Z",expires_at="2026-12-01T10:03:00Z",keys=copy.deepcopy(self.keys),revoked_key_ids=[])

    def verify(self,snapshot=None,chain=None,trust=None,anchor=None,now=NOW):
        return verify_attestation(snapshot if snapshot is not None else self.after,chain if chain is not None else self.chain,trust if trust is not None else self.trust,anchor if anchor is not None else self.pin,now)

    def test_two_signatures_and_rotation(self):
        self.assertEqual(self.verify()["status"],"anchored_snapshot")
        self.assertFalse(self.verify()["independent_effects_verified"])

    def test_pending_snapshot_not_clean(self):
        self.assertEqual(self.verify(self.before,dict(schema_version=ATTESTATION_VERSION,chain=[self.first]),anchor=self.anchor(self.first))["status"],"anchored_incomplete")

    def test_rollback_and_truncation(self):
        self.assertFalse(self.verify(self.before)["snapshot_integrity_verified"])
        self.assertFalse(self.verify(self.before,dict(schema_version=ATTESTATION_VERSION,chain=[self.first]))["snapshot_integrity_verified"])

    def test_tampering(self):
        snapshot=copy.deepcopy(self.after)
        snapshot["events"][-1]["detail"]="synthetic_write"
        self.assertEqual(self.verify(snapshot)["status"],"invalid")
        chain=copy.deepcopy(self.chain)
        chain["chain"][1]["checkpoint"]["signature"]="0"*128
        self.assertEqual(self.verify(chain=chain)["status"],"invalid")

    def test_stale_revoked_and_duplicate_keys(self):
        self.assertEqual(self.verify(now="2026-12-01T10:03:00Z")["status"],"invalid")
        trust=copy.deepcopy(self.trust)
        trust["revoked_key_ids"]=["observer"]
        self.assertEqual(self.verify(trust=trust)["status"],"invalid")
        trust=copy.deepcopy(self.trust)
        trust["keys"][1]["public_key"]=trust["keys"][0]["public_key"]
        self.assertEqual(self.verify(trust=trust)["status"],"invalid")

    def test_provider_failure(self):
        with patch("aap.evidence.verify_ed25519",side_effect=CryptoUnavailable):
            self.assertEqual(self.verify()["status"],"operational_error")

    def test_replacement_anchor(self):
        pair=self.pair(self.after,1,GENESIS)
        self.assertEqual(self.verify(chain=dict(schema_version=ATTESTATION_VERSION,chain=[pair]))["status"],"invalid")
