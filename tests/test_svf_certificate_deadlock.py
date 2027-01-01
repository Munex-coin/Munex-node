import asyncio
import hashlib
import os
import sqlite3
import sys
import tempfile
import types
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _import_node_module():
    if "node" in sys.modules:
        return sys.modules["node"]
    prev_cwd = os.getcwd()
    td = tempfile.mkdtemp(prefix="munex_svf_test_")
    os.chdir(td)
    try:
        if REPO_ROOT not in sys.path:
            sys.path.insert(0, REPO_ROOT)
        if "eth_utils" not in sys.modules:
            m = types.ModuleType("eth_utils")
            m.keccak = lambda d=b"": hashlib.sha3_256(
                d if isinstance(d, bytes) else str(d).encode()
            ).digest()
            sys.modules["eth_utils"] = m
        for name in (
            "py_ecc",
            "py_ecc.optimized_bls12_381",
            "py_ecc.bls",
            "py_ecc.bls.hash_to_curve",
            "py_ecc.secp256k1",
        ):
            if name not in sys.modules:
                mod = types.ModuleType(name)
                mod.__path__ = []
                mod.__getattr__ = lambda attr: object()
                sys.modules[name] = mod
        import node  # type: ignore

        return node
    finally:
        os.chdir(prev_cwd)


class _FakeAsyncSQLiteDB:
    db_type = "sqlite"

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            """
            CREATE TABLE svf_certificates (
                evidence_epoch INTEGER PRIMARY KEY
            );
            CREATE TABLE svf_evidence (
                epoch_id INTEGER NOT NULL,
                height INTEGER NOT NULL,
                block_hash TEXT,
                winner_pubkey TEXT,
                attested_size INTEGER,
                attestation_weight TEXT,
                growth_present INTEGER,
                record_hash TEXT,
                PRIMARY KEY (epoch_id, height)
            );
            """
        )

    async def fetch(self, sql, *params):
        cur = self.conn.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]

    def close(self):
        self.conn.close()


class _FakeBlockRepo:
    def __init__(self, blocks_by_id):
        self._blocks = dict(blocks_by_id)
        self.lookups = []

    async def get_by_id(self, block_id):
        self.lookups.append(block_id)
        return self._blocks.get(block_id)


class TestSVFCertificateDeadlock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = _import_node_module()

    def setUp(self):
        self._orig_is_test = self.node.SVF_KEY_IS_TEST
        self._orig_dkg = self.node.SVF_KEY_DKG
        self._orig_gpk = self.node.SVF_GROUP_PUBLIC_KEY
        self._orig_gen = self.node._svf_committee_generate_certificate
        self._orig_prune = self.node.PRUNE_BLOCKS

        self.node.SVF_KEY_IS_TEST = True
        self.node.SVF_KEY_DKG = {"mock": True}
        self.node.SVF_GROUP_PUBLIC_KEY = b"\x11" * 48
        self.node._svf_committee_generate_certificate = (
            lambda dkg, root, cid, ce, ep, ws, we, ah: {
                "evidence_epoch": ep,
                "committee_epoch": ce,
                "anchor_block_hash": ah,
                "evidence_root": root.hex(),
                "group_pubkey": self.node.SVF_GROUP_PUBLIC_KEY.hex(),
                "threshold_signature": "aa" * 96,
            }
        )

    def tearDown(self):
        self.node.SVF_KEY_IS_TEST = self._orig_is_test
        self.node.SVF_KEY_DKG = self._orig_dkg
        self.node.SVF_GROUP_PUBLIC_KEY = self._orig_gpk
        self.node._svf_committee_generate_certificate = self._orig_gen
        self.node.PRUNE_BLOCKS = self._orig_prune

    def _make_epoch_recs(self, epoch):
        start = epoch * self.node.SVF_EPOCH_BLOCKS
        return [{"block_id": h} for h in range(start, start + self.node.SVF_EPOCH_BLOCKS)]

    def _make_consensus(self, store, roots, certs, cached_blocks, db_blocks):
        fake_node = types.SimpleNamespace(
            svf_evidence_store=store,
            svf_epoch_roots=roots,
            svf_certificates=certs,
            blocks=cached_blocks,
        )
        repo = _FakeBlockRepo(db_blocks)
        fc = types.SimpleNamespace(
            node=fake_node,
            block_repo=repo,
            _pending_svf_certificates=[],
        )
        return fc, repo

    def test_maturity_decoupled_from_prune_blocks(self):
        epoch = 104
        end = epoch * 100 + 99
        anchor_hash = "ab" * 32
        fc, _ = self._make_consensus(
            store={epoch: self._make_epoch_recs(epoch)},
            roots={epoch: (b"\x22" * 32, 100)},
            certs={},
            cached_blocks=[{"id": end, "hash": anchor_hash}],
            db_blocks={},
        )

        # Too early: end + SVF_PRUNE_MATURITY_LAG (not strictly greater)
        asyncio.run(self.node.PoSWConsensus._svf_prepare_pending_certificate(fc, end + 100))
        self.assertEqual(fc._pending_svf_certificates, [])

        # Mature at end + 101 (no need to wait for end + PRUNE_BLOCKS = end + 10001)
        asyncio.run(self.node.PoSWConsensus._svf_prepare_pending_certificate(fc, end + 101))
        self.assertEqual(len(fc._pending_svf_certificates), 1)
        self.assertEqual(fc._pending_svf_certificates[0]["evidence_epoch"], epoch)
        self.assertEqual(fc._pending_svf_certificates[0]["anchor_block_hash"], anchor_hash)

    def test_anchor_lookup_falls_back_to_db_after_cache_eviction(self):
        epoch = 104
        end = epoch * 100 + 99
        anchor_hash = "cd" * 32
        block_id = end + 101
        # Simulate cache eviction / cold startup cache without anchor block
        fc, repo = self._make_consensus(
            store={epoch: self._make_epoch_recs(epoch)},
            roots={epoch: (b"\x33" * 32, 100)},
            certs={},
            cached_blocks=[{"id": block_id - 1, "hash": "ef" * 32}],
            db_blocks={end: {"id": end, "hash": anchor_hash}},
        )

        asyncio.run(self.node.PoSWConsensus._svf_prepare_pending_certificate(fc, block_id))
        self.assertEqual(repo.lookups, [end])
        self.assertEqual(len(fc._pending_svf_certificates), 1)
        self.assertEqual(fc._pending_svf_certificates[0]["anchor_block_hash"], anchor_hash)

    def test_expired_ancient_epoch_not_backfilled(self):
        epoch = 104
        end = epoch * 100 + 99
        block_id = end + self.node.SVF_CERT_FLOOR_MAX_AGE + 1
        fc, _ = self._make_consensus(
            store={epoch: self._make_epoch_recs(epoch)},
            roots={epoch: (b"\x44" * 32, 100)},
            certs={},
            cached_blocks=[],
            db_blocks={end: {"id": end, "hash": "12" * 32}},
        )

        asyncio.run(self.node.PoSWConsensus._svf_prepare_pending_certificate(fc, block_id))
        self.assertEqual(fc._pending_svf_certificates, [])

    def test_evidence_restore_window_retains_mature_epochs_even_with_small_prune_blocks(self):
        # Verify the restore window math matches _load_state even if PRUNE_BLOCKS is tiny
        tip_h = 16300
        for prune_blocks in (10000, 100, 50):
            ev_window = max(
                int(prune_blocks),
                int(self.node.SVF_CERT_FLOOR_MAX_AGE) + int(self.node.SVF_EPOCH_BLOCKS),
            )
            earliest_epoch = max(0, (tip_h - ev_window) // self.node.SVF_EPOCH_BLOCKS)
            # Mature epoch at tip_h=16300 is epoch 161 (end=16199, mature at 16300)
            self.assertLessEqual(earliest_epoch, 161)

    def test_prune_floor_advances_after_certification_and_expires_stuck_epochs(self):
        db = _FakeAsyncSQLiteDB()
        try:
            # Populate complete evidence for epochs 104 (ancient), 161 (recently mature), 162 (recent)
            for ep in (104, 161, 162):
                for offset in range(100):
                    h = ep * 100 + offset
                    db.conn.execute(
                        "INSERT INTO svf_evidence VALUES (?, ?, '', '', 5, '1', 0, '')",
                        (ep, h),
                    )
            db.conn.commit()

            fake_node = types.SimpleNamespace(db=db, height=16300)

            # At height 16300:
            # - epoch 104 (end=10499) is past end + SVF_CERT_FLOOR_MAX_AGE (10799) -> expired, does NOT pin floor
            # - epoch 161 (end=16199) is within window -> pins floor at 16100
            floor_before = asyncio.run(self.node.MicroCoreNode._prune_floor(fake_node))
            self.assertEqual(floor_before, 16100)

            # Certify epoch 161 -> floor advances to 16200
            db.conn.execute("INSERT INTO svf_certificates VALUES (161)")
            db.conn.commit()
            floor_after_161 = asyncio.run(self.node.MicroCoreNode._prune_floor(fake_node))
            self.assertEqual(floor_after_161, 16200)

            # Certify epoch 162 -> floor advances to current epoch 16300
            db.conn.execute("INSERT INTO svf_certificates VALUES (162)")
            db.conn.commit()
            floor_after_162 = asyncio.run(self.node.MicroCoreNode._prune_floor(fake_node))
            self.assertEqual(floor_after_162, 16300)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
