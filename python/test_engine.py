import unittest
from pathlib import Path

from engine import build_chains, concealment, yara_draft


def ref(name):
    return [{"cls": f"Lx/{name};", "where": f"x.{name}.m", "api": "a.b"}]


class Chains(unittest.TestCase):
    def test_precisa_de_todos_os_passos(self):
        found = {"tela": ref("A"), "janela": ref("B"), "rede": ref("C")}
        self.assertEqual(build_chains(found, {}, []), [])
        found["gesto"] = ref("D")
        chains = build_chains(found, {}, [])
        self.assertEqual([c["id"] for c in chains], ["banco"])
        self.assertEqual(chains[0]["steps"][0]["where"], "x.A.m")

    def test_dex_escondido_e_ocultacao(self):
        notes, embedded = concealment([("assets/a.bin", b"dex\n035\0")], {"classes": 1, "short_names": 0})
        self.assertEqual(embedded, ["assets/a.bin"])
        self.assertTrue(notes)

    def test_yara_bloqueado_vira_aviso(self):
        import sys
        from unittest import mock
        from engine import yara_scan
        with mock.patch.dict(sys.modules, {"yara_x": None}):
            hits, note = yara_scan([("a", b"b")], Path(__file__).resolve().parent.parent / "rules")
        self.assertEqual(hits, [])
        self.assertTrue(note.startswith("YARA indisponível"))

    def test_rascunho_yara_compila(self):
        import yara_x
        rule = yara_draft("La/B;", ["http://exemplo.test/a", 'texto "com aspas"', "outra-string-longa"])
        yara_x.compile(rule)


class Protectors(unittest.TestCase):
    def test_dex_com_xor_revela_a_chave(self):
        from protectors import inspect, xor_dex
        plain = b"dex\n035\0" + bytes(200)
        hidden = bytes(b ^ b"K3y!"[i % 4] for i, b in enumerate(plain))
        self.assertEqual(xor_dex(hidden), b"K3y!".hex())
        self.assertIsNone(xor_dex(plain))
        self.assertIsNone(xor_dex(b"\x89PNG" + bytes(200)))
        self.assertTrue(inspect([("assets/a.dat", hidden)], None, [], None)["payloads"])

    def test_casca_de_empacotador(self):
        import os
        from protectors import inspect
        comps = [f"com.x.C{i}" for i in range(8)]
        r = inspect([("assets/p.bin", os.urandom(200_000))], "com.stub.StubApp", comps, {"com.stub.StubApp"})
        self.assertEqual(r["verdict"], "cifrado")
        self.assertEqual(inspect([("lib/arm64-v8a/libjiagu.so", b"x")], None, comps, set(comps))["verdict"], "empacotado")
        self.assertEqual(inspect([("lib/arm64-v8a/libpairipcore.so", b"x")], None, comps, set(comps))["verdict"], "sem sinais")
        self.assertEqual(inspect([("assets/foto.png", b"\x89PNG" + os.urandom(100_000))], None, comps, set(comps))["payloads"], [])

    def test_truques_de_zip(self):
        import tempfile, zipfile
        from protectors import zip_anomalies
        from engine import read_entries
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.apk"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("classes.dex", b"dex\n035\0")
                z.writestr("classes.dex/x", b"1")
            raw = bytearray(p.read_bytes())
            for sig, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
                raw[raw.index(sig) + offset] |= 1
            p.write_bytes(bytes(raw))
            self.assertEqual(len(zip_anomalies(p)), 2)
            self.assertEqual(dict(read_entries([p]))["classes.dex"], b"dex\n035\0")


if __name__ == "__main__":
    unittest.main()
