import tempfile,unittest
from pathlib import Path
from vaultguard.storage import VaultStore,resolve_app_dir

class PortableLayout(unittest.TestCase):
    def test_explicit_folder_and_empty_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp).resolve()
            self.assertEqual(resolve_app_dir(tmp),p)
            store=VaultStore(p)
            self.assertFalse(store.exists)
            self.assertFalse(store.is_unlocked)
            self.assertEqual(store.entries,[])
            self.assertEqual(list(p.iterdir()),[])

if __name__=="__main__":
    unittest.main()
