"""VaultGuard: normal launch and an isolated packaging smoke test."""
from __future__ import annotations
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from vaultguard.storage import resolve_app_dir
from vaultguard.ui.app import VaultGuardApp

def main() -> int:
    cli=argparse.ArgumentParser(description="VaultGuard | Portable Password Manager")
    cli.add_argument("--data-dir",help="Optional directory for your vault and backups")
    cli.add_argument("--smoke-test",action="store_true",help="Check first-run UI in an empty temporary folder; opens no vault")
    args=cli.parse_args()
    if args.smoke_test:
        if args.data_dir:
            cli.error("--smoke-test always uses its own empty directory")
        with TemporaryDirectory(prefix="vaultguard-empty-") as name:
            folder=Path(name)
            app=VaultGuardApp(folder)
            try:
                app.withdraw()
                app.update_idletasks()
                view=app._active_view
                ok=(not app.store.exists and not app.store.is_unlocked and
                    view is not None and view._mode=="create" and
                    view.submit_btn.winfo_exists() and not list(folder.iterdir()))
                return 0 if ok else 1
            finally:
                app.destroy()
    app=VaultGuardApp(resolve_app_dir(args.data_dir))
    app.mainloop()
    return 0
if __name__=="__main__":
    raise SystemExit(main())
