"""Build the portable Windows executable from this source folder. No network install."""
from __future__ import annotations
import os,subprocess,sys
from pathlib import Path
APP_NAME = "VaultGuard"
def main():
    root=Path(__file__).resolve().parent
    work=Path(os.environ.get("RELEASE_BUILD_WORK",str(root/"_build"))).resolve()
    dist=Path(os.environ.get("RELEASE_BUILD_DIST",str(root/"dist"))).resolve()
    for p in (work,dist):
        p.mkdir(parents=True,exist_ok=True)
    env=os.environ.copy()
    for name in ("TMP","TEMP","TMPDIR","PYINSTALLER_CONFIG_DIR","PYTHONPYCACHEPREFIX"):
        target=work/("cache" if name=="PYINSTALLER_CONFIG_DIR" else "pycache" if name=="PYTHONPYCACHEPREFIX" else "tmp")
        target.mkdir(exist_ok=True)
        env[name]=str(target)
    env.update(PYTHONDONTWRITEBYTECODE="1",PIP_NO_INDEX="1")
    opts=["--noconfirm","--onefile","--windowed","--noupx","--name",APP_NAME,
          "--distpath",str(dist),"--workpath",str(work/"analysis"),"--specpath",str(work)]
    for mod in ("numpy","scipy","torch","torchvision","cv2","matplotlib","pandas","playwright","selenium","IPython","pytest","notebook","jupyterlab","tensorflow","psutil","sphinx","PyQt5","PyQt6","PySide6","setuptools","test"):
        opts+=["--exclude-module",mod]
    icon=root/"assets"/"vaultguard.ico"
    if not icon.is_file():
        subprocess.run([sys.executable,str(root/"scripts"/"generate_icon.py")],cwd=root,env=env,check=True)
    opts+=["--icon",str(icon),"--add-data",str(icon)+";assets","--collect-data","customtkinter"]
    subprocess.run([sys.executable,"-m","PyInstaller",*opts,str(root/"main.py")],cwd=root,env=env,check=True)
if __name__=="__main__":
    main()
