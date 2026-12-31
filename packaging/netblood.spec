# PyInstaller spec for Net-Blood single-port app.
# Build:
#   pip install pyinstaller
#   npm run build
#   pyinstaller packaging/netblood.spec
from pathlib import Path

block_cipher = None
root = Path(SPECPATH).resolve().parent

datas = []
for p in ['dist', 'config.example.toml', 'saved_models']:
    d = root / p
    if d.exists():
        datas.append((str(d), p))

a = Analysis(
    [str(root / 'run_app.py')],
    pathex=[str(root)],
    binaries=[],
    datas=datas,
    hiddenimports=['uvicorn.logging', 'uvicorn.loops.auto', 'uvicorn.protocols.http.auto', 'uvicorn.protocols.websockets.auto'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='NetBlood',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
)
