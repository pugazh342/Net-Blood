# PyInstaller spec for Net-Blood single-port app and Windows service.
#
# Build:
#   npm run build
#   .\.venv\Scripts\python.exe -m PyInstaller packaging\netblood.spec --noconfirm
#
# Output (onedir, required by the WiX installer; build script redirects
# PyInstaller's distpath to release\windows\app):
#   release\windows\app\NetBlood\NetBlood.exe
#   release\windows\app\NetBlood\_internal\...

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

block_cipher = None
root = Path(SPECPATH).resolve().parent
frontend = root / "dist"

datas = []

# Bundle only the built frontend assets.  Do not bundle the whole dist/
# directory: it also contains PyInstaller output (NetBlood.exe/NetBlood/).
for filename in ("index.html", "favicon.svg"):
    source = frontend / filename
    if source.is_file():
        datas.append((str(source), "dist"))

assets = frontend / "assets"
if assets.is_dir():
    datas.append((str(assets), "dist/assets"))

config_example = root / "config.example.toml"
if config_example.is_file():
    datas.append((str(config_example), "."))

saved_models = root / "saved_models"
if saved_models.is_dir():
    datas.append((str(saved_models), "saved_models"))

hiddenimports = []
hiddenimports += collect_submodules("ai_engine")
hiddenimports += collect_submodules("uvicorn")
hiddenimports += [
    "win32service",
    "win32serviceutil",
    "win32event",
    "win32api",
    "win32con",
    "win32timezone",
    "servicemanager",
]

excludes = [
    # Optional heavyweight ML backend. The default package uses XGBoost/scikit
    # and the transparent demo fallback; DNN/Postgres variants are built separately.
    "tensorflow",
    "tensorboard",
    "keras",
    "psycopg",
    # Test-only packages are not needed by the shipped application.
    "pytest",
    "httpx",
]

a = Analysis(
    [str(root / "run_app.py")],
    pathex=[str(root)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="NetBlood",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="NetBlood",
)
