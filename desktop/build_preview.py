"""Build the isolated read-only macOS GUI slice; never install or launch it."""
import argparse
import hashlib
import json
import pathlib
import plistlib
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output", type=pathlib.Path, required=True)
parser.add_argument("--module-cache", type=pathlib.Path)
args = parser.parse_args()
output = args.output.absolute()
output.mkdir(parents=True, exist_ok=False)
source = pathlib.Path(__file__).resolve().parent
app = output / "AI Engineering OS Preview.app"
binary = app / "Contents/MacOS/AIEngineeringOS"
binary.parent.mkdir(parents=True)
metadata = {
    "CFBundleExecutable": "AIEngineeringOS",
    "CFBundleIdentifier": "org.aiengineeringos.desktop.preview",
    "CFBundleName": "AI Engineering OS Preview",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": "1.1.24",
    "CFBundleVersion": "1",
    "LSMinimumSystemVersion": "13.0",
    "NSHighResolutionCapable": True,
}
(app / "Contents/Info.plist").write_bytes(plistlib.dumps(metadata))
# Swift requires the file containing top-level application code to be named main.swift.
(output / "main.swift").write_bytes((source / "AppMain.swift").read_bytes())
sources = ["CoreInspection.swift", "SourceDelivery.swift", "DeliveryView.swift", "PlansView.swift", "OperationsView.swift", "WorkflowPresentation.swift", "UIVerification.swift", "ReviewedEnvironment.swift"]
command = ["/usr/bin/xcrun", "swiftc", "-swift-version", "5", "-module-cache-path",
           str(args.module_cache.absolute() if args.module_cache else output / "module-cache"), str(source / "CoreInspection.swift"),
           *[str(source / name) for name in sources[1:]], str(output / "main.swift"), "-o", str(binary)]
result = subprocess.run(command, capture_output=True, text=True, timeout=120)
(output / "compile.stdout").write_text(result.stdout)
(output / "compile.stderr").write_text(result.stderr)
(output / "build.json").write_text(json.dumps({"argv": command, "returncode": result.returncode,
    "app": str(app), "installed": False, "launched": False,
    "source_sha256": {name: hashlib.sha256((source / name).read_bytes()).hexdigest()
                      for name in sources + ["AppMain.swift"]},
    "qualification": "Development preview only; native GUI acceptance NOT_RUN."}, indent=2) + "\n")
if result.returncode:
    raise SystemExit("Compilation failed; preserve build evidence at " + str(output))
print(app)
