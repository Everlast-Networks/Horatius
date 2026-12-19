#!/usr/bin/env python3
"""Check fresh installation choices without changing installed software."""

import os
from pathlib import Path
import subprocess
import tempfile

BASE = Path(__file__).resolve().parents[1]
CTL = BASE / "bin/en-horatiusctl"


def main():
    source = (BASE / "scripts/install.sh").read_text()
    fragment = source[source.index("catalogue=/etc/"):source.index("# All configuration checks")]
    fragment = fragment.replace("catalogue=/etc/en-horatius/models", 'catalogue="$FIXTURE/models"')
    choices = subprocess.check_output([CTL, "models", BASE / "models"], text=True).splitlines()
    assert choices[:2] == ["v1", "v2"] and any(choice.startswith("ml-horatius-v2_3-prototype.json@") for choice in choices)
    defaults = subprocess.check_output([CTL, "defaults"], text=True)
    assert 'model_version = "v1"' in defaults
    with tempfile.TemporaryDirectory() as directory:
        conf = Path(directory) / "test.conf"
        conf.write_text(defaults)
        for entry in [*choices, "../bad.json", ""]:
            name = entry.partition("@")[0]
            env = dict(os.environ, BASE=str(BASE), FIXTURE=directory, CONF=directory+"/absent",
                       selection=name, upgrade="0")
            command = 'set -eu; fail() { exit 17; }\n' + fragment + '\nprintf "%s" "$selected"'
            check = subprocess.run(["bash", "-c", command], env=env, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True)
            if entry == "../bad.json":
                assert check.returncode == 17
                continue
            assert check.returncode == 0 and check.stdout == entry, check.stderr
            policy = "direct automatic on observe observe observe bundled week " + (entry or "v1") + " off"
            raw = subprocess.check_output([CTL, "-config", conf, "setup-render", "default", policy], text=True)
            assert f'model_version = "{entry or "v1"}"' in raw
    print("PASS catalogue selection, saved pins and V1 defaults.")


if __name__ == "__main__":
    main()
