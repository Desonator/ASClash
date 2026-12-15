"""Linux integration fixture: run with the tagged listparser helper path."""
import base64
import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading

SECRET = "fixture-only"
AUTH = "Basic " + base64.b64encode(("bootstrap:" + SECRET).encode()).decode()
DATABASE = b"test fixture database (network/cache transaction only)"

class Direct(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_error(403)

class Proxy(Direct):
    def do_GET(self):
        if self.headers.get("Proxy-Authorization") != AUTH or not self.path.endswith("/geosite.dat"):
            self.send_error(407)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(DATABASE)

def main():
    helper = pathlib.Path(sys.argv[1]).resolve()
    with (tempfile.TemporaryDirectory() as temp,
          http.server.ThreadingHTTPServer(("127.0.0.1", 0), Direct) as direct,
          http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as proxy):
        for server in direct, proxy:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        root = pathlib.Path(temp)
        (root / "bin").mkdir()
        ubus = root / "bin/ubus"
        running = root / "running"
        running.write_text(json.dumps({"clash":{"instances":{"main":{"running":True,"pid":os.getpid()}}}}))
        ubus.write_text(f'#!/bin/sh\ncat "{running}"\n')
        ubus.chmod(0o700)
        core = root / "bin/clash"
        bootstrap_log = root / "bootstrap-started"
        core.write_text(f'#!/bin/sh\n: >"{bootstrap_log}"\nexit 1\n')
        core.chmod(0o700)
        settings = root / "settings"
        settings.write_text("PROXY_MODE=redirect_tproxy\n")
        old = root / "config.yaml"
        old.write_text("mode: rule\nlisteners: [{name: Local-Games, listen: 192.168.1.1, type: mixed, port: 7777}]\n")
        original = old.read_bytes()
        candidate = root / "config.yaml.tmp-fixture"
        candidate.write_text(f'geox-url: {{geosite: "http://127.0.0.1:{direct.server_port}/geosite.dat"}}\nrules: ["GEOSITE,avito,DIRECT"]\n')
        env = dict(os.environ, PATH=str(root / "bin") + os.pathsep + os.environ["PATH"])
        def prepare(stage):
            stage.mkdir()
            return subprocess.run([helper, "core-assets", "prepare", root, candidate, settings, stage],
                                  env=env, capture_output=True, text=True)
        blocked = prepare(root / "blocked-stage")
        assert blocked.returncode != 0 and "no verified local" in blocked.stderr, blocked
        assert old.read_bytes() == original
        assert not bootstrap_log.exists()
        old.write_text(f"""mode: rule
listeners:
  - name: asclash-geo-preload
    type: mixed
    listen: 127.0.0.1
    port: {proxy.server_port}
    users:
      - username: bootstrap
        password: {SECRET}
""")
        active = old.read_bytes()
        stage = root / "switch-stage"
        ok = prepare(stage)
        assert ok.returncode == 0, ok
        assert old.read_bytes() == active
        assert not bootstrap_log.exists()
        assert (stage / "GeoSite.dat").read_bytes() == DATABASE
        cache_rel = json.loads((stage / "assets.json").read_text())["geo"]["GeoSite.dat"]
        assert not (root / cache_rel).exists()
        subprocess.run([helper,"core-assets","cache-validated",root,stage],check=True,env=env)
        assert (root / cache_rel).samefile(stage / "GeoSite.dat")
        # Simulate a distinct factory-empty install with supplied local data.
        cold = root / "factory"
        cold.mkdir()
        (cold / "GeoSite.dat").write_bytes(DATABASE)
        running.write_text("{}")
        cold_stage = cold / "first-stage"
        cold_stage.mkdir()
        subprocess.run([helper,"core-assets","prepare",cold,candidate,settings,cold_stage],check=True,env=env)
        assert not (cold / "config.yaml").exists()
        assert (cold_stage / "GeoSite.dat").read_bytes() == DATABASE
        assert not bootstrap_log.exists()
    print("3 preload cases passed: no suitable proxy, named loopback proxy, factory seed")

if __name__ == "__main__":
    main()
