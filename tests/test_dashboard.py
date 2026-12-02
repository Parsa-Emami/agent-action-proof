import base64
import hashlib
import http.client
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, Request

from aap import optional_interfaces as api
import test_local_api as fixtures

ROOT = Path(__file__).resolve().parents[1]


class WorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.LocalAPITests.setUpClass()
        cls.addClassCleanup(fixtures.LocalAPITests.doClassCleanups)

    def setUp(self):
        self.fixture = fixtures.LocalAPITests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.config["credentials"][0]["telemetry"]=True
        self.fixture.path.write_text(json.dumps(self.fixture.config))
        self.server = api.LocalServer(api.load_configuration(self.fixture.path),0,dashboard=True,telemetry=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":0.02})
        self.thread.start()
        self.addCleanup(self.close)

    def close(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    def request(self, path, *, token=None, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1",self.port,timeout=15)
        h = {}
        if token is not None:
            h["Authorization"] = "Bearer " + token
        if body is not None:
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        try:
            connection.request("POST" if body is not None else "GET",path,body,headers=h)
            response = connection.getresponse()
            return response.status,response.read(),dict(response.getheaders())
        finally:
            connection.close()

    def test_assets_opt_in_and_csp(self):
        for route in api.ASSETS:
            status,body,headers = self.request(route)
            self.assertEqual(status,200)
            self.assertTrue(body)
            self.assertIn("default-src 'none'",headers["Content-Security-Policy"])
            self.assertNotIn("'unsafe-inline'",headers["Content-Security-Policy"])
            self.assertNotIn("Access-Control-Allow-Origin",headers)
            self.assertEqual(headers["Cache-Control"],"no-store")
            self.assertNotIn(self.fixture.token.encode(),body)
        self.assertEqual(self.fixture.request("jobs",method="GET")[0],404)
        self.assertEqual(self.request("/dashboard/../dashboard.js")[0],401)

    def test_job_discovery_scoped_no_paths(self):
        self.assertEqual(self.request("/v1/jobs")[0],401)
        status,body,_ = self.request("/v1/jobs",token=self.fixture.restricted)
        self.assertEqual(status,200)
        self.assertEqual(json.loads(body)["jobs"],[{"id":"policy","operation":"policy"}])
        self.assertNotIn(str(self.fixture.root).encode(),body)
        self.assertNotIn(b"token_sha256",body)

    def test_signed_trace_exact_order_and_checkpoint(self):
        status,body,_ = self.request("/v1/trace",token=self.fixture.token,body='{"job":"replay"}')
        self.assertEqual(status,200,body)
        report = json.loads(body)
        schema=json.loads((ROOT/"spec/aap18/dashboard-trace.schema.json").read_text())
        self.assertEqual(set(report),set(schema["required"]))
        self.assertTrue(report["snapshot_integrity_verified"])
        self.assertEqual(report["event_count"],7)
        self.assertEqual(report["checkpoints"],[{"index":1,"sequence":7}])
        self.assertEqual([e["predecessor"] for e in report["events"]],[None,1,2,3,4,5,6])
        self.assertEqual(report["events"][-1]["kind"],"dispatch_receipt")
        self.assertNotIn(b"sha256:",body)
        self.assertNotIn(b"request-1",body)
        self.assertFalse(report["dispatch_authorized"])

    def test_trace_denial_and_tampering(self):
        self.assertEqual(self.request("/v1/trace",token=self.fixture.restricted,body='{"job":"replay"}')[0],403)
        self.assertEqual(self.request("/v1/trace",token=self.fixture.token,body='{"job":"policy"}')[0],403)
        path = self.fixture.root / "replay.json"
        original = path.read_bytes()
        try:
            data = json.loads(original)
            data["snapshot"]["events"][-1]["detail"]="synthetic_write"
            path.write_text(json.dumps(data))
            status,body,_ = self.request("/v1/trace",token=self.fixture.token,body='{"job":"replay"}')
            self.assertEqual(status,422,body)
            report=json.loads(body)
            self.assertFalse(report["snapshot_integrity_verified"])
            self.assertEqual(report["events"],[])
            self.assertEqual(report["checkpoints"],[])
        finally:
            path.write_bytes(original)

    def test_cross_origin_and_browser_headers(self):
        for h in ({"Origin":"http://evil.invalid"},{"Sec-Fetch-Site":"cross-site"},{"Host":"evil.invalid"}):
            self.assertEqual(self.request("/dashboard",headers=h)[0],403)
        h={"Origin":"http://127.0.0.1:"+str(self.port),"Sec-Fetch-Site":"same-origin"}
        self.assertEqual(self.request("/v1/policy",token=self.fixture.token,body='{"job":"policy"}',headers=h)[0],200)
        self.assertEqual(self.request("/v1/policy",token=self.fixture.token,body='{"job":"policy","path":"/tmp/private"}',headers=h)[0],400)

    def test_trace_response_rejects_extra_fields_and_false_predecessor(self):
        _,body,_=self.request("/v1/trace",token=self.fixture.token,body='{"job":"replay"}')
        value=json.loads(body)
        for key,replacement in (("predecessor",99),("detail","private-marker"),("sequence",100)):
            mutated=json.loads(body)
            mutated["events"][1][key]=replacement
            with self.assertRaises(api.ApiError):
                api._validate_trace(json.dumps(mutated).encode(),3)
        value["events"][0]["raw_proof"]="private-marker"
        with self.assertRaises(api.ApiError):
            api._validate_trace(json.dumps(value).encode(),3)

    def test_static_privacy_and_semantic_controls(self):
        html=(ROOT/"aap/dashboard.html").read_text()
        js=(ROOT/"aap/dashboard.js").read_text()
        self.assertNotIn("http://",html)
        self.assertNotIn("https://",html)
        for forbidden in ("innerHTML","outerHTML","insertAdjacentHTML","localStorage","sessionStorage","document.cookie","eval("):
            self.assertNotIn(forbidden,js)
        for identifier in ("token","job","search","sort","simulation-file"):
            self.assertIn('for="'+identifier+'"',html)
        self.assertIn('aria-live="polite"',html)
        self.assertIn('href="#main"',html)


class Browser:
    def __init__(self, driver, chrome):
        self.directory=tempfile.TemporaryDirectory(prefix="aap-browser-")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        self.url="http://127.0.0.1:"+str(port)
        self.opener=build_opener(ProxyHandler({}))
        self.process=subprocess.Popen([driver,"--port="+str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        self.session=None
        try:
            end=time.monotonic()+10
            while True:
                try:
                    self.call("GET","/status")
                    break
                except OSError:
                    if time.monotonic()>end:
                        raise
                    time.sleep(.1)
            options={"binary":chrome,"args":["--headless=new","--no-sandbox","--disable-dev-shm-usage",
                     "--disable-background-networking","--disable-sync","--no-first-run","--no-default-browser-check",
                     "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                     "--user-data-dir="+self.directory.name],
                     "prefs":{"credentials_enable_service":False,"profile.password_manager_enabled":False}}
            value=self.call("POST","/session",{"capabilities":{"alwaysMatch":{"browserName":"chrome","goog:chromeOptions":options}}})
            self.session=value["sessionId"]
        except Exception:
            self.close()
            raise

    def call(self,method,path,body=None):
        data=None if body is None else json.dumps(body).encode()
        request=Request(self.url+path,data=data,method=method,headers={"Content-Type":"application/json"})
        with self.opener.open(request,timeout=20) as response:
            return json.loads(response.read())["value"]

    def cmd(self,method,path,body=None):
        return self.call(method,"/session/"+self.session+path,body)

    def js(self,script,*args):
        return self.cmd("POST","/execute/sync",{"script":script,"args":list(args)})

    def wait(self,script):
        end=time.monotonic()+15
        while time.monotonic()<end:
            if self.js(script):
                return
            time.sleep(.1)
        raise AssertionError("browser condition timeout")

    def size(self,width,height):
        self.cmd("POST","/goog/cdp/execute",{"cmd":"Emulation.setDeviceMetricsOverride",
                  "params":{"width":width,"height":height,"deviceScaleFactor":1,"mobile":False}})

    def screenshot(self):
        return base64.b64decode(self.cmd("GET","/screenshot"))

    def close(self):
        try:
            if self.session:
                self.cmd("DELETE","")
        except Exception:
            pass
        import signal
        try:
            os.killpg(self.process.pid,signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        finally:
            try:
                os.killpg(self.process.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.process.wait(timeout=5)
            self.directory.cleanup()


class BrowserAcceptance(unittest.TestCase):
    def test_browser_workspace_desktop_mobile_and_session(self):
        driver=shutil.which("chromedriver")
        chrome=shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
        if not (driver and chrome):
            if os.environ.get("AAP_REQUIRE_BROWSER")=="1":
                self.fail("Preinstalled Chrome and ChromeDriver required for browser acceptance")
            self.skipTest("Chrome/ChromeDriver unavailable")
        WorkspaceTests.setUpClass()
        self.addCleanup(WorkspaceTests.doClassCleanups)
        workspace=WorkspaceTests()
        workspace.setUp()
        self.addCleanup(workspace.doCleanups)
        try:
            browser=Browser(driver,chrome)
        except TimeoutError:
            browser=Browser(driver,chrome)
        self.addCleanup(browser.close)
        browser.size(1440,900)
        browser.cmd("POST","/url",{"url":"http://127.0.0.1:"+str(workspace.port)+"/dashboard"})
        browser.wait("return document.readyState==='complete' && document.getElementById('connect')")
        browser.js("document.getElementById('token').value=arguments[0];document.getElementById('connect-form').requestSubmit()",workspace.fixture.token)
        browser.wait("return document.getElementById('connection').textContent==='Connected'")
        self.assertEqual(browser.js("return document.getElementById('job-count').textContent"),"6")
        self.assertEqual(browser.js("return document.getElementById('token').value"),"")
        for operation in ("policy","identity","approval","evidence","replay","risk"):
            browser.js("const j=document.getElementById('job');j.value=arguments[0];j.dispatchEvent(new Event('change'));document.getElementById('run').click()",operation)
            browser.wait("return document.getElementById('report-state').textContent.includes('Exit 3')")
            self.assertTrue(browser.js("return document.getElementById('report').textContent.includes('Dispatch disabled')"))
            if operation=="replay":
                browser.js("document.getElementById('run-trace').click()")
                browser.wait("return document.getElementById('timeline').rows.length===7")
                self.assertTrue(browser.js("return document.getElementById('checkpoints').textContent.includes('Signed checkpoint 1')"))
        self.assertEqual(browser.js("return document.querySelectorAll('#heatmap .tile').length"),10)
        browser.js("document.getElementById('search').value='confidence';document.getElementById('search').dispatchEvent(new Event('input'));")
        self.assertEqual(browser.js("return document.getElementById('report-rows').rows.length"),1)
        browser.js("document.getElementById('search').value='';document.getElementById('search').dispatchEvent(new Event('input'));")
        browser.js("const s=document.getElementById('sort');s.value='asc';s.dispatchEvent(new Event('change'))")
        self.assertTrue(browser.js("const r=Array.from(document.querySelectorAll('#report-rows tr td:first-child')).map(x=>x.textContent);return r.every((x,i)=>!i||r[i-1].localeCompare(x)<=0)"))
        browser.js("const s=document.getElementById('sort');s.value='desc';s.dispatchEvent(new Event('change'))")
        self.assertTrue(browser.js("const r=Array.from(document.querySelectorAll('#report-rows tr td:first-child')).map(x=>x.textContent);return r.every((x,i)=>!i||r[i-1].localeCompare(x)>=0)"))
        browser.js("const s=document.createElement('script');s.textContent='window.aapInjected=1';document.body.append(s)")
        self.assertTrue(browser.js("return window.aapInjected===undefined"))
        self.assertTrue(browser.js("return localStorage.length===0 && sessionStorage.length===0 && document.cookie===''"))
        browser.js("document.getElementById('job').focus()")
        self.assertEqual(browser.js("return document.activeElement.id"),"job")
        captures={}
        for label,width,height in (("desktop",1440,900),("mobile",390,844)):
            browser.size(width,height)
            browser.js("window.scrollTo(0,0)")
            time.sleep(.15)
            self.assertTrue(browser.js("return document.documentElement.scrollWidth<=window.innerWidth"),label)
            self.assertTrue(browser.js("return Array.from(document.querySelectorAll('input:not([type=hidden]),select,button')).every(e=>e.getBoundingClientRect().height>=44)"),label)
            first=browser.screenshot()
            self.assertEqual(struct.unpack(">II",first[16:24]),(width,height))
            self.assertEqual(first,browser.screenshot(),"repeat-render visual instability")
            captures[label]=first
            browser.js("document.getElementById('risk').scrollIntoView()")
            time.sleep(.1)
            captures[label+"-risk"]=browser.screenshot()
        if os.environ.get("AAP_REQUIRE_BROWSER")=="1":
            destination=ROOT/"dist/dashboard18"
            destination.mkdir(parents=True,exist_ok=True)
            for name,data in captures.items():
                (destination/(name+".png")).write_bytes(data)
        imported={"schema_version":"aap-security-regression/1","synthetic_only":True,
                  "dispatch_authorized":False,"scenarios":[{"id":"S01","status":"passed",
                  "threat_ids":["T02"],"note":"<img src=x onerror=window.aapInjected=2>"}]}
        script="const input=document.getElementById('simulation-file');const dt=new DataTransfer();dt.items.add(new File([JSON.stringify(arguments[0])],'synthetic.json',{type:'application/json'}));input.files=dt.files;input.dispatchEvent(new Event('change'))"
        browser.js(script,imported)
        browser.wait("return document.getElementById('simulation-state').textContent.includes('UNVERIFIED IMPORT')")
        self.assertEqual(browser.js("return document.querySelectorAll('#coverage .tile').length"),30)
        self.assertEqual(browser.js("return document.getElementById('simulation-rows').rows.length"),1)
        self.assertTrue(browser.js("return window.aapInjected===undefined && !document.body.textContent.includes('<img src=x')"))
        imported["scenarios"][0]["threat_ids"]=["<script>"]
        browser.js(script,imported)
        browser.wait("return document.getElementById('simulation-state').textContent.includes('Invalid simulation report')")
        self.assertEqual(browser.js("return document.getElementById('coverage').children.length"),0)
        replay=workspace.fixture.root/"replay.json"
        original=replay.read_bytes()
        try:
            incomplete=json.loads(original)
            incomplete["archives"]=[]
            replay.write_text(json.dumps(incomplete))
            browser.js("document.getElementById('run').click()")
            browser.wait("return document.getElementById('report-state').textContent.includes('Exit 3') && document.getElementById('risk-summary').textContent.includes('limited')")
            self.assertTrue(browser.js("return document.getElementById('risk-summary').textContent.includes('high')"))
            self.assertTrue(browser.js("return document.getElementById('report-rows').textContent.includes('historical_material_missing')"))
        finally:
            replay.write_bytes(original)
        browser.js("document.getElementById('run-audit').click()")
        browser.wait("return document.getElementById('audit-result').textContent.includes('Executive summary')")
        self.assertTrue(browser.js("return document.getElementById('audit-result').textContent.includes('Unsigned integrity manifest')"))
        browser.js("document.getElementById('refresh-telemetry').click()")
        browser.wait("return document.getElementById('telemetry-state').textContent.includes('process lifetime counts')")
        self.assertTrue(browser.js("return document.getElementById('telemetry-rows').textContent.includes('policy')"))
        render_samples=browser.js("""const durations=[];const source=Array.from({length:256},(_,i)=>["Synthetic row "+i,"Bounded text"]);
const saved=rows;const query=$("search").value;const sort=$("sort").value;
try{rows=source;$("search").value="";$("sort").value="original";
for(let i=0;i<20;i++){const start=performance.now();renderRows();void $("report-rows").offsetHeight;durations.push(performance.now()-start);
if($("report-rows").rows.length!==256)throw Error("row count");}
return durations;}finally{rows=saved;$("search").value=query;$("sort").value=sort;renderRows();}
""")
        self.assertEqual(len(render_samples),20)
        self.assertTrue(all(0<=value<1000 for value in render_samples),render_samples)
        if os.environ.get("AAP_REQUIRE_BROWSER")=="1":
            output=ROOT/"dist/performance21"
            output.mkdir(parents=True,exist_ok=True)
            sorted_samples=sorted(render_samples)
            report={"schema_version":"aap-browser-performance/1","synthetic_only":True,"rows":256,
                    "samples_ms":render_samples,"p50_ms":sorted_samples[9],"p95_ms":sorted_samples[18],
                    "p99_ms":sorted_samples[19],"budget_ms":1000,"passed":True,
                    "includes_forced_layout":True,"cross_version_comparison":False}
            (output/"browser.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
            print("AAP-21 browser render P95 ms:",report["p95_ms"])
        browser.js("document.getElementById('disconnect').click()")
        self.assertEqual(browser.js("return document.getElementById('telemetry-rows').children.length"),0)
        self.assertEqual(browser.js("return document.getElementById('audit-result').children.length"),0)
        self.assertEqual(browser.js("return document.getElementById('connection').textContent"),"Disconnected")
        self.assertEqual(browser.js("return document.getElementById('heatmap').children.length"),0)
        self.assertEqual(browser.js("return document.getElementById('job').disabled"),True)
        print("AAP-18 browser: 6 endpoints, signed timeline, CSP, memory-only session, sort/filter, incomplete risk, local import and desktop/mobile repeated renders PASS")


if __name__=="__main__":
    unittest.main()
