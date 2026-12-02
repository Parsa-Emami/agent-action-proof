"use strict";
const $ = id => document.getElementById(id);
const operations = new Set(["policy","identity","approval","evidence","replay","risk"]);
const dimensions = ["identity","capability","operation","target","delegation","approval","evidence","replay","authorization","coverage"];
const safeId = value => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
const code = value => typeof value === "string" && /^[a-z][a-z0-9_]{0,79}$/.test(value) ? value : "unavailable";
const num = value => Number.isSafeInteger(value) && value >= 0 ? String(value) : "—";
const scalar = value => typeof value === "boolean" ? (value ? "Yes" : "No") : value === null ? "Unknown" : typeof value === "number" ? num(value) : code(value);
const el = (name, text, parent) => { const node=document.createElement(name); node.textContent=text; if(parent) parent.append(node); return node; };
let token = "", jobs = [], generation = 0, active = null, rows = [], importGeneration = 0;
function chip(parent, text) { el("span",text,parent).className="chip"; }
function tableRow(parent, cells) {const tr=el("tr","",parent);for(const c of cells)el("td",c,tr);}
function clearReport() {
  rows=[]; $("audit-result").replaceChildren(); $("report").replaceChildren(); $("report-rows").replaceChildren(); $("last-status").textContent="Not evaluated";
  $("report-state").textContent="No report loaded."; $("risk-summary").textContent="No risk assessment loaded.";
  $("heatmap").replaceChildren(); $("factors").replaceChildren(); $("trace-state").textContent="Select an authorized replay job.";
  $("timeline").replaceChildren(); $("chains").replaceChildren(); $("checkpoints").replaceChildren(); renderRows();
}
function reset() {
  $("telemetry-rows").replaceChildren();$("telemetry-alerts").replaceChildren();$("telemetry-state").textContent="Not observed.";$("refresh-telemetry").disabled=true;
  generation++; importGeneration++; if(active)active.abort(); active=null; token=""; jobs=[]; $("token").value="";
  $("connection").textContent="Disconnected"; $("job-count").textContent="—";
  $("session-status").textContent="No session is active."; $("job").replaceChildren(new Option("Connect to list jobs",""));
  $("job").disabled=true; $("run").disabled=true; $("run-audit").disabled=true; $("run-trace").disabled=true; $("connect").disabled=false;
  $("search").value=""; $("sort").value="original"; clearReport();
  $("coverage").replaceChildren(); $("simulation-rows").replaceChildren(); $("simulation-file").value=""; $("simulation-state").textContent="No imported report.";
}
function updateButtons() {
  const job=jobs.find(j=>j.id===$("job").value);
  $("refresh-telemetry").disabled=!token||!!active||$("connection").textContent!=="Connected";
  $("run").disabled=!job||!!active; $("run-audit").disabled=!job||!!active; $("run-trace").disabled=!job||job.operation!=="replay"||!!active;
}
async function request(path, body, signal) {
  const headers={Authorization:"Bearer "+token};
  if(body) headers["Content-Type"]="application/json";
  const response=await fetch(path,{method:body?"POST":"GET",headers,body:body?JSON.stringify(body):undefined,credentials:"omit",redirect:"error",cache:"no-store",signal});
  if(response.status===401){reset();$("session-status").textContent="Authentication failed. Reconnect.";throw new Error("authentication");}
  if(response.status===403) throw new Error("authorization");
  if(response.status===429) throw new Error("rate");
  if(![200,422,503].includes(response.status)) throw new Error("request");
  if(!String(response.headers.get("content-type")).startsWith("application/json"))throw new Error("contract");
  const value=await response.json();
  if(!value || value.dispatch_authorized!==false)throw new Error("contract");
  return value;
}
function failure(error) {
  return ({authentication:"Authentication failed. Check the token.",authorization:"Job not authorized.",rate:"Rate limit reached. Retry after the local window expires.",contract:"Unexpected response contract."})[error.message]||"Verification unavailable or interrupted.";
}
$("connect-form").addEventListener("submit",async e=>{
  e.preventDefault();const candidate=$("token").value;reset();
  if(!/^[a-f0-9]{64}$/.test(candidate)){$("session-status").textContent="Enter a valid token.";return;}
  token=candidate;const g=generation;active=new AbortController();$("connect").disabled=true;
  $("session-status").textContent="Connecting…";
  try {
    const value=await request("/v1/jobs",null,active.signal);
    if(g!==generation)return;
    if(value.schema_version!=="aap-dashboard-jobs/1"||!Array.isArray(value.jobs)||value.jobs.length>64||!value.jobs.every(j=>safeId(j.id)&&operations.has(j.operation)))throw new Error("contract");
    jobs=value.jobs.slice();$("job").replaceChildren(...jobs.map(j=>new Option(j.operation+" · "+j.id,j.id)));
    $("job").disabled=!jobs.length;$("connection").textContent="Connected";$("job-count").textContent=String(jobs.length);
    $("session-status").textContent=jobs.length?"Local session active.":"No authorized jobs.";
  } catch(err){if(g===generation){reset();$("session-status").textContent=failure(err);}}
  finally{if(g===generation){active=null;$("connect").disabled=false;updateButtons();}}
});
$("disconnect").addEventListener("click",reset);
$("job").addEventListener("change",()=>{generation++;if(active)active.abort();active=null;clearReport();updateButtons();});
function renderRows(){
  const q=$("search").value.toLowerCase();let list=rows.filter(r=>r.join(" ").toLowerCase().includes(q));
  if($("sort").value!=="original")list=list.slice().sort((a,b)=>($("sort").value==="asc"?1:-1)*a[0].localeCompare(b[0]));
  const fragment=document.createDocumentFragment();if(!list.length)tableRow(fragment,["No matching rows.",""]);
  else for(const row of list)tableRow(fragment,row);
  $("report-rows").replaceChildren(fragment);
}
$("search").addEventListener("input",renderRows);$("sort").addEventListener("change",renderRows);
function codes(value){return Array.isArray(value)?value.slice(0,64).map(code).join(", ")||"None reported":"Unknown";}
function displayReport(value,operation){
  if(value.schema_version!=="aap-sdk-result/1"||value.operation!==operation||!value.report||![1,2,3,4].includes(value.exit_code))throw new Error("contract");
  const r=value.report;clearReport();$("last-status").textContent=code(value.status);
  $("report-state").textContent="Advisory assessment · "+code(r.status||r.reason)+" · Exit "+num(value.exit_code);
  chip($("report"),"Dispatch disabled");chip($("report"),"External effects not independently proven");
  for(const field of ["status","reason","code","identity_verified","policy_match","approval_required","approval_verified","new_consumption","snapshot_integrity_verified","sequence","missing_claimed_requests","confidence","severity","review_priority"]){
    if(Object.hasOwn(r,field))rows.push([field.replaceAll("_"," "),scalar(r[field])]);
  }
  for(const field of ["findings","limitations"])if(Object.hasOwn(r,field))rows.push([field,codes(r[field])]);
  if(Array.isArray(r.decisions))for(const d of r.decisions.slice(0,256))rows.push(["Policy decision "+num(d.ordinal),code(d.reason)+" · match "+scalar(d.policy_match)+" · approval "+scalar(d.approval_required)]);
  if(operation==="replay"&&Array.isArray(r.attempts))for(const a of r.attempts.slice(0,32))rows.push(["Attempt "+num(a.ordinal),code(a.recorded)+" → "+code(a.reconstructed)+" · "+code(a.outcome)+" · "+codes(a.findings)]);
  if(operation==="risk"){
    $("risk-summary").textContent="Score "+scalar(r.score)+" / 100 · "+code(r.severity)+" · confidence "+code(r.confidence);
    for(const d of dimensions){const score=r.dimensions?.[d];const tile=el("div","",$("heatmap"));tile.className="tile";el("span",d,tile);el("strong",scalar(score??null),tile);tile.dataset.level=Number.isInteger(score)?score>=90?"critical":score>=70?"high":score>=40?"moderate":score>=20?"low":"minimal":"unknown";el("span",tile.dataset.level,tile);}
    if(Array.isArray(r.factors))for(const f of r.factors.slice(0,64))el("li",code(f.code)+" · "+num(f.score),$("factors"));
  }
  renderRows();
}
function displayTrace(value){
  if(value.schema_version!=="aap-dashboard-trace/1"||!Array.isArray(value.events)||!Array.isArray(value.checkpoints))throw new Error("contract");
  $("timeline").replaceChildren();$("chains").replaceChildren();$("checkpoints").replaceChildren();
  if(value.snapshot_integrity_verified!==true){$("trace-state").textContent="No verified journal projection available.";return;}
  $("trace-state").textContent=num(value.event_count)+" anchored events · "+code(value.status)+(value.truncated?" · first 256 displayed":"")+" · recorded, not independent effect proof";
  for(const c of value.checkpoints.slice(0,64))chip($("checkpoints"),"Signed checkpoint "+num(c.index)+" · sequence "+num(c.sequence));
  const groups=new Map();
  for(const row of value.events.slice(0,256)){
    tableRow($("timeline"),[num(row.sequence),num(row.attempt),code(row.kind),code(row.detail),row.predecessor===null?"—":num(row.predecessor)]);
    if(!groups.has(row.attempt))groups.set(row.attempt,[]);groups.get(row.attempt).push(row);
  }
  for(const [attempt,events] of groups){const chain=el("div","",$("chains"));chain.className="chain";el("strong","Attempt "+num(attempt),chain);for(const row of events){el("b","→",chain).setAttribute("aria-hidden","true");el("span","#"+num(row.sequence)+" "+code(row.kind),chain);}}
}
async function run(trace,audit=false){
  const job=jobs.find(j=>j.id===$("job").value);if(!job||active||(trace&&job.operation!=="replay"))return;
  const g=generation;active=new AbortController();updateButtons();const target=trace?"trace-state":"report-state";
  if(!trace)clearReport();else{$("timeline").replaceChildren();$("chains").replaceChildren();$("checkpoints").replaceChildren();}
  $(target).textContent="Validating…";
  try{const value=await request("/v1/"+(trace?"trace":audit?"audit":job.operation),{job:job.id},active.signal);if(g!==generation)return;
      if(trace)displayTrace(value);else if(audit)displayAudit(value,job.operation);else displayReport(value,job.operation);}
  catch(error){if(g===generation){if(error.message==="authentication")reset();$(target).textContent=failure(error);}}
  finally{if(g===generation){active=null;updateButtons();}}
}
$("run").addEventListener("click",()=>run(false));$("run-audit").addEventListener("click",()=>run(false,true));$("run-trace").addEventListener("click",()=>run(true));
$("simulation-file").addEventListener("change",async e=>{
  const version=++importGeneration; $("coverage").replaceChildren();$("simulation-rows").replaceChildren();const file=e.target.files[0];e.target.value="";
  if(!file)return;try{
    if(file.size>131072)throw new Error();const data=JSON.parse(await file.text());if(version!==importGeneration)return;
    if(data.schema_version!=="aap-security-regression/1"||data.synthetic_only!==true||data.dispatch_authorized!==false||!Array.isArray(data.scenarios)||data.scenarios.length>64)throw new Error();
    const seen=new Set(), covered=new Set();for(const row of data.scenarios){
      if(typeof row.id!=="string"||!/^S[0-9]{2}$/.test(row.id)||seen.has(row.id)||!["passed","failed","error","not_executed","timeout"].includes(row.status)||!Array.isArray(row.threat_ids)||row.threat_ids.length>30)throw new Error();
      seen.add(row.id);for(const t of row.threat_ids){if(typeof t!=="string"||!/^T(0[1-9]|[12][0-9]|30)$/.test(t))throw new Error();if(row.status==="passed")covered.add(t);}
    }
    for(const row of data.scenarios)tableRow($("simulation-rows"),[row.id,row.status]);
    for(let i=1;i<=30;i++){const id="T"+String(i).padStart(2,"0");const tile=el("div","",$("coverage"));tile.className="tile";el("strong",id,tile);el("span",covered.has(id)?"Reported exercised":"Not reported",tile);}
    $("simulation-state").textContent="UNVERIFIED IMPORT · "+covered.size+" / 30 threat IDs reportedly exercised; no risk closure inferred.";
  }catch(_){if(version!==importGeneration)return;$("simulation-state").textContent="Invalid simulation report. No data displayed.";$("coverage").replaceChildren();$("simulation-rows").replaceChildren();}
});
window.addEventListener("pagehide",reset);reset();


function displayAudit(value,operation){
  if(value.schema_version!=="aap-audit-response/1"||value.report?.schema_version!=="aap-unified-report/1"||value.report.operation!==operation||value.report.dispatch_authorized!==false||!Array.isArray(value.report.findings))throw new Error("contract");
  const r=value.report, parent=$("audit-result");parent.replaceChildren();
  $("report-state").textContent="Audit report · "+code(r.assurance)+" · source exit "+num(r.source_exit_code);
  $("last-status").textContent="Audit advisory";
  el("h3","Executive summary",parent);
  el("p","Highest severity: "+code(r.summary.highest_severity)+" · "+num(r.summary.distinct_codes)+" distinct codes. No production certification.",parent);
  const list=el("ul","",parent);
  for(const row of r.findings.slice(0,64)){el("li",code(row.code)+" · "+code(row.classification)+" · "+code(row.severity)+" · "+num(row.occurrences)+" observations",list);}
  el("p","Unsigned integrity manifest · content fingerprint only",parent);
}


$("refresh-telemetry").addEventListener("click",async()=>{
  if(!token||active)return;
  const g=generation;active=new AbortController();updateButtons();
  $("telemetry-state").textContent="Loading local observations…";$("telemetry-rows").replaceChildren();$("telemetry-alerts").replaceChildren();
  try{
    const value=await request("/v1/telemetry",null,active.signal);
    if(g!==generation)return;
    if(value.schema_version!=="aap-local-telemetry/1"||value.scope!=="process_local"||!Array.isArray(value.metrics)||value.metrics.length>14||!Array.isArray(value.alerts)||value.alerts.length>43)throw new Error("contract");
    $("telemetry-state").textContent=code(value.health)+" · process lifetime counts · no readiness proof";
    for(const row of value.metrics)tableRow($("telemetry-rows"),[code(row.operation),num(row.count),num(row.failure_count),num(row.failure_rate_basis_points)]);
    for(const alert of value.alerts)el("li",code(alert.operation)+" · "+code(alert.code),$("telemetry-alerts"));
  }catch(error){if(g===generation)$("telemetry-state").textContent=failure(error);}
  finally{if(g===generation){active=null;updateButtons();}}
});
