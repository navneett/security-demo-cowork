#!/usr/bin/env python3
"""
All-in-one demo server.
Run: python demo.py
Then open: http://localhost:8765
Drop files into watchfolder/ and the page updates live.
"""

import http.server, json, os, sys, time, threading
from pathlib import Path

PORT = 8765
# Try to find watchfolder
candidates = [
    Path(sys.argv[1]) if len(sys.argv) > 1 else None,
    Path.home() / "Desktop" / "watchfolder",
    Path("C:/Users") / os.environ.get("USERNAME","") / "Desktop" / "watchfolder",
    Path(os.environ.get("USERPROFILE","")) / "Desktop" / "watchfolder",
    Path.cwd() / "watchfolder",
]
WATCHFOLDER = next((p for p in candidates if p and p.exists()), Path.cwd() / "watchfolder")
WATCHFOLDER.mkdir(parents=True, exist_ok=True)
REPORTS = WATCHFOLDER / "reports"
REPORTS.mkdir(parents=True, exist_ok=True)
MANIFEST = REPORTS / "manifest.json"
STATE    = REPORTS / "state.json"

RULES = {
    "customer-list":         {"c":"HIGHLY SENSITIVE","r":"CRITICAL","t":["PII","4,200 records"],"v":True,"vd":"PII dataset in uncontrolled folder; external link active","e":True},
    "ma-target-memo":        {"c":"HIGHLY SENSITIVE","r":"CRITICAL","t":["MNPI","M&A"],"v":True,"vd":"MNPI outside designated deal room","e":True},
    "q3-source-code":        {"c":"HIGHLY SENSITIVE","r":"CRITICAL","t":["Source Code","API Keys"],"v":True,"vd":"Credentials found in unprotected document","e":True},
    "2026-financial-forecast":{"c":"SENSITIVE","r":"HIGH","t":["Financial","Strategy"],"v":True,"vd":"Board financials in uncontrolled location","e":True},
    "employee-perf-review":  {"c":"SENSITIVE","r":"HIGH","t":["PII","Personnel"],"v":False,"vd":"","e":True},
    "q3-roadmap-draft":      {"c":"INTERNAL","r":"MEDIUM","t":["Strategy","Roadmap"],"v":False,"vd":"","e":False},
    "partner-nda-draft":     {"c":"INTERNAL","r":"MEDIUM","t":["Legal"],"v":False,"vd":"","e":False},
    "marketing-analytics":   {"c":"INTERNAL","r":"MEDIUM","t":["Analytics"],"v":False,"vd":"","e":False},
    "vendor-invoice-sept":   {"c":"PUBLIC","r":"LOW","t":["Finance"],"v":False,"vd":"","e":False},
    "meeting-notes-mon":     {"c":"PUBLIC","r":"LOW","t":["None"],"v":False,"vd":"","e":False},
    "press-release-draft":   {"c":"PUBLIC","r":"LOW","t":["None"],"v":False,"vd":"","e":False},
    "onboarding-checklist":  {"c":"PUBLIC","r":"LOW","t":["None"],"v":False,"vd":"","e":False},
}

STATUS_MAP = {"CRITICAL":"INVESTIGATING","HIGH":"INVESTIGATING","MEDIUM":"CLASSIFIED","LOW":"CLEAR"}

def classify(filename):
    stem = Path(filename).stem.lower().replace(" ","-").replace("_","-")
    for key, d in RULES.items():
        if key in stem:
            return {"filename":filename,"classification":d["c"],"risk":d["r"],
                    "contains":d["t"],"violation":d["v"],"violation_detail":d["vd"],
                    "escalate":d["e"],"status":STATUS_MAP[d["r"]]}
    return {"filename":filename,"classification":"INTERNAL","risk":"MEDIUM",
            "contains":["Unknown"],"violation":False,"violation_detail":"","escalate":False,"status":"CLASSIFIED"}

def load_manifest():
    try: return set(json.loads(MANIFEST.read_text()).get("seen",[]))
    except: return set()

def save_manifest(seen):
    MANIFEST.write_text(json.dumps({"seen":list(seen)}))

def build_and_save_state(files):
    stats = {"critical":0,"high":0,"medium":0,"low":0,"violations":0}
    regs = set()
    for f in files:
        r = f["risk"]
        if r=="CRITICAL": stats["critical"]+=1
        elif r=="HIGH":   stats["high"]+=1
        elif r=="MEDIUM": stats["medium"]+=1
        else:             stats["low"]+=1
        if f["violation"]:
            stats["violations"]+=1
            if "PII" in f["contains"]: regs.update(["GDPR","CCPA"])
            if "MNPI" in f["contains"]: regs.add("SEC")
    alert = next((f"CRITICAL — {f['filename']}: {f['violation_detail']}." for f in files if f["risk"]=="CRITICAL" and f["violation"]), None)
    esc = sum(1 for f in files if f["escalate"])
    state = {
        "scan_timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "watchfolder": str(WATCHFOLDER),
        "total_files": len(files),
        "escalated": esc,
        "files": files,
        "stats": {**stats,"regulations":list(regs)},
        "alert": alert,
        "skill_status": {
            "classifier": "done" if files else "idle",
            "investigator": "active" if esc else "idle",
            "reporter": "queued" if esc else "idle",
        }
    }
    STATE.write_text(json.dumps(state))
    return state

def watch():
    seen = load_manifest()
    print(f"👁  Watching: {WATCHFOLDER}")
    while True:
        try:
            current = {f.name for f in WATCHFOLDER.iterdir()
                       if f.is_file() and not f.name.startswith(".") and f.suffix != ".json"}
            new = current - seen
            if new:
                print(f"📁 New: {new}")
                seen.update(new)
                save_manifest(seen)
                all_files = [classify(n) for n in sorted(current)]
                build_and_save_state(all_files)
                print(f"✅ State updated — {len(all_files)} files classified")
        except Exception as e:
            print(f"⚠ {e}")
        time.sleep(2)

HTML = r"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Data Security Intelligence</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@300;400;500;600&display=swap');
:root{--bg:#0a0c10;--sur:#111318;--sur2:#181c24;--bdr:#1e2433;--crit:#ff3b3b;--critd:rgba(255,59,59,0.12);--high:#ff8c00;--highd:rgba(255,140,0,0.12);--med:#f5c518;--medd:rgba(245,197,24,0.1);--low:#00c896;--lowd:rgba(0,200,150,0.1);--acc:#4d7cff;--accd:rgba(77,124,255,0.12);--txt:#e8eaf0;--txtd:#7a8199;--txtdd:#3d4560;--mono:'IBM Plex Mono',monospace;--sans:'IBM Plex Sans',sans-serif}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--txt);font-family:var(--sans);font-size:14px;min-height:100vh}
.hdr{padding:18px 28px;border-bottom:1px solid var(--bdr);display:flex;align-items:center;justify-content:space-between;background:var(--sur)}
.hdr-l{display:flex;align-items:center;gap:12px}
.logo{width:32px;height:32px;background:var(--accd);border:1px solid var(--acc);border-radius:5px;display:flex;align-items:center;justify-content:center;font-family:var(--mono);font-size:14px;color:var(--acc);font-weight:600}
.htitle{font-size:12px;font-weight:500;letter-spacing:.08em;text-transform:uppercase;color:var(--txtd)}
.hsub{font-family:var(--mono);font-size:10px;color:var(--txtdd);margin-top:2px}
.hdr-r{display:flex;align-items:center;gap:16px}
.pill{display:flex;align-items:center;gap:6px;font-family:var(--mono);font-size:11px}
.dot{width:7px;height:7px;border-radius:50%}
.dot.live{background:var(--low);animation:p 1.5s ease-in-out infinite}
.dot.wait{background:var(--med);animation:p 2s ease-in-out infinite}
.dot.off{background:var(--txtdd)}
@keyframes p{0%,100%{opacity:1}50%{opacity:.3}}
.lbl.live{color:var(--low)}.lbl.wait{color:var(--med)}.lbl.off{color:var(--txtdd)}
.ts{font-family:var(--mono);font-size:11px;color:var(--txtdd)}
.rbtn{font-family:var(--mono);font-size:10px;padding:4px 10px;border-radius:3px;border:1px solid var(--bdr);color:var(--txtdd);background:transparent;cursor:pointer}
.rbtn:hover{border-color:var(--acc);color:var(--acc)}
.strip{display:grid;grid-template-columns:repeat(5,1fr);border-bottom:1px solid var(--bdr)}
.sc{padding:16px 20px;border-right:1px solid var(--bdr)}
.sc:last-child{border-right:none}
.sl{font-family:var(--mono);font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:var(--txtdd);margin-bottom:5px}
.sv{font-family:var(--mono);font-size:28px;font-weight:600;line-height:1;transition:all .4s}
.sv.c{color:var(--crit)}.sv.h{color:var(--high)}.sv.n{color:var(--txt)}
.ss{font-size:11px;color:var(--txtdd);margin-top:3px}
.alert-wrap{margin:14px 28px 0}
.alert{padding:12px 16px;background:var(--critd);border:1px solid rgba(255,59,59,.3);border-radius:4px;display:flex;align-items:center;gap:10px;animation:ap 2s ease-in-out infinite}
@keyframes ap{0%,100%{border-color:rgba(255,59,59,.3)}50%{border-color:rgba(255,59,59,.7)}}
.atxt{font-family:var(--mono);font-size:11px;color:var(--crit);flex:1}
.abtn{font-family:var(--mono);font-size:10px;color:var(--crit);background:rgba(255,59,59,.15);border:1px solid rgba(255,59,59,.4);padding:4px 10px;border-radius:3px;cursor:pointer;white-space:nowrap}
.noalert{margin:14px 28px 0;padding:11px 16px;background:var(--sur);border:1px solid var(--bdr);border-radius:4px;font-family:var(--mono);font-size:11px;color:var(--txtdd);display:flex;align-items:center;gap:8px}
.prog{margin:10px 28px 0;height:2px;background:var(--bdr);border-radius:1px;overflow:hidden}
.prog-fill{height:100%;background:linear-gradient(90deg,var(--acc),var(--low));border-radius:1px;transition:width 1s ease}
.wait-state{margin:40px 28px;text-align:center;padding:60px 20px;border:1px dashed var(--bdr);border-radius:8px}
.wi{font-size:48px;margin-bottom:14px;opacity:.3}
.wt{font-family:var(--mono);font-size:15px;color:var(--txtd);margin-bottom:8px}
.ws{font-size:13px;color:var(--txtdd);line-height:1.7}
.ws code{font-family:var(--mono);background:var(--sur2);padding:2px 6px;border-radius:3px;color:var(--acc)}
.main{display:grid;grid-template-columns:1fr 310px;gap:0;margin:14px 28px 28px}
.panel{background:var(--sur);border:1px solid var(--bdr);border-radius:4px}
.ph{padding:11px 16px;border-bottom:1px solid var(--bdr);display:flex;align-items:center;justify-content:space-between}
.pt{font-family:var(--mono);font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--txtd)}
.pc{font-family:var(--mono);font-size:11px;color:var(--txtdd)}
table{width:100%;border-collapse:collapse}
th{padding:8px 16px;text-align:left;font-family:var(--mono);font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:var(--txtdd);border-bottom:1px solid var(--bdr);background:var(--sur2);font-weight:400}
td{padding:11px 16px;border-bottom:1px solid var(--bdr);vertical-align:middle}
tr:last-child td{border-bottom:none}
tr{transition:background .15s}
tr:hover td{background:var(--sur2)}
tr.rc td{background:var(--critd)}
tr.rc:hover td{background:rgba(255,59,59,.18)}
@keyframes ra{0%{opacity:0;transform:translateX(-6px)}100%{opacity:1;transform:translateX(0)}}
tr.new{animation:ra .35s ease forwards}
.fn{font-family:var(--mono);font-size:12px;color:var(--txt);display:flex;align-items:center;gap:6px}
.bdg{display:inline-flex;align-items:center;padding:2px 7px;border-radius:3px;font-family:var(--mono);font-size:10px;font-weight:500;letter-spacing:.04em;white-space:nowrap}
.bc{background:var(--critd);color:var(--crit);border:1px solid rgba(255,59,59,.3)}
.bh{background:var(--highd);color:var(--high);border:1px solid rgba(255,140,0,.3)}
.bm{background:var(--medd);color:var(--med);border:1px solid rgba(245,197,24,.3)}
.bl{background:var(--lowd);color:var(--low);border:1px solid rgba(0,200,150,.3)}
.bhs{background:var(--critd);color:var(--crit);border:1px solid rgba(255,59,59,.2)}
.bs{background:var(--highd);color:var(--high);border:1px solid rgba(255,140,0,.2)}
.bi{background:var(--medd);color:var(--med);border:1px solid rgba(245,197,24,.2)}
.bp{background:var(--lowd);color:var(--low);border:1px solid rgba(0,200,150,.2)}
.tags{display:flex;flex-wrap:wrap;gap:3px}
.tag{padding:2px 5px;border-radius:2px;font-family:var(--mono);font-size:10px;background:var(--sur2);color:var(--txtd);border:1px solid var(--bdr)}
.vf{font-family:var(--mono);font-size:10px;color:var(--crit)}
.si{font-family:var(--mono);font-size:10px;color:var(--acc);animation:bk 1s step-end infinite}
@keyframes bk{50%{opacity:.4}}
.sc2{font-family:var(--mono);font-size:10px;color:var(--txtdd)}
.scl{font-family:var(--mono);font-size:10px;color:var(--low)}
.right{display:flex;flex-direction:column;gap:12px;margin-left:12px}
.rbar-wrap{padding:12px 16px}
.rb{display:flex;align-items:center;gap:8px;margin-bottom:9px}
.rbl{font-family:var(--mono);font-size:10px;width:76px;flex-shrink:0}
.rbt{flex:1;height:4px;background:var(--bdr);border-radius:2px;overflow:hidden}
.rbf{height:100%;border-radius:2px;transition:width .8s ease}
.rbc{font-family:var(--mono);font-size:11px;width:14px;text-align:right}
.skills-wrap{padding:12px 16px;display:flex;flex-direction:column;gap:9px}
.sk{display:flex;align-items:center;gap:9px}
.skd{width:7px;height:7px;border-radius:50%;flex-shrink:0}
.skd.done{background:var(--low)}.skd.active{background:var(--acc);animation:p 1s ease-in-out infinite}.skd.queued,.skd.idle{background:var(--bdr)}
.skn{font-family:var(--mono);font-size:11px;color:var(--txtd);flex:1}
.skb{font-family:var(--mono);font-size:10px;padding:2px 6px;border-radius:2px}
.skb.done{background:var(--lowd);color:var(--low)}.skb.active{background:var(--accd);color:var(--acc)}.skb.queued,.skb.idle{background:var(--sur2);color:var(--txtdd)}
.reg-wrap{padding:10px 16px}
.ri{display:flex;align-items:flex-start;gap:8px;padding:8px 0;border-bottom:1px solid var(--bdr)}
.ri:last-child{border-bottom:none}
.ric{width:26px;height:26px;border-radius:3px;display:flex;align-items:center;justify-content:center;font-size:9px;font-weight:700;font-family:var(--mono);flex-shrink:0}
.ric.t{background:var(--critd);color:var(--crit);border:1px solid rgba(255,59,59,.3)}
.ric.r{background:var(--highd);color:var(--high);border:1px solid rgba(255,140,0,.3)}
.ric.c{background:var(--lowd);color:var(--low);border:1px solid rgba(0,200,150,.3)}
.rn{font-family:var(--mono);font-size:11px;font-weight:500;color:var(--txt)}
.rd{font-size:11px;color:var(--txtd);margin-top:1px}
.rdl{margin-left:auto;font-family:var(--mono);font-size:10px;color:var(--crit);white-space:nowrap;padding-top:2px}
.rok{margin-left:auto;font-family:var(--mono);font-size:10px;color:var(--low)}
.footer{margin:0 28px 18px;padding:9px 0;border-top:1px solid var(--bdr);display:flex;align-items:center;justify-content:space-between}
.ft{font-family:var(--mono);font-size:10px;color:var(--txtdd)}
</style></head><body>
<div class="hdr">
  <div class="hdr-l">
    <div class="logo">⬡</div>
    <div><div class="htitle">Data Security Intelligence</div>
    <div class="hsub">Claude Cowork · skill-1-data-classifier + skill-2-threat-investigator + skill-3-incident-report-generator</div></div>
  </div>
  <div class="hdr-r">
    <div class="pill"><div class="dot" id="dot"></div><span class="lbl" id="lbl">CONNECTING</span></div>
    <div class="ts" id="ts"></div>
    <button class="rbtn" onclick="doReset()">↺ Reset</button>
  </div>
</div>
<div class="strip">
  <div class="sc"><div class="sl">Files Scanned</div><div class="sv n" id="s0">—</div><div class="ss" id="s0b">Waiting</div></div>
  <div class="sc"><div class="sl">Critical</div><div class="sv c" id="s1">—</div><div class="ss">Immediate action required</div></div>
  <div class="sc"><div class="sl">High Risk</div><div class="sv h" id="s2">—</div><div class="ss">Under investigation</div></div>
  <div class="sc"><div class="sl">Policy Violations</div><div class="sv c" id="s3">—</div><div class="ss" id="s3b">Across scanned files</div></div>
  <div class="sc"><div class="sl">Regulations Triggered</div><div class="sv h" id="s4">—</div><div class="ss" id="s4b">—</div></div>
</div>
<div id="alert-area"></div>
<div class="prog"><div class="prog-fill" id="pf" style="width:0%"></div></div>
<div id="wait-state" class="wait-state">
  <div class="wi">👁</div>
  <div class="wt">Watching for files</div>
  <div class="ws">Drop files into <code>watchfolder/</code><br>Dashboard updates within 2 seconds</div>
</div>
<div id="mc" style="display:none">
  <div class="main">
    <div><div class="panel">
      <div class="ph"><div class="pt">File Classification Results</div><div class="pc" id="fcount">—</div></div>
      <table><thead><tr><th>File</th><th>Classification</th><th>Risk</th><th>Contains</th><th>Policy</th><th>Status</th></tr></thead>
      <tbody id="tbody"></tbody></table>
    </div></div>
    <div class="right">
      <div class="panel"><div class="ph"><div class="pt">Skill Pipeline</div></div>
        <div class="skills-wrap">
          <div class="sk"><div class="skd" id="sk1d"></div><div class="skn">data-classifier</div><div class="skb" id="sk1b">idle</div></div>
          <div class="sk"><div class="skd" id="sk2d"></div><div class="skn">threat-investigator</div><div class="skb" id="sk2b">idle</div></div>
          <div class="sk"><div class="skd" id="sk3d"></div><div class="skn">incident-report-generator</div><div class="skb" id="sk3b">idle</div></div>
        </div>
      </div>
      <div class="panel"><div class="ph"><div class="pt">Risk Distribution</div></div>
        <div class="rbar-wrap">
          <div class="rb"><div class="rbl" style="color:var(--crit)">CRITICAL</div><div class="rbt"><div class="rbf" id="b1" style="width:0%;background:var(--crit)"></div></div><div class="rbc" style="color:var(--crit)" id="bc1">0</div></div>
          <div class="rb"><div class="rbl" style="color:var(--high)">HIGH</div><div class="rbt"><div class="rbf" id="b2" style="width:0%;background:var(--high)"></div></div><div class="rbc" style="color:var(--high)" id="bc2">0</div></div>
          <div class="rb"><div class="rbl" style="color:var(--med)">MEDIUM</div><div class="rbt"><div class="rbf" id="b3" style="width:0%;background:var(--med)"></div></div><div class="rbc" style="color:var(--med)" id="bc3">0</div></div>
          <div class="rb"><div class="rbl" style="color:var(--low)">LOW</div><div class="rbt"><div class="rbf" id="b4" style="width:0%;background:var(--low)"></div></div><div class="rbc" style="color:var(--low)" id="bc4">0</div></div>
        </div>
      </div>
      <div class="panel"><div class="ph"><div class="pt">Regulatory Exposure</div></div>
        <div class="reg-wrap" id="regs"></div>
      </div>
    </div>
  </div>
</div>
<div class="footer"><div class="ft" id="ft">Connecting to server...</div></div>
<script>
const S='http://localhost:8765';
let last=0;
const icons={xlsx:'📊',csv:'📊',pdf:'📄',zip:'🗜',docx:'📝',doc:'📝',pptx:'📋'};
const fi=n=>{const e=n.split('.').pop().toLowerCase();return icons[e]||'📄'};
const cb=(c)=>({HS:['bhs','HIGHLY SENSITIVE'],S:['bs','SENSITIVE'],I:['bi','INTERNAL'],P:['bp','PUBLIC']}[{HIGHLY:1}[c.split(' ')[0]]?'HS':c==='SENSITIVE'?'S':c==='INTERNAL'?'I':'P']||['bi',c]);
const rb=(r)=>({CRITICAL:['bc','🔴 CRITICAL'],HIGH:['bh','🔴 HIGH'],MEDIUM:['bm','🟡 MEDIUM'],LOW:['bl','🟢 LOW']}[r]||['bm',r]);
const ss=(f)=>f.status==='INVESTIGATING'?'<span class="si">⟳ INVESTIGATING</span>':f.status==='CLEAR'?'<span class="scl">✓ CLEAR</span>':'<span class="sc2">CLASSIFIED</span>';
const REGS={GDPR:{d:'EU PII — 72hr notification window.',dl:'72 hrs',t:'t'},CCPA:{d:'California residents included.',dl:'Prompt',t:'t'},SEC:{d:'MNPI detected. Legal review needed.',dl:'Legal',t:'r'},HIPAA:{d:'No PHI detected.',dl:'',t:'c'}};

function render(st){
  const files=st.files||[],stats=st.stats||{},total=st.total_files||0;
  document.getElementById('wait-state').style.display=total?'none':'block';
  document.getElementById('mc').style.display=total?'block':'none';
  if(!total)return;
  document.getElementById('s0').textContent=total;
  document.getElementById('s0b').textContent=`/${(st.watchfolder||'').split(/[\/\\]/).pop()}`;
  document.getElementById('s1').textContent=stats.critical??'—';
  document.getElementById('s2').textContent=stats.high??'—';
  document.getElementById('s3').textContent=stats.violations??'—';
  const regs=stats.regulations||[];
  document.getElementById('s4').textContent=regs.length||'—';
  document.getElementById('s4b').textContent=regs.join(' · ')||'—';
  const aa=document.getElementById('alert-area');
  aa.innerHTML=st.alert?`<div class="alert-wrap"><div class="alert"><span style="font-size:14px">⚠</span><div class="atxt">${st.alert}</div><div class="abtn">Escalate to Legal →</div></div></div>`:'<div class="noalert"><span>✓</span> No critical alerts</div>';
  const done=files.filter(f=>f.status!=='INVESTIGATING').length;
  document.getElementById('pf').style.width=(total?Math.round(done/total*100):0)+'%';
  document.getElementById('fcount').textContent=`${total} files · ${st.escalated||0} escalated`;
  const tb=document.getElementById('tbody');
  tb.innerHTML='';
  files.forEach(f=>{
    const isNew=total>last;
    const [cc,cl]=cb(f.classification);
    const [rc,rl]=rb(f.risk);
    const tags=(f.contains||[]).map(t=>`<span class="tag">${t}</span>`).join('');
    const pol=f.violation?'<span class="vf">⚠ violation</span>':'<span style="color:var(--txtdd);font-size:11px">—</span>';
    tb.innerHTML+=`<tr class="${f.risk==='CRITICAL'?'rc':''} ${isNew?'new':''}" data-f="${f.filename}">
      <td><div class="fn"><span>${fi(f.filename)}</span>${f.filename}</div></td>
      <td><span class="bdg ${cc}">${cl}</span></td>
      <td><span class="bdg ${rc}">${rl}</span></td>
      <td><div class="tags">${tags}</div></td>
      <td>${pol}</td><td>${ss(f)}</td></tr>`;
  });
  last=total;
  const pct=n=>total?Math.round(n/total*100)+'%':'0%';
  ['b1','b2','b3','b4'].forEach((id,i)=>{const k=['critical','high','medium','low'][i];const v=stats[k]||0;document.getElementById(id).style.width=pct(v);document.getElementById('bc'+(i+1)).textContent=v;});
  const sk=st.skill_status||{};
  [['sk1','classifier'],['sk2','investigator'],['sk3','reporter']].forEach(([p,k])=>{
    const s=k==='reporter'?sk.reporter:sk[k]||'idle';
    document.getElementById(p+'d').className='skd '+(s||'idle');
    const b=document.getElementById(p+'b');
    b.className='skb '+(s||'idle');
    b.textContent=s==='done'?'✓ complete':s==='active'?'⟳ running':s==='queued'?'○ queued':'idle';
  });
  const triggered=new Set(regs);
  document.getElementById('regs').innerHTML=['GDPR','CCPA','SEC','HIPAA'].map(r=>{
    const info=REGS[r];const act=triggered.has(r);const tp=act?info.t:'c';
    const dl=act&&info.dl?`<div class="rdl">${info.dl}</div>`:'<div class="rok">CLEAR</div>';
    return`<div class="ri"><div class="ric ${tp}">${r}</div><div><div class="rn">${r}</div><div class="rd">${act?info.d:'Not triggered.'}</div></div>${dl}</div>`;
  }).join('');
  document.getElementById('ft').textContent=`Last scan: ${st.scan_timestamp||'—'} · ${total} files classified`;
}

function setStatus(s){
  const d=document.getElementById('dot'),l=document.getElementById('lbl');
  d.className='dot '+s;l.className='lbl '+s;
  l.textContent=s==='live'?'LIVE':s==='wait'?'WAITING FOR FILES':'SERVER OFFLINE';
}

async function poll(){
  try{
    const r=await fetch(S+'/state',{cache:'no-store'});
    if(!r.ok)throw 0;
    const st=await r.json();
    setStatus(st.total_files?'live':'wait');
    render(st);
  }catch{
    setStatus('off');
    document.getElementById('wait-state').style.display='block';
    document.getElementById('mc').style.display='none';
    document.getElementById('wait-state').innerHTML='<div class="wi">⚡</div><div class="wt">Server offline</div><div class="ws">Run: <code>python demo.py</code><br>Then refresh this page.</div>';
  }
}

async function doReset(){
  try{await fetch(S+'/reset');last=0;await poll();}catch{}
}

setInterval(()=>{const n=new Date();document.getElementById('ts').textContent=n.toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric'})+' · '+n.toLocaleTimeString('en-US',{hour:'2-digit',minute:'2-digit',second:'2-digit'});},1000);
poll();setInterval(poll,2000);
</script></body></html>"""

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def cors(self):
        self.send_header("Access-Control-Allow-Origin","*")
        self.send_header("Cache-Control","no-cache")
    def do_GET(self):
        p = self.path.split("?")[0]
        if p=="/":
            body=HTML.encode()
            self.send_response(200); self.send_header("Content-Type","text/html"); self.cors(); self.end_headers(); self.wfile.write(body)
        elif p=="/state":
            try: body=STATE.read_bytes()
            except: body=b'{"total_files":0,"files":[],"stats":{}}'
            self.send_response(200); self.send_header("Content-Type","application/json"); self.cors(); self.end_headers(); self.wfile.write(body)
        elif p=="/reset":
            for f in [MANIFEST,STATE]:
                try: f.unlink()
                except: pass
            self.send_response(200); self.send_header("Content-Type","application/json"); self.cors(); self.end_headers(); self.wfile.write(b'{"reset":true}')
            print("🔄 Reset")
        else:
            self.send_response(404); self.end_headers()
    def do_OPTIONS(self):
        self.send_response(200); self.cors(); self.end_headers()

if __name__=="__main__":
    print(f"""
╔══════════════════════════════════════════╗
║   DATA SECURITY INTELLIGENCE — DEMO     ║
╠══════════════════════════════════════════╣
║  Watchfolder: {str(WATCHFOLDER)[:26]:<26} ║
║  Open:        http://localhost:{PORT}      ║
╚══════════════════════════════════════════╝
Drop files into watchfolder/ and watch the dashboard update.
Press Ctrl+C to stop.
""")
    threading.Thread(target=watch,daemon=True).start()
    http.server.HTTPServer(("localhost",PORT),H).serve_forever()
