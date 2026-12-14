#pragma once
#include <pgmspace.h>

static const char INDEX_HTML[] PROGMEM = R"rawliteral(<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>C5 Scanner</title>
<style>
:root{--bg:#0b0f14;--card:#121923;--line:#1f2a38;--tx:#dbe4f0;--dim:#7b8ba1;--acc:#4ea1ff;--g5:#b98cff;--ok:#3ddc84}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--tx);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:14px}
header{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px}
h1{font-size:17px;font-weight:600}
.badge{font-size:11px;padding:2px 8px;border-radius:999px;background:var(--card);border:1px solid var(--line);color:var(--dim)}
.chips{display:flex;gap:8px;margin-left:auto}
.chip{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:4px 10px;font-size:12px}
.toolbar{display:flex;gap:12px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
button{background:var(--acc);border:0;color:#04121f;font-weight:600;padding:8px 14px;border-radius:8px;cursor:pointer}
label{color:var(--dim);font-size:13px;display:flex;gap:6px;align-items:center}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--dim);font-size:12px;cursor:pointer;user-select:none}
th.sorted{color:var(--acc)}
tr:last-child td{border-bottom:0}
td.ssid{max-width:180px;overflow:hidden;text-overflow:ellipsis}
.hidden-ssid{font-style:italic;color:var(--dim)}
.band-5{color:var(--g5)} .band-2{color:var(--acc)}
.bars{display:inline-block;width:64px;height:6px;background:#0e1520;border-radius:3px;overflow:hidden;vertical-align:middle}
.bars i{display:block;height:100%;background:var(--ok)}
.rssi{display:inline-block;width:44px}
footer{margin-top:10px;color:var(--dim);font-size:12px;display:flex;gap:14px;flex-wrap:wrap}
.pill{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--ok);margin-right:6px}
.pill.busy{background:#ffb020}
.tabs{display:flex;gap:6px}
.tabs button{padding:6px 12px;font-size:12px;border:1px solid var(--line);background:var(--card);color:var(--dim)}
.tabs button.active{background:var(--acc);color:#04121f;border-color:var(--acc)}
.sname{max-width:180px;overflow:hidden;text-overflow:ellipsis}
.old{color:var(--dim)}
@media(max-width:640px){td.bssid,th.bssid{display:none}}
</style></head><body>
<header><h1>ESP32-C5 WiFi Scanner</h1><span class="badge" id="chip">…</span>
<div class="chips"><span class="chip">2.4G: <b id="c2">0</b></span><span class="chip" style="color:var(--g5)">5G: <b id="c5">0</b></span></div></header>
<div class="toolbar">
<div class="tabs"><button id="tabW" class="active">WiFi</button><button id="tabB">BLE</button></div>
<button id="scan">Quét ngay</button>
<label><input type="checkbox" id="auto" checked>Tự động (5s)</label>
<label title="Bật/tắt quét BLE (mặc định tắt)"><input type="checkbox" id="bleOn">BLE</label>
<span class="badge" id="state"><span class="pill"></span>Rảnh</span>
</div>
<table id="tW"><thead><tr>
<th data-k="ssid">SSID</th><th data-k="rssi">RSSI</th><th data-k="ch">Kênh</th><th data-k="band">Băng</th><th data-k="auth">Mã hóa</th><th class="bssid">BSSID</th>
</tr></thead><tbody id="rows"><tr><td colspan="6" style="color:var(--dim)">Đang tải…</td></tr></tbody></table>
<table id="tB" style="display:none"><thead><tr>
<th data-k="name">Tên/thiết bị</th><th data-k="rssi">RSSI</th><th data-k="addr">MAC</th><th data-k="age">Cập nhật</th>
</tr></thead><tbody id="brows"><tr><td colspan="4" style="color:var(--dim)">Đang tải…</td></tr></tbody></table>
<footer><span id="count">0 mạng</span><span id="age"></span><span id="up"></span><span>AP: 192.168.4.1</span></footer>
<script>
let tab='wifi',nets=[],bles=[],sortK='rssi',dir=-1,ageMs=-1,scanning=false;
const $=id=>document.getElementById(id);
function fmtAge(ms){if(ms<0)return'chưa quét';const s=Math.round(ms/1000);return s<60?s+'s trước':Math.round(s/60)+'p trước'}
function rssiPct(r){return Math.max(3,Math.min(100,Math.round((r+100)/70*100)))}
function esc(s){return s.replace(/[&<>"']/g,c=>({'&':'&','<':'<','>':'>','"':'"',"'":'&#39;'}[c]))}
async function load(){
 try{
  if(tab==='wifi'){
   const r=await fetch('/scan');const j=await r.json();
   scanning=j.scanning;ageMs=j.age_ms;nets=j.networks||[];render();
  }else{
   const r=await fetch('/ble');const j=await r.json();
   scanning=j.scanning;bles=j.devices||[];$('bleOn').checked=j.on;renderBle();
  }
 }catch(e){$('state').innerHTML='<span class="pill busy"></span>Mất kết nối'}
}
function setTab(t){tab=t;
 $('tabW').classList.toggle('active',t==='wifi');
 $('tabB').classList.toggle('active',t==='ble');
 $('tW').style.display=t==='wifi'?'':'none';
 $('tB').style.display=t==='ble'?'':'none';
 $('bleOn').parentNode.style.display=t==='ble'?'':'none';
 load()}
function render(){
 nets.sort((a,b)=>{const x=a[sortK],y=b[sortK];return (typeof x==='number'?x-y:String(x).localeCompare(String(y)))*dir});
 $('rows').innerHTML=nets.map(n=>`<tr>
  <td class="ssid">${n.hidden?'<span class="hidden-ssid">(ẩn)</span>':esc(n.ssid)}</td>
  <td><span class="rssi">${n.rssi}</span><span class="bars"><i style="width:${rssiPct(n.rssi)}%"></i></span></td>
  <td>${n.ch}</td><td class="${n.ch>14?'band-5':'band-2'}">${n.band}</td>
  <td>${n.auth}</td><td class="bssid" style="color:var(--dim)">${n.bssid}</td></tr>`).join('')
  ||'<tr><td colspan="6" style="color:var(--dim)">Không có mạng nào</td></tr>';
 const c2=nets.filter(n=>n.ch<=14).length,c5=nets.length-c2;
 $('c2').textContent=c2;$('c5').textContent=c5;
 $('count').textContent=nets.length+' mạng';
 $('age').textContent=fmtAge(ageMs);
 $('state').innerHTML=scanning?'<span class="pill busy"></span>Đang quét':'<span class="pill"></span>Rảnh';
}
function renderBle(){
 bles.sort((a,b)=>{const x=a[sortK],y=b[sortK];return (typeof x==='number'?x-y:String(x).localeCompare(String(y)))*dir});
 $('brows').innerHTML=bles.map(b=>{const old=b.age_ms>30000;return `<tr>
  <td class="sname">${b.name?esc(b.name):'<span class="old">(không tên)</span>'}</td>
  <td><span class="rssi">${b.rssi}</span><span class="bars"><i style="width:${rssiPct(b.rssi)}%;background:${old?'var(--dim)':'var(--ok)'}"></i></span></td>
  <td class="bssid" style="color:var(--dim)">${b.addr}</td>
  <td class="${old?'old':''}">${fmtAge(b.age_ms)}</td></tr>`}).join('')
  ||'<tr><td colspan="4" style="color:var(--dim)">Không có thiết bị BLE nào — chờ vài giây hoặc bật checkbox BLE</td></tr>';
 $('count').textContent=bles.length+' thiết bị';
 $('state').innerHTML=scanning?'<span class="pill busy"></span>Đang quét BLE':'<span class="pill"></span>BLE tắt';
}
document.querySelectorAll('th[data-k]').forEach(th=>th.onclick=()=>{
 const k=th.dataset.k;dir=(sortK===k)?-dir:(k==='rssi'?-1:1);sortK=k;
 document.querySelectorAll('th').forEach(t=>t.classList.remove('sorted'));th.classList.add('sorted');
 tab==='wifi'?render():renderBle()});
$('scan').onclick=load;
$('tabW').onclick=()=>setTab('wifi');
$('tabB').onclick=()=>setTab('ble');
$('bleOn').onchange=e=>fetch('/ble?on='+(e.target.checked?'1':'0'));
setTab('wifi');
load();
fetch('/status').then(r=>r.json()).then(s=>{
 $('chip').textContent=s.chip+' · '+s.cores+' core · '+(s.psram_bytes>>20)+'MB PSRAM · heap '+Math.round(s.free_heap/1024)+'KB';
 $('up').textContent='uptime '+Math.floor(s.uptime_s/60)+'p';
}).catch(()=>{});
setInterval(()=>{if($('auto').checked)load()},5000);
</script></body></html>)rawliteral";
