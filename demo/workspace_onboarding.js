let compatibilityReport=null;
function procedureState(){
 const connected=servers.filter(s=>s.status==='connected');
 $('procedure-status').textContent=connected.length?`${connected.length} source(s) connected. Discover features, grant access, run the denial check, then ask the chatbot.`:'Connect a source to begin. No tools are enabled automatically.';
 for(const id of ['step-discover','step-verify','step-chat'])$(id).disabled=busy()||!connected.length;
 $('step-connect').disabled=busy();$('step-access').disabled=busy();
}
async function showCompatibility(){
 const select=$('compatibility-server'),old=select.value;select.replaceChildren();
 for(const s of servers){const o=el('option','',s.name+' · '+s.status);o.value=s.name;select.append(o);}
 if(servers.some(s=>s.name===old))select.value=old;
 if(!$('compatibility-dialog').open)$('compatibility-dialog').showModal();
 await loadCompatibility();
}
async function loadCompatibility(){
 compatibilityReport=null;$('compatibility-report').replaceChildren();$('export-compatibility').disabled=true;
 const name=$('compatibility-server').value;
 if(!name){$('compatibility-message').textContent='Connect a source first. The same discovery report is used for every provider.';return;}
 try{$('compatibility-message').textContent='Reading negotiated metadata and gateway evidence…';
  compatibilityReport=await api('/api/compatibility?server='+encodeURIComponent(name));renderCompatibility();
  $('compatibility-message').textContent='Report refreshed. No upstream tool action was executed.';
 }catch(e){$('compatibility-message').textContent=e.message;}
}
function renderCompatibility(){
 const r=compatibilityReport,root=$('compatibility-report');root.replaceChildren();
 const summary=el('div','compat-summary');summary.append(el('strong','',r.server+' · '+r.status),el('div','',`${r.transport} · protocol ${r.protocol_version} · ${r.server_identity.name||'Anonymous server'} ${r.server_identity.version||''}`));root.append(summary);
 const cards=el('div','compat-cards');
 const caps=r.advertised_capabilities;
 for(const [title,text] of [
  ['Advertised features',Object.entries(caps).filter(([,on])=>on).map(([name])=>name).join(', ')||'No optional features advertised'],
  ['Tool access',`${r.counts.discovered} discovered · ${r.counts.ready} ready · ${r.counts.workspace_blocked} blocked · ${r.counts.definition_held} held definitions`],
  ['Enforcement',`${r.protection.mode} mode · input schema checks · explicit access grants · response quarantine ${r.protection.response_quarantine?'configured':'off'}`],
  ['Actual denial proof',r.denial_probe?`${r.denial_probe.passed?'Passed':'Failed'} · ${r.denial_probe.rule} · tool ${r.denial_probe.tool}`:'Not run. Disable a tool, then run the blocked-tool check.']]){
   const card=el('div','compat-card');card.append(el('strong','',title),el('span','',text));cards.append(card);
 }root.append(cards);
 root.append(el('h3','','Same demonstration steps'));
 for(const step of r.procedure)root.append(el('p','caption',step.step+' · '+step.status));
 root.append(el('h3','','Coverage and limits'));
 for(const warning of r.warnings)root.append(el('p','compat-warning',warning));
 const tools=el('details');tools.append(el('summary','','Discovered tool contracts'));
 for(const tool of r.tools){const row=el('div','compat-tool');row.append(el('strong','',tool.name),el('div','',`${tool.enabled?'Granted':'Denied'} · definition ${tool.definition} · schema ${tool.schema}`));
  if(tool.argument_scope_fields.length)row.append(el('div','','Restricted arguments: '+tool.argument_scope_fields.join(', ')));
  if(tool.record_scope)row.append(el('div','',`Record scope: ${tool.record_scope.collection}.${tool.record_scope.field} · ${tool.record_scope.allowed_value_count} allowed values`));tools.append(row);
 }root.append(tools);$('export-compatibility').disabled=false;
 $('verify-denial').disabled=busy()||!r.counts.workspace_blocked||r.status==='not connected';
}
$('open-compatibility').onclick=showCompatibility;$('close-compatibility').onclick=()=>$('compatibility-dialog').close();
$('refresh-compatibility').onclick=loadCompatibility;$('compatibility-server').onchange=loadCompatibility;
$('verify-denial').onclick=async()=>{
 if(busy())return;
 try{$('verify-denial').disabled=true;const name=$('compatibility-server').value;
  compatibilityReport=await api('/api/deny-probe',{server:name});renderCompatibility();
  $('compatibility-message').textContent=compatibilityReport.denial_probe?.passed?'Verified: the already-disabled tool was refused by workspace access before execution. The dashboard contains the correlated decision.':'The check did not establish an access denial. Inspect the report and dashboard.';
 }catch(e){$('compatibility-message').textContent=e.message;$('verify-denial').disabled=false;}
};
$('export-compatibility').onclick=()=>{
 if(!compatibilityReport)return;
 const url=URL.createObjectURL(new Blob([JSON.stringify(compatibilityReport,null,2)],{type:'application/json'}));
 const link=el('a');link.href=url;link.download='toolwarden-'+compatibilityReport.server+'-compatibility.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
};
$('step-connect').onclick=()=>$('connect-dialog').showModal();$('step-discover').onclick=showCompatibility;
$('step-access').onclick=showAccess;$('step-verify').onclick=showCompatibility;
$('step-chat').onclick=()=>{
 if(busy())return;
 const name=compatibilityReport?.server||servers.find(s=>s.status==='connected'&&s.available_tools>0)?.name;
 if(!name||!servers.some(s=>s.name===name&&s.available_tools>0)){$('procedure-status').textContent='Grant and approve at least one tool before starting chat.';showAccess();return;}
 chosen.clear();chosen.add(name);document.querySelectorAll('#source-list input').forEach(box=>box.checked=chosen.has(box.value));controls();$('prompt').focus();$('prompt').scrollIntoView({behavior:'smooth',block:'center'});
};
