function connectionFields(){
 const remote=$('server-transport').value==='http';
 $('local-settings').classList.toggle('hide',remote);$('remote-settings').classList.toggle('hide',!remote);
 $('server-command').required=!remote;$('server-url').required=remote;
 $('bearer-settings').classList.toggle('hide',$('server-auth').value!=='bearer');
 $('oauth-settings').classList.toggle('hide',$('server-auth').value!=='oauth');
}
$('server-transport').onchange=connectionFields;$('server-auth').onchange=connectionFields;connectionFields();
function renderSignIns(rows){const root=$('sign-in-list');root.replaceChildren();for(const row of rows){
 const link=el('a','signin','Sign in to '+row.server);link.href=row.url;link.target='_blank';link.rel='noopener noreferrer';root.append(link);
}}
async function refreshHealth(){try{
 const h=await api('/api/health');
 for(const [id,label,part] of [['health-chat','Chat model',h.chat],['health-detectors','Detectors',h.detectors],['health-reviewer','Reviewer',h.reviewer]]){
  if(!part)continue;const n=$(id);let detail=part.status;
  if(id==='health-detectors')detail=part.content_mode+' · '+(part.loaded?.length?'loaded: '+part.loaded.join(', '):'no learned model loaded')+(part.fallbacks?.length?' · fallback: '+part.fallbacks.join(', '):'');
  n.textContent=label+' · '+detail;n.classList.toggle('warning',['unavailable','missing','fallback'].includes(part.status));
 }
}catch(e){$('health-chat').textContent='Readiness unavailable';$('health-chat').classList.add('warning');}}
$('browse-resources').onclick=()=>{
 const select=$('resource-server');select.replaceChildren();for(const s of servers.filter(s=>s.status==='connected')){const o=el('option','',s.name);o.value=s.name;select.append(o);}
 $('resource-list').replaceChildren();$('resource-status').textContent='Select a source and list its advertised resources. Some servers expose tools only.';resourceTools();$('resources-dialog').showModal();
};
$('close-resources').onclick=()=>$('resources-dialog').close();
function resourceTools(){
 const select=$('resource-tool');select.replaceChildren();for(const t of catalog.filter(t=>t.server===$('resource-server').value)){
  const o=el('option','',t.name);o.value=t.name;select.append(o);
 }resourceFields();
}
function resourceFields(){const t=catalog.find(t=>t.name===$('resource-tool').value);const root=$('resource-field');root.replaceChildren();
 for(const [k,schema] of Object.entries(t?.input_schema.properties||{}))if(schema.type==='string'){const o=el('option','',k);o.value=k;root.append(o);}
}
$('resource-server').onchange=resourceTools;$('resource-tool').onchange=resourceFields;
$('list-resources').onclick=async()=>{
 try{const root=$('resource-list');root.replaceChildren();$('resource-status').textContent='Listing resource metadata…';
 const data=await api('/api/resources',{server:$('resource-server').value});
 for(const r of data.resources){const label=el('label','picker-row'),box=el('input');box.type='checkbox';box.value=r.uri;label.append(box,document.createTextNode(r.name+' · '+r.uri));root.append(label);}
 $('resource-status').textContent=data.resources.length?`${data.resources.length} resources shown${data.truncated?' · more may exist':''}. Select the URIs to grant.`:'No resources advertised. Use a permitted read/search tool’s record picker, or configure explicit argument values.';
 }catch(e){$('resource-status').textContent='Resource listing is unavailable: '+e.message;}
};
$('grant-resources').onclick=async()=>{
 try{if(busy())throw new Error('Finish the active chat or approval first.');const tool=catalog.find(t=>t.name===$('resource-tool').value),field=$('resource-field').value,selected=[...$('resource-list').querySelectorAll('input:checked')].map(n=>n.value);
 if(!tool||!field||!selected.length)throw new Error('Choose resources, a tool and its URI argument first.');
 const rule={...tool.access,enabled:true,arguments:{...tool.access.arguments,[field]:selected}};
 renderSources(await api('/api/access',{tool:tool.name,rule}));$('resource-status').textContent='Saved. Only the selected URI values are allowed for this tool argument. Other tools retain their own settings.';
 }catch(e){$('resource-status').textContent=e.message;}
};
function installRecordPicker(form,tool,controls){
 const box=el('details','picker');box.append(el('summary','','Choose records from a permitted preview'));
 box.append(el('p','scope-help','The tool must already be enabled. This makes a real read through ToolWarden and shows record identifiers and titles from the inspected response. Existing restrictions stay active.'));
 const args=textField(box,'Preview arguments · JSON object','{}',true),load=el('button','secondary','Load permitted record choices');load.type='button';
 const status=el('p','source-message'),choices=el('div');status.setAttribute('role','status');box.append(load,status,choices);
 load.onclick=async()=>{
  try{if(busy())throw new Error('Finish the active chat or approval first.');load.disabled=true;choices.replaceChildren();status.textContent='Reading through the gateway…';
   const data=await api('/api/preview',{tool:tool.name,arguments:JSON.parse(args.value)});
   if(data.is_error)throw new Error(data.control?.reason||'The read was refused or withheld. Review its access or dashboard decision.');
   if(!data.collections.length){status.textContent='No selectable JSON records were returned. Configure explicit restrictions for this response format.';return;}
   status.textContent='Select a collection and match field, choose values, then save the tool’s access below.';
   for(const collection of data.collections){
    const group=el('div','picker');group.append(el('h3','',collection.collection),el('p','caption',collection.shown+' of '+collection.total_returned+' returned records shown. This is the current permitted view.'));
    const field=el('select');field.setAttribute('aria-label','Match field in '+collection.collection);
    for(const f of collection.fields){const o=el('option','',f);o.value=f;field.append(o);}group.append(field);
    const rows=el('div','picker-list');collection.rows.forEach((row,i)=>{const label=el('label','picker-row'),check=el('input');check.type='checkbox';check.dataset.index=i;label.append(check,document.createTextNode(row.title));rows.append(label);});group.append(rows);
    const apply=el('button','secondary','Use selected values for access');apply.type='button';
    apply.onclick=()=>{
     const values=[...rows.querySelectorAll('input:checked')].map(n=>collection.rows[Number(n.dataset.index)].values[field.value]);
     if(!values.length){status.textContent='Select at least one record value.';return;}
     const unique=[...new Map(values.map(v=>[JSON.stringify(v),v])).values()];
     controls.filter.checked=true;controls.collection.value=collection.collection;controls.field.value=field.value;controls.allow.value=unique.join('\n');
     controls.raw.value=JSON.stringify({...tool.access,enabled:controls.enabled.checked,result:{collection:collection.collection,field:field.value,allow:unique}},null,2);
     controls.useRaw.checked=true;status.textContent='Selection prepared. Save access for this tool below. Matching values, such as folders, can cover multiple records.';
    };group.append(apply);choices.append(group);
   }
  }catch(e){status.textContent=e.message;}finally{load.disabled=false;}
 };
 form.append(box);
}
