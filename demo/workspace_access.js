// Configuration UI is generated from discovered MCP schemas, never provider names.
$('open-connect').onclick=()=>$('connect-dialog').showModal();
$('close-connect').onclick=()=>$('connect-dialog').close();
$('open-access').onclick=showAccess;
$('close-access').onclick=()=>$('access-dialog').close();
$('import-server').onclick=()=>{
  try{
    let config=JSON.parse($('import-config').value),name=config.name||'';
    if(config.mcpServers){const entries=Object.entries(config.mcpServers);if(entries.length!==1)throw new Error('Paste one server entry at a time.');[name,config]=entries[0];}
    if(config.url){
      $('server-transport').value='http';$('server-url').value=config.url;
      const bearer=config.headers?.Authorization||config.headers?.authorization;
      $('server-auth').value=bearer?'bearer':config.auth==='oauth'?'oauth':'none';
      $('server-token').value=bearer?.replace(/^Bearer /i,'')||'';
    }else{
      if(!config.command)throw new Error('Provide command and args, or a remote MCP URL.');
      $('server-transport').value='stdio';
    }
    connectionFields();
    $('server-name').value=name;$('server-command').value=config.command||'';
    $('server-args').value=JSON.stringify(config.args||[],null,2);$('server-env').value=JSON.stringify(config.env||{},null,2);
    $('import-message').textContent='Configuration filled. Review it, then connect. Nothing has started yet.';
  }catch(e){$('import-message').textContent=e.message;}
};
function textField(parent,label,value,area=false){const id='scope-'+crypto.randomUUID();const l=el('label','field',label);l.htmlFor=id;const input=el(area?'textarea':'input');if(!area)input.type='text';input.id=id;input.value=value;parent.append(l,input);return input;}
function checkField(parent,label,checked){const l=el('label','scope-help');const input=el('input');input.type='checkbox';input.checked=checked;l.append(input,document.createTextNode(' '+label));parent.append(l);return input;}
function showAccess(){renderAccess();if(!$('access-dialog').open)$('access-dialog').showModal();}
function renderAccess(){
 const root=$('access-tools');root.replaceChildren();$('access-message').textContent='';
 if(!catalog.length){root.append(el('p','scope-help','Connect a server first. Its actual tools and argument fields will appear here.'));return;}
 const order=['Read / search','Modify / other','Send / share','High impact','Delete'];
 const grouped=[...catalog].sort((a,b)=>order.indexOf(a.capability)-order.indexOf(b.capability)||a.name.localeCompare(b.name));
 let lastGroup=null;
 const unrestricted=catalog.filter(t=>t.access.enabled&&!Object.keys(t.access.arguments||{}).length&&!t.access.result);
 $('coverage-summary').textContent=`${catalog.filter(t=>t.access.enabled).length} enabled · ${catalog.filter(t=>!t.access.enabled).length} blocked. `+(unrestricted.length?'Enabled without data restrictions: '+unrestricted.map(t=>t.name).join(', ')+'. Review every alternate route to the same source.':'No enabled tools have unrestricted data access.');
 for(const tool of grouped){
   const group=tool.capability||'Other';
   if(group!==lastGroup){root.append(el('h3','tool-group',group));lastGroup=group;}

   const rule=tool.access,card=el('details','access-tool'),summary=el('summary','',tool.name);
   const restrictions=Object.keys(rule.arguments||{}).length+(rule.result?1:0);
   summary.append(el('small','',!rule.enabled?'Blocked · no workspace permission':restrictions?'Allowed with '+restrictions+' data restriction(s)':'Allowed · no data restriction'));
   card.append(summary,el('p','scope-help',tool.description),el('p','access-count','Definition: '+tool.definition_status+' · Labels: '+(tool.labels.join(', ')||'none')));
   if(tool.definition_status!=='approved')card.append(el('p','scope-help','This definition also needs review in the dashboard. Granting access here does not approve a held or changed definition.'));
   const form=el('form'),enabled=checkField(form,'Allow the assistant to use this tool',rule.enabled);
   form.append(el('p','scope-help','Argument restrictions stop requests before execution. Values match exactly; they are not keyword or folder-prefix searches.'));
   const fields=[],props=tool.input_schema.properties||{};
   for(const [name,schema] of Object.entries(props)){
     if(!['string','integer','number','boolean'].includes(schema.type))continue;
     const row=el('div','argument-scope'),restricted=checkField(row,'Restrict '+name,Object.hasOwn(rule.arguments||{},name));
     const values=textField(row,'Allowed values · one per line',Object.hasOwn(rule.arguments||{},name)?rule.arguments[name].join('\n'):'',true);
     row.append(el('p','caption',schema.description||('Type: '+schema.type)));form.append(row);fields.push({name,schema,restricted,values});
   }
   const resultBox=el('div','argument-scope'),filter=checkField(resultBox,'Filter a returned collection to allowed records',!!rule.result);
   resultBox.append(el('p','scope-help','For a single JSON response only. Keep records whose chosen field matches an allowed value. Other envelope fields are removed. An unexpected result format is withheld entirely.'));
   const grid=el('div','scope-grid');
   const collection=textField(grid,'Collection path · items, data.records, or $',rule.result?.collection||'items');
   const field=textField(grid,'Field inside each record · id, folder, etc.',rule.result?.field||'id');resultBox.append(grid);
   const allow=textField(resultBox,'Allowed field values · one string per line',rule.result?.allow?.join('\n')||'',true);
   form.append(resultBox);
   const advanced=el('details');advanced.append(el('summary','','Advanced scope rules'));
   advanced.append(el('p','scope-help','Use dotted nested argument fields or numeric record identifiers. Empty allowed lists deny every value. This replaces the controls above when selected.'));
   const useRaw=checkField(advanced,'Use the rule below instead of the controls above',Object.keys(rule.arguments||{}).some(k=>!fields.some(f=>f.name===k))||(rule.result?.allow||[]).some(v=>typeof v!=='string'));
   const raw=textField(advanced,'Access rule JSON',JSON.stringify(rule,null,2),true);form.append(advanced);
   if(tool.capability==='Read / search')installRecordPicker(form,tool,{filter,collection,field,allow,raw,useRaw,enabled});
   const save=el('button','primary','Save access for this tool');save.type='submit';save.style.margin='15px 0';const feedback=el('p','source-message');feedback.setAttribute('role','status');form.append(save,feedback);
   form.onsubmit=async event=>{
     event.preventDefault();if(busy()){feedback.textContent='Finish or review the active chat request first.';return;}
     try{
       save.disabled=true;
       let next;
       if(useRaw.checked)next=JSON.parse(raw.value);
       else{
         const arguments={};
         for(const f of fields)if(f.restricted.checked){arguments[f.name]=f.values.value.split('\n').map(x=>x.trim()).filter(Boolean).map(v=>{
           if(f.schema.type==='integer'||f.schema.type==='number'){const n=Number(v);if(!Number.isFinite(n)||(f.schema.type==='integer'&&!Number.isInteger(n)))throw new Error('Use valid '+f.schema.type+' values for '+f.name);return n;}
           if(f.schema.type==='boolean'){if(!['true','false'].includes(v))throw new Error('Use true or false for '+f.name);return v==='true';}return v;
         });}
         next={enabled:enabled.checked,arguments,result:filter.checked?{collection:collection.value.trim(),field:field.value.trim(),allow:allow.value.split('\n').map(x=>x.trim()).filter(Boolean)}:null};
       }
       const data=await api('/api/access',{tool:tool.name,rule:next});renderSources(data);$('coverage-summary').textContent=`${catalog.filter(t=>t.access.enabled).length} enabled · ${catalog.filter(t=>!t.access.enabled).length} blocked. `+(catalog.some(t=>t.access.enabled&&!Object.keys(t.access.arguments||{}).length&&!t.access.result)?'Some enabled tools have no data restrictions; review alternate routes.':'All enabled tools have data restrictions.');
       tool.access=data.catalog.find(t=>t.name===tool.name).access;raw.value=JSON.stringify(tool.access,null,2);
       summary.lastChild.textContent=!tool.access.enabled?'Blocked · no workspace permission':Object.keys(tool.access.arguments).length||tool.access.result?'Allowed with data restrictions':'Allowed · no data restriction';
       feedback.textContent='Saved. The gateway will enforce this on subsequent calls.';
     }catch(e){feedback.textContent=e.message;}finally{save.disabled=false;}
   };
   card.append(form);root.append(card);
 }
}
