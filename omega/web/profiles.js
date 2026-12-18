"use strict";
let variantLibrary={variants:[],profiles:[]};
function field(labelText,input){
  const label=node("label",labelText);label.append(input);return label;
}
function checkbox(checked){
  const input=document.createElement("input");input.type="checkbox";input.checked=checked;return input;
}
function blockingChoice(value,inherited){
  const select=document.createElement("select");
  select.append(new Option("Heredado · "+(inherited?"bloqueante":"informativo"),""),
    new Option("Override · bloqueante","yes"),new Option("Override · informativo","no"));
  select.value=value==null?"":value?"yes":"no";return select;
}
function overrideValue(select){return select.value===""?null:select.value==="yes";}
function variantEditor(v,copy=false){
  const dialog=el("variant-dialog"),body=el("variant-fields");body.replaceChildren();
  const custom=copy||!v.predefined,name=node("input",""),parameter=document.createElement(v.options[1].length?"select":"input");
  name.value=copy?"":v.name;name.disabled=!custom;
  if(v.options[1].length)parameter.append(new Option("Predeterminado",""),...v.options[1].map(x=>new Option(x,x)));
  else{parameter.type="number";parameter.min=1;parameter.max=900;}
  parameter.value=v.parameter;parameter.disabled=!custom;
  const include=checkbox(v.included),block=checkbox(v.blocking),active=checkbox(v.active),preview=node("code",v.command);
  async function update(){preview.textContent=(await post("/api/v3/variant-preview",{template:v.template,parameter:parameter.value})).command;}
  parameter.onchange=()=>update().catch(err=>error(err,parameter));
  body.append(field("Nombre",name),field(v.options[0],parameter),field("Incluir",include),field("Bloqueante",block),field("Activa",active),preview,
    action("Guardar variante",async()=>{await post("/api/v3/variants",{id:copy?undefined:v.id,template:v.template,name:name.value,
      parameter:parameter.value,included:include.checked,blocking:block.checked,active:active.checked});dialog.close();await loadControls();}));
  dialog.showModal();
}
function variantButtons(control){
  const out=node("div","");
  for(const v of variantLibrary.variants.filter(v=>v.template===control)){
    const row=node("div","");row.className="row";
    row.append(node("span",v.name+(v.active?"":" · Inactiva")+(v.blocking?" · Bloqueante":"")));
    for(const [text,copy] of [[v.predefined?"Configurar":"Editar variante",false],[v.predefined?"Crear variante":"Duplicar",true]]){
      const button=action(text,()=>variantEditor(v,copy));button.disabled=!canConfigure;row.append(button);
    }
    out.append(row);
  }
  return out;
}
function profileEditor(id=""){
  const profile=variantLibrary.profiles.find(p=>p.id===id),out=el("profile-fields");
  const name=node("input",""),description=node("textarea",""),rows=[];
  name.value=profile?.name||"";description.value=profile?.description||"";
  out.replaceChildren(field("Nombre",name),field("Descripción",description));
  const groups=new Map();
  for(const v of variantLibrary.variants.filter(v=>v.active)){
    if(!groups.has(v.motor)){const group=node("details","");group.append(node("summary",v.motor));groups.set(v.motor,group);out.append(group);}
    const selected=checkbox(profile?Object.hasOwn(profile.selection,v.id):v.included);
    const choice=blockingChoice(profile?.selection[v.id],v.blocking);
    groups.get(v.motor).append(field(v.name,selected),field("Bloqueo",choice));rows.push({v,selected,choice});
  }
  const save=action("Guardar perfil",async()=>{
    const selection=Object.fromEntries(rows.filter(r=>r.selected.checked).map(r=>[r.v.id,overrideValue(r.choice)]));
    await post("/api/v3/profiles",{id:profile?.id,name:name.value,description:description.value,selection});await loadControls();
  });out.append(save);
  if(profile)out.append(action("Eliminar perfil",async()=>{if(await confirmar("¿Eliminar el perfil «"+(profile.name||id)+"»?","Eliminar perfil",true)){await post("/api/v3/profiles",{id,delete:true});await loadControls();}}));
  for(const c of out.querySelectorAll("button,input,textarea,select"))c.disabled=!canConfigure;
}
function profileList(){
  setOptions("profiles-select",[["Nuevo perfil",""],...variantLibrary.profiles.map(p=>[p.name,p.id])]);
  profileEditor(el("profiles-select").value);
}
function addScanVariants(){
  for(const box of [...el("motors").querySelectorAll("input[type=checkbox]")]){
    const variants=variantLibrary.variants.filter(v=>v.template===box.value);
    for(const v of variants){
      let check=box;
      if(!v.predefined){
        check=checkbox(v.included);check.value=v.id;check.dataset.motor=v.motor;
        box.closest("fieldset").append(field(v.name,check));
      }
      check.disabled=!v.active;check.checked=check.checked&&v.included&&v.active;
      check.dataset.template=v.template;
      const override=blockingChoice(null,v.blocking);
      override.dataset.variant=v.id;check.closest("label").after(field("Bloqueo de "+v.name,override));
    }
  }
  setOptions("scan-profile",[["Selección del producto",""],...variantLibrary.profiles.map(p=>[p.name,p.id])]);
  el("scan-profile").value="";
}
el("profiles-select").onchange=()=>profileEditor(el("profiles-select").value);
el("scan-profile").onchange=()=>{
  const profile=variantLibrary.profiles.find(p=>p.id===el("scan-profile").value);
  if(!profile)return;
  for(const box of el("motors").querySelectorAll("input[type=checkbox]")){
    box.checked=!box.disabled&&Object.hasOwn(profile.selection,box.value);
    const choice=el("motors").querySelector('select[data-variant="'+box.value+'"]');
    const value=profile.selection[box.value];if(choice)choice.value=value==null?"":value?"yes":"no";
  }
  updateRequestSummary();
};
el("variant-close").onclick=()=>el("variant-dialog").close();
