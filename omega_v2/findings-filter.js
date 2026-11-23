"use strict";
function bindFindingsFilter(form, items, render, pageSize=50) {
  const fields=["priority","severity","engine"];
  const query=form.elements.namedItem("query");
  for(const field of fields) {
    const select=form.elements.namedItem(field);
    select.replaceChildren(new Option("Todos",""));
    for(const v of [...new Set(items.map(item=>item[field]).filter(Boolean))].sort()) select.add(new Option(v,v));
  }
  query.value="";
  let page=0;
  function update() {
    const term=query.value.trim().toLocaleLowerCase();
    const matches=items.filter(item=>fields.every(field=>!form.elements.namedItem(field).value ||
      item[field]===form.elements.namedItem(field).value) && (!term || item.text.toLocaleLowerCase().includes(term)));
    const pages=Math.max(1,Math.ceil(matches.length/pageSize));
    page=Math.min(Math.max(0,page),pages-1);
    render(matches.slice(page*pageSize,(page+1)*pageSize));
    form.querySelector("output").textContent=matches.length+" de "+items.length+" hallazgos · Página "+(page+1)+" de "+pages;
    form.elements.namedItem("prev").disabled=page===0;
    form.elements.namedItem("next").disabled=page+1===pages;
  }
  form.onsubmit=e=>e.preventDefault();
  form.oninput=()=>{page=0;update();};
  form.elements.namedItem("prev").onclick=()=>{page--;update();};
  form.elements.namedItem("next").onclick=()=>{page++;update();};
  update();
}
const offlineForm=document.getElementById("report-filters");
if(offlineForm) {
  const groups=[...document.querySelectorAll("details.finding-group")];
  const records=[...document.querySelectorAll("li[data-priority]")].map(el=>({...el.dataset,text:el.textContent,el}));
  bindFindingsFilter(offlineForm,records,visible=>{
    const shown=new Set(visible.map(item=>item.el));
    for(const item of records)item.el.hidden=!shown.has(item.el);
    for(const group of groups){
      group.hidden=!group.querySelector("li:not([hidden])");
      group.open=!group.hidden;
    }
  });
}
