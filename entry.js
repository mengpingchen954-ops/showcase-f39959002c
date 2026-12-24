(()=>{
'use strict';
const pass=document.getElementById('pass'),show=document.getElementById('show');
const go=document.getElementById('go'),note=document.getElementById('note');
const form=pass.form;
const encoder=new TextEncoder();
show.onclick=()=>{
 const visible=pass.type==='password';
 pass.type=visible?'text':'password';
 show.setAttribute('aria-pressed',String(visible));
 show.setAttribute('aria-label',visible?'隐藏密码':'显示密码');
 pass.focus();
};
async function get(url,signal){
 const response=await fetch(url,{credentials:'omit',referrerPolicy:'no-referrer',signal});
 if(!response.ok)throw new Error('load');
 return response.arrayBuffer();
}
let pending;
pass.addEventListener('focus',()=>{
 if(!pending)pending=get('d/e8a51a7b5d9d4766089cbec8d95774de.bin?v=20').catch(()=>{pending=null;return null});
},{once:true});
form.onsubmit=async event=>{
 event.preventDefault();
 if(go.disabled)return;
 if(!window.crypto?.subtle){note.textContent='请在新版浏览器中通过 HTTPS 链接访问。';return}
 go.disabled=true;
 note.className='';note.textContent='正在验证，请稍候…';
 pass.removeAttribute('aria-invalid');
 let opened=false;
 try{
  const bytes=encoder.encode(pass.value.trim().toLowerCase().replace(/[-\s]/g,''));
  const base=await crypto.subtle.importKey('raw',bytes,'PBKDF2',false,['deriveKey']);
  bytes.fill(0);
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:new Uint8Array([111,253,125,214,52,176,144,79,153,8,29,220,127,91,203,67]),iterations:750000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
  const decrypt=(buf,label)=>crypto.subtle.decrypt({name:'AES-GCM',iv:buf.slice(0,12),additionalData:encoder.encode(label)},key,buf.slice(12));
  const open=async(url,label,signal)=>decrypt(await get(url,signal),label);
  if(!pending) pending=get('d/e8a51a7b5d9d4766089cbec8d95774de.bin?v=20').catch(e=>{pending=null;throw e});
  const code=await decrypt((await pending)||await get('d/e8a51a7b5d9d4766089cbec8d95774de.bin?v=20'),'catalog');
  opened=true;
  pass.value='';pass.type='password';
  const url=URL.createObjectURL(new Blob([code],{type:'text/javascript'}));
  try{const catalog=await import(url);catalog.default(open,decrypt)}finally{URL.revokeObjectURL(url)}
  window.addEventListener('pageshow',e=>{if(e.persisted) location.reload()});
 }catch(e){
  note.className='warn';
  const wrong=!opened&&e.name==='OperationError';
  note.textContent=wrong?'密码不正确，请核对后重试。':'加载未完成，请检查网络并刷新重试。';
  if(wrong){pass.setAttribute('aria-invalid','true');pass.select()}
  go.disabled=false;
 }
};
})();
