
console.log('DocuVault static loaded');
window.addEventListener('unload', function(){
  try { navigator.sendBeacon('/logout'); }
  catch(e){ try{ fetch('/logout', { method:'GET', credentials:'same-origin' }); } catch(_){} }
});
