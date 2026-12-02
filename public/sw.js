const C='bompunch-v3',F=['./','index.html','manifest.json','icon.svg'];
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(C).then(c=>c.addAll(F)))});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET'||new URL(e.request.url).pathname.startsWith('/api/'))return;
  e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));
});
// 푸시 알림: 서버가 보낸 제목·내용을 알림으로 띄움
self.addEventListener('push',e=>{
  let d={};try{d=e.data?e.data.json():{}}catch(er){}
  e.waitUntil(self.registration.showNotification(d.title||'봄펀치',{body:d.body||'',icon:'icon.svg',badge:'icon.svg',tag:'bompunch',data:{tab:d.tab||''}}));
});
// 알림을 누르면 앱(이미 열려 있으면 그 창)으로 이동
self.addEventListener('notificationclick',e=>{
  e.notification.close();
  const url='./'+(e.notification.data&&e.notification.data.tab?'?tab='+e.notification.data.tab:'');
  e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(list=>{
    for(const c of list){if('focus' in c){c.postMessage({tab:e.notification.data&&e.notification.data.tab});return c.focus()}}
    return self.clients.openWindow(url);
  }));
});
