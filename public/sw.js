const C='bompunch-v4',F=['./','index.html','manifest.json','icon.svg'];
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(C).then(c=>c.addAll(F)))});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
async function notifyUpdate(){(await self.clients.matchAll({type:'window'})).forEach(c=>c.postMessage({update:true}))}
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=='GET'||u.pathname.startsWith('/api/'))return;
  // 앱 화면: 저장해 둔 걸 먼저 보여주고(서버가 잠들어 있어도 바로 뜸), 뒤에서 새 버전을 받아 둠. 달라졌으면 앱에 알림
  if(e.request.mode==='navigate'){
    e.respondWith((async()=>{
      const c=await caches.open(C),hit=await c.match('index.html'),old=hit?hit.clone():null;
      const net=fetch(e.request).then(async r=>{
        if(r.ok){
          const copy=r.clone();
          if(old){const [a,b]=await Promise.all([old.text(),copy.clone().text()]);if(a!==b)notifyUpdate()}
          await c.put('index.html',copy);
        }
        return r;
      }).catch(()=>null);
      if(hit){e.waitUntil(net);return hit}
      return (await net)||Response.error();
    })());
    return;
  }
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
