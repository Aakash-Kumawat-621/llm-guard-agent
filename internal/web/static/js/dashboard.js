// ═══════════════════════════════════════════════
//  State
// ═══════════════════════════════════════════════
let logs=[], filteredLogs=[], selected=new Set(), currentPage=1, pageSize=10, currentFilter='all';

function updateDate(){
  const n=new Date();
  document.getElementById('nowDate').textContent=
    n.toLocaleDateString('zh-CN',{year:'numeric',month:'long',day:'numeric',weekday:'long'});
}
updateDate(); setInterval(updateDate,60000);

function showToast(msg,ms=2200){
  const t=document.getElementById('toast');
  t.textContent=msg; t.classList.add('show');
  setTimeout(()=>t.classList.remove('show'),ms);
}
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function normalizeLogEntry(value){
  if(!value || typeof value!=='object' || Array.isArray(value)) return null;
  const text=(field,max=1048576)=>typeof value[field]==='string' ? value[field].slice(0,max) : '';
  return {
    time:text('time',64),
    ip:text('ip',255),
    guard_type:text('guard_type',255),
    type:text('type',64),
    content:text('content'),
    keyword:text('keyword',4096)
  };
}
function normalizeLogs(data){
  return Array.isArray(data) ? data.map(normalizeLogEntry).filter(Boolean).slice(0,100000) : [];
}

function aggregateIpDetails(data){
  const map = new Map();
  data.forEach(row=>{
    if(!row.ip) return;
    const key = row.ip;
    if(!map.has(key)){
      map.set(key,{
        ip:key,
        count:0,
        firstTime:row.time||'',
        lastTime:row.time||'',
        typeCounts:{}
      });
    }
    const item = map.get(key);
    item.count += 1;
    if(row.time && (!item.firstTime || row.time < item.firstTime)) item.firstTime = row.time;
    if(row.time && (!item.lastTime || row.time > item.lastTime)) item.lastTime = row.time;
    if(row.guard_type) item.typeCounts[row.guard_type] = (item.typeCounts[row.guard_type]||0)+1;
  });
  return Array.from(map.values()).map(item=>{
    let topType='—', topCount=0;
    Object.entries(item.typeCounts).forEach(([type,count])=>{
      if(count>topCount){
        topType=type;
        topCount=count;
      }
    });
    return {
      ip:item.ip,
      count:item.count,
      firstTime:item.firstTime || '—',
      lastTime:item.lastTime || '—',
      topType
    };
  }).sort((a,b)=>{
    if(b.count!==a.count) return b.count-a.count;
    return String(b.lastTime).localeCompare(String(a.lastTime));
  });
}

function renderIpDrawer(){
  const listEl=document.getElementById('ipDrawerList');
  const summaryCount=document.getElementById('ipSummaryCount');
  const summaryHits=document.getElementById('ipSummaryHits');
  const subEl=document.getElementById('ipDrawerSub');
  const ipRows=aggregateIpDetails(filteredLogs);
  summaryCount.textContent=ipRows.length;
  summaryHits.textContent=filteredLogs.filter(r=>r.ip).length;
  subEl.textContent=currentFilter==='all'
    ? '按全部日志范围统计来源 IP'
    : `按 ${currentFilter} 的筛选结果统计来源 IP`;
  if(!ipRows.length){
    listEl.innerHTML='<div class="ip-empty">当前筛选范围内没有可用的来源 IP 记录</div>';
    return;
  }
  listEl.innerHTML=ipRows.map(item=>`
    <div class="ip-item">
      <div class="ip-item-top">
        <div class="ip-addr">${esc(item.ip)}</div>
        <div class="ip-count">${item.count} 次</div>
      </div>
      <div class="ip-meta">
        <div class="ip-meta-block">
          <div class="ip-meta-label">首次出现</div>
          <div class="ip-meta-value mono">${esc(item.firstTime)}</div>
        </div>
        <div class="ip-meta-block">
          <div class="ip-meta-label">最近出现</div>
          <div class="ip-meta-value mono">${esc(item.lastTime)}</div>
        </div>
        <div class="ip-meta-block" style="grid-column: 1 / -1;">
          <div class="ip-meta-label">命中的主要类型</div>
          <div class="ip-meta-value">${esc(item.topType)}</div>
        </div>
      </div>
    </div>
  `).join('');
}

function openIpDrawer(){
  renderIpDrawer();
  document.getElementById('ipDrawer').classList.add('show');
  document.getElementById('ipDrawer').setAttribute('aria-hidden','false');
  document.getElementById('ipDrawerBackdrop').classList.add('show');
  document.body.style.overflow='hidden';
}

function closeIpDrawer(){
  document.getElementById('ipDrawer').classList.remove('show');
  document.getElementById('ipDrawer').setAttribute('aria-hidden','true');
  document.getElementById('ipDrawerBackdrop').classList.remove('show');
  document.body.style.overflow='';
}

function handleIpCardKeydown(e){
  if(e.key==='Enter' || e.key===' '){
    e.preventDefault();
    openIpDrawer();
  }
}

// ── Helpers ──
function getDateStr(d){ return d.toISOString().slice(0,10); }
function daysBefore(n){
  const d=new Date(); d.setDate(d.getDate()-n);
  return getDateStr(d);
}
function countByDate(data, dateStr){
  return data.filter(r=>r.time&&r.time.startsWith(dateStr)).length;
}
function ipsByDate(data, dateStr){
  return new Set(data.filter(r=>r.time&&r.time.startsWith(dateStr)&&r.ip).map(r=>r.ip)).size;
}

// ── Date Filter ──
function buildDateFilter(){
  const dates = new Set();
  logs.forEach(r=>{ if(r.time){ dates.add(r.time.split(' ')[0]); } });
  const sorted = Array.from(dates).sort().reverse();
  const container = document.getElementById('dateFilter');
  container.innerHTML = '<span class="date-filter-label">日期筛选</span>';
  // "全部" pill
  const allBtn = document.createElement('button');
  allBtn.className = 'date-pill' + (currentFilter==='all'?' active':'');
  allBtn.setAttribute('data-filter','all');
  allBtn.append(document.createTextNode('全部 '));
  const allCount=document.createElement('span');
  allCount.className='pill-count';
  allCount.textContent=logs.length;
  allBtn.appendChild(allCount);
  allBtn.addEventListener('click',function(){ setDateFilter('all',this); });
  container.appendChild(allBtn);
  // Per-date pills
  sorted.forEach(d=>{
    const cnt = countByDate(logs, d);
    const btn = document.createElement('button');
    btn.className = 'date-pill' + (currentFilter===d?' active':'');
    btn.setAttribute('data-filter', d);
    btn.append(document.createTextNode(d+' '));
    const count=document.createElement('span');
    count.className='pill-count';
    count.textContent=cnt;
    btn.appendChild(count);
    btn.addEventListener('click',function(){ setDateFilter(d,this); });
    container.appendChild(btn);
  });
}
function setDateFilter(filter, btn){
  currentFilter = filter;
  document.querySelectorAll('.date-pill').forEach(b=>b.classList.remove('active'));
  if(btn) btn.classList.add('active');
  if(filter==='all'){
    filteredLogs = logs;
  } else {
    filteredLogs = logs.filter(r=>r.time&&r.time.startsWith(filter));
  }
  currentPage = 1;
  selected.clear();
  renderAll();
}

// ── Trend calculation ──
function calcTrend(current, previous){
  if(previous===0 && current===0) return {pct:0, dir:'flat'};
  if(previous===0) return {pct:100, dir:'up'};
  const pct = Math.round(((current-previous)/previous)*100);
  if(pct===0) return {pct:0, dir:'flat'};
  return {pct:Math.abs(pct), dir: pct>0?'up':'down'};
}
function renderTrendEl(elId, trend, label){
  const el = document.getElementById(elId);
  if(!el) return;
  if(trend.dir==='flat'){
    el.innerHTML = '<span class="trend-flat">— 持平</span><span class="trend-label">'+label+'</span>';
    return;
  }
  const isUp = trend.dir==='up';
  const cls = isUp ? 'trend-up' : 'trend-down';
  const arrow = isUp ? '↑' : '↓';
  el.innerHTML = '<span class="'+cls+'"><span class="trend-arrow">'+arrow+'</span> '+trend.pct+'%</span><span class="trend-label">'+label+'</span>';
}

// ── Stats ──
function renderStats(){
  const today = getDateStr(new Date());
  const yesterday = daysBefore(1);

  // Use filteredLogs for display, but always compute trends from full logs
  const displayLogs = filteredLogs;
  const todayCnt = countByDate(logs, today);
  const yesterdayCnt = countByDate(logs, yesterday);

  const tc={};
  displayLogs.forEach(r=>{if(r.guard_type) tc[r.guard_type]=(tc[r.guard_type]||0)+1;});
  let topType='—',topVal=0;
  for(const[k,v] of Object.entries(tc)){if(v>topVal){topVal=v;topType=k;}}
  const ips=new Set(displayLogs.map(r=>r.ip).filter(Boolean));

  document.getElementById('s-total').textContent = displayLogs.length;
  document.getElementById('s-today').textContent = todayCnt;
  document.getElementById('s-top').textContent = topType.length>12?topType.slice(0,12)+'…':topType;
  document.getElementById('s-ips').textContent = ips.size;
  document.getElementById('totalCount').textContent = displayLogs.length+' 条';

  // Trend: cumulative — compare this week (last 7 days) vs previous week
  let thisWeek=0, lastWeek=0;
  for(let i=0;i<7;i++){
    thisWeek += countByDate(logs, daysBefore(i));
    lastWeek += countByDate(logs, daysBefore(i+7));
  }
  renderTrendEl('trend-total', calcTrend(thisWeek, lastWeek), '较上周');

  // Trend: today vs yesterday
  renderTrendEl('trend-today', calcTrend(todayCnt, yesterdayCnt), '较昨日');

  // Trend: IPs today vs yesterday
  const ipsToday = ipsByDate(logs, today);
  const ipsYesterday = ipsByDate(logs, yesterday);
  renderTrendEl('trend-ips', calcTrend(ipsToday, ipsYesterday), '较昨日');
}

// ── Table ──
function typeBadge(type){
  if(!type) return '';
  const map={input:'bi',output:'bo',filename:'bf'};
  const cls=map[type]||'bg';
  const lbl={input:'输入',output:'输出',filename:'文件名'}[type]||type;
  return `<span class="badge ${cls}">${esc(lbl)}</span>`;
}
function guardBadge(gt){
  if(!gt) return `<span style="color:var(--txt-quaternary)">—</span>`;
  return `<span class="badge bg">${esc(gt)}</span>`;
}

function renderTable(){
  const tbody=document.getElementById('logTbody');
  tbody.innerHTML='';
  const data = filteredLogs;
  const start=(currentPage-1)*pageSize, end=Math.min(start+pageSize,data.length);
  if(!data.length){
    tbody.innerHTML=`<tr><td colspan="6"><div class="empty-state"><div class="empty-icon">🔍</div><div class="empty-txt">暂无拦截日志</div></div></td></tr>`;
    return;
  }
  for(let i=start;i<end;i++){
    const row=data[data.length-1-i];
    const checked=selected.has(i)?'checked':'';
    const tr=document.createElement('tr');
    tr.innerHTML=`<td><input type="checkbox" class="row-check" data-idx="${i}" ${checked}></td><td><span class="td-time">${esc(row.time||'')}</span></td><td>${guardBadge(row.guard_type)}</td><td>${typeBadge(row.type)}</td><td><div class="td-content">${esc(row.content||'')}</div></td><td><span class="td-kw">${esc(row.keyword||'')}</span></td>`;
    tbody.appendChild(tr);
  }
  document.querySelectorAll('.row-check').forEach(cb=>{
    cb.onclick=function(){
      const idx=parseInt(this.getAttribute('data-idx'));
      if(this.checked) selected.add(idx); else selected.delete(idx);
      updateSelectAll();
    };
  });
  updateSelectAll();
}

// ── Charts ──
let typeCI, trendCI;
function renderTypeChart(){
  if(!typeCI) typeCI=echarts.init(document.getElementById('typeChart'));
  const cnt={};
  filteredLogs.forEach(r=>{if(r.guard_type) cnt[r.guard_type]=(cnt[r.guard_type]||0)+1;});
  const data=Object.entries(cnt).map(([name,value])=>({name,value}));
  const pal=['#6366f1','#8b5cf6','#0891b2','#ea580c','#e11d48','#ca8a04','#16a34a'];
  const hasData = data.length > 0;

  typeCI.setOption({
    backgroundColor:'transparent',
    color: hasData ? pal : ['transparent'],
    tooltip: hasData ? {
      trigger:'item',
      backgroundColor:'rgba(255,255,255,0.95)',
      borderColor:'rgba(0,0,0,0.06)',
      textStyle:{color:'#1d1d1f',fontFamily:'Inter',fontSize:14,fontWeight:500},
      extraCssText:'border-radius:14px;box-shadow:0 8px 30px rgba(0,0,0,0.1);backdrop-filter:blur(10px);'
    } : {show:false},
    legend:{
      orient:'horizontal',left:'center',bottom:4,
      textStyle:{color:'#515154',fontSize:12,fontFamily:'Inter',fontWeight:500},
      icon:'circle',itemWidth:8,itemHeight:8,itemGap:14,
      show: hasData,
      type:'scroll',
      pageIconColor:'#8b5cf6',
      pageTextStyle:{color:'#6e6e73',fontSize:11}
    },
    series:[{
      type:'pie',radius:['42%','68%'],center:['50%','42%'],
      data: hasData ? data : [{name:'暂无数据',value:1}],
      label: hasData ? {show:false} : {
        show:true,
        position:'center',
        formatter:'暂无数据',
        fontSize:14,
        fontWeight:500,
        color:'#9ca3af',
        fontFamily:'Inter'
      },
      emphasis: hasData ? {
        itemStyle:{shadowBlur:20,shadowColor:'rgba(0,0,0,0.08)'},
        scaleSize:6
      } : {disabled:true},
      itemStyle: hasData ? {
        borderWidth:3,borderColor:'rgba(255,255,255,0.8)',borderRadius:6
      } : {
        color:'transparent',
        borderColor:'#d1d5db',
        borderWidth:2,
        borderType:'dashed',
        borderRadius:0
      },
      silent: !hasData
    }]
  });
}
function renderTrendChart(){
  if(!trendCI) trendCI=echarts.init(document.getElementById('trendChart'));
  const dc={};
  filteredLogs.forEach(r=>{const d=(r.time||'').split(' ')[0];if(d) dc[d]=(dc[d]||0)+1;});
  const days=Object.keys(dc).sort(), vals=days.map(d=>dc[d]);
  trendCI.setOption({
    backgroundColor:'transparent',
    tooltip:{
      trigger:'axis',
      axisPointer:{type:'cross',crossStyle:{color:'#6e6e73'},lineStyle:{color:'rgba(0,0,0,0.06)'}},
      backgroundColor:'rgba(255,255,255,0.95)',
      borderColor:'rgba(0,0,0,0.06)',
      textStyle:{color:'#1d1d1f',fontFamily:'Inter',fontSize:14,fontWeight:500},
      extraCssText:'border-radius:14px;box-shadow:0 8px 30px rgba(0,0,0,0.1);backdrop-filter:blur(10px);'
    },
    grid:{left:44,right:18,top:24,bottom:40},
    xAxis:{
      type:'category',data:days,
      axisLabel:{color:'#6e6e73',fontSize:12,fontFamily:'JetBrains Mono',fontWeight:500},
      axisLine:{lineStyle:{color:'rgba(0,0,0,0.06)'}},
      splitLine:{show:false}
    },
    yAxis:{
      type:'value',
      axisLabel:{color:'#6e6e73',fontSize:12,fontFamily:'JetBrains Mono',fontWeight:500},
      splitLine:{lineStyle:{color:'rgba(0,0,0,0.04)',type:'dashed'}}
    },
    series:[
      {type:'bar',data:vals,barMaxWidth:36,
        itemStyle:{
          color:{type:'linear',x:0,y:0,x2:0,y2:1,
            colorStops:[
              {offset:0,color:'rgba(99,102,241,0.7)'},
              {offset:1,color:'rgba(99,102,241,0.08)'}
            ]},
          borderRadius:[8,8,0,0]
        }
      },
      {type:'line',data:vals,smooth:.4,symbol:'circle',symbolSize:7,
        lineStyle:{color:'#8b5cf6',width:2.5},
        itemStyle:{color:'#8b5cf6',borderColor:'#fff',borderWidth:2},
        areaStyle:{color:{type:'linear',x:0,y:0,x2:0,y2:1,
          colorStops:[
            {offset:0,color:'rgba(139,92,246,0.12)'},
            {offset:1,color:'rgba(139,92,246,0.01)'}
          ]}}
      },
    ]
  });
}

// ── Pagination ──
function renderPagination(){
  const total=Math.ceil(filteredLogs.length/pageSize);
  const ul=document.getElementById('pagination');
  ul.innerHTML='';
  if(total<=1) return;
  const prev=document.createElement('button');
  prev.className='pg-btn'; prev.textContent='‹';
  prev.onclick=()=>{if(currentPage>1){currentPage--;renderAll();}};
  ul.appendChild(prev);
  let s=Math.max(1,currentPage-3), e=Math.min(total,s+6);
  if(e-s<6) s=Math.max(1,e-6);
  for(let i=s;i<=e;i++){
    const b=document.createElement('button');
    b.className='pg-btn'+(i===currentPage?' active':'');
    b.textContent=i;
    const p=i; b.onclick=()=>{currentPage=p;renderAll();};
    ul.appendChild(b);
  }
  const next=document.createElement('button');
  next.className='pg-btn'; next.textContent='›';
  next.onclick=()=>{if(currentPage<total){currentPage++;renderAll();}};
  ul.appendChild(next);
}

function renderAll(){
  renderStats();renderTable();renderTypeChart();renderTrendChart();renderPagination();
  if(document.getElementById('ipDrawer').classList.contains('show')) renderIpDrawer();
}

// ── Data ──
function fetchLogs(){
  fetch('/api/logs',{headers:{Accept:'application/json'},cache:'no-store'}).then(r=>{
    if(!r.ok) throw new Error('request failed');
    return r.json();
  }).then(data=>{
    logs=normalizeLogs(data);
    filteredLogs=logs;
    currentFilter='all';
    selected.clear(); currentPage=1;
    buildDateFilter();
    renderAll();
  }).catch(()=>showToast('获取日志失败'));
}
function importLog(){
  const file=document.getElementById('importFile').files[0];
  if(!file) return;
  if(file.size>10*1024*1024) return showToast('日志文件不得超过 10 MiB');
  const reader=new FileReader();
  reader.onload=function(e){
    try{
      const lines=e.target.result.trim().split(/\r?\n/);
      logs=normalizeLogs(lines.filter(Boolean).map(l=>JSON.parse(l)));
      filteredLogs=logs;
      currentFilter='all';
      selected.clear(); currentPage=1;
      buildDateFilter();
      renderAll();
      showToast('已导入 '+logs.length+' 条日志');
    }catch{showToast('日志文件格式错误');}
  };
  reader.readAsText(file);
}
function exportSelected(){
  if(!selected.size) return showToast('请先勾选要导出的日志');
  const data = filteredLogs;
  const arr=Array.from(selected).map(idx=>data[data.length-1-idx]);
  const content=arr.map(r=>JSON.stringify(r)).join('\n');
  const blob=new Blob([content],{type:'application/json'});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a'); a.href=url; a.download='guard_logs_'+Date.now()+'.json'; a.click();
  URL.revokeObjectURL(url);
  showToast('已导出 '+arr.length+' 条日志');
}
function deleteSelected(){
  if(!selected.size) return showToast('请先勾选要删除的日志');
  if(!confirm('确定删除选中的 '+selected.size+' 条日志？')) return;
  const data = filteredLogs;
  const arr=Array.from(selected).map(idx=>data[data.length-1-idx]);
  fetch('/api/delete_logs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(arr)})
    .then(()=>{fetchLogs();showToast('已删除选中日志');});
}
function toggleSelectAll(cb){
  const data = filteredLogs;
  const s=(currentPage-1)*pageSize, e=Math.min(s+pageSize,data.length);
  if(cb.checked){for(let i=s;i<e;i++) selected.add(i);}
  else{for(let i=s;i<e;i++) selected.delete(i);}
  renderTable();
}
function updateSelectAll(){
  const data = filteredLogs;
  const s=(currentPage-1)*pageSize, e=Math.min(s+pageSize,data.length);
  let all=true;
  for(let i=s;i<e;i++){if(!selected.has(i)){all=false;break;}}
  document.getElementById('selectAll').checked=(e>s)&&all;
}
function changePageSize(){pageSize=parseInt(document.getElementById('pageSize').value);currentPage=1;renderAll();}

document.addEventListener('keydown',e=>{
  if(e.key==='Escape') closeIpDrawer();
});

window.addEventListener('resize',()=>{typeCI&&typeCI.resize();trendCI&&trendCI.resize();});
document.getElementById('ip-stat-card').addEventListener('click',openIpDrawer);
document.getElementById('ip-stat-card').addEventListener('keydown',handleIpCardKeydown);
document.getElementById('importFile').addEventListener('change',importLog);
document.getElementById('refresh-logs-button').addEventListener('click',fetchLogs);
document.getElementById('export-logs-button').addEventListener('click',exportSelected);
document.getElementById('delete-logs-button').addEventListener('click',deleteSelected);
document.getElementById('selectAll').addEventListener('change',event=>toggleSelectAll(event.currentTarget));
document.getElementById('pageSize').addEventListener('change',changePageSize);
document.getElementById('ipDrawerBackdrop').addEventListener('click',closeIpDrawer);
document.getElementById('ip-close-button').addEventListener('click',closeIpDrawer);
setInterval(fetchLogs,30000);
fetchLogs();
