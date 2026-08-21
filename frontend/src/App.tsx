import { ChangeEvent, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity, Boxes, Check, ChevronDown, CircleDot, Clipboard, Download, FileCode2,
  FileUp, FolderOpen, GitBranch, Globe2, HardDrive, Info, Layers3, Network, Radar,
  RefreshCw, Search, ServerCog, ShieldCheck, SlidersHorizontal, TerminalSquare, X,
} from 'lucide-react'
import type { Analysis, CaptureStatus, Category, Event, LabContext, Process, Summary } from './types'

const API = '/api'
const nav: { id: Category; label: string; icon: typeof Activity }[] = [
  { id: 'all', label: 'All activity', icon: Activity },
  { id: 'process', label: 'Processes', icon: GitBranch },
  { id: 'file', label: 'Files', icon: FolderOpen },
  { id: 'registry', label: 'Registry', icon: FileCode2 },
  { id: 'service', label: 'Services', icon: ServerCog },
  { id: 'task', label: 'Scheduled tasks', icon: Clipboard },
  { id: 'persistence', label: 'Persistence', icon: Layers3 },
  { id: 'network', label: 'Network', icon: Network },
  { id: 'dns', label: 'DNS', icon: Globe2 },
]
const tones: Record<string, string> = { process: '#ad8cff', file: '#4eb8e9', registry: '#f0b84c', network: '#3bc89b', dns: '#64d8c1', image: '#b38bea', persistence: '#f07d70', service: '#f07d70', task: '#f07d70', telemetry: '#7c92aa' }

async function fetchJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init)
  const body = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(body.detail || `${response.status} ${response.statusText}`)
  return body as T
}
function formatTime(value: string) { return new Date(value).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3 }) }
function formatDate(value?: string | null) { return value ? new Date(value).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : 'Unknown' }
function targetOf(event: Event) { return event.category === 'network' ? `${event.domain || event.dst_ip || event.target || '—'}${event.dst_port ? `:${event.dst_port}` : ''}` : event.target || event.process_path || event.detail || '—' }

export default function App() {
  const [analyses, setAnalyses] = useState<Analysis[]>([])
  const [analysisId, setAnalysisId] = useState<number | null>(null)
  const [events, setEvents] = useState<Event[]>([])
  const [summary, setSummary] = useState<Summary | null>(null)
  const [processes, setProcesses] = useState<Process[]>([])
  const [lab, setLab] = useState<LabContext | null>(null)
  const [capture, setCapture] = useState<CaptureStatus | null>(null)
  const [health, setHealth] = useState<{status: string; tshark: boolean} | null>(null)
  const [category, setCategory] = useState<Category>('all')
  const [source, setSource] = useState('all')
  const [query, setQuery] = useState('')
  const deferredQuery = useDeferredValue(query)
  const [selectedEvent, setSelectedEvent] = useState<Event | null>(null)
  const [caseOpen, setCaseOpen] = useState(false)
  const [loading, setLoading] = useState(true)
  const [uploading, setUploading] = useState(false)
  const [error, setError] = useState('')
  const [reload, setReload] = useState(0)
  const logInput = useRef<HTMLInputElement>(null)
  const contextInput = useRef<HTMLInputElement>(null)
  const loadedAnalysis = useRef<number | null>(null)

  useEffect(() => {
    Promise.all([fetchJSON<Analysis[]>(`${API}/analyses`), fetchJSON<{status: string; tshark: boolean}>(`${API}/health`)]).then(async ([list, status]) => {
      if (!list.length) { await fetchJSON(`${API}/demo`, { method: 'POST' }); list = await fetchJSON(`${API}/analyses`) }
      setAnalyses(list); setAnalysisId(current => current || list[0]?.id || null); setHealth(status)
    }).catch(e => setError(e.message)).finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    if (!analysisId) return
    if (loadedAnalysis.current !== analysisId) setLoading(true)
    setSelectedEvent(null)
    const params = new URLSearchParams()
    if (category !== 'all') params.set('category', category)
    if (deferredQuery.trim()) params.set('search', deferredQuery.trim())
    const suffix = params.size ? `?${params}` : ''
    Promise.all([
      fetchJSON<Event[]>(`${API}/analyses/${analysisId}/events${suffix}`),
      fetchJSON<Summary>(`${API}/analyses/${analysisId}/summary`),
      fetchJSON<Process[]>(`${API}/analyses/${analysisId}/processes`),
      fetchJSON<LabContext>(`${API}/analyses/${analysisId}/lab-context`),
      fetchJSON<CaptureStatus>(`${API}/analyses/${analysisId}/capture`),
    ]).then(([eventData, summaryData, processData, labData, captureData]) => {
      setEvents(eventData); setSummary(summaryData); setProcesses(processData); setLab(labData); setCapture(captureData); setError(''); loadedAnalysis.current = analysisId
    }).catch(e => setError(e.message)).finally(() => setLoading(false))
  }, [analysisId, category, deferredQuery, reload])

  useEffect(() => {
    if (!analysisId) return
    const timer = window.setInterval(() => setReload(value => value + 1), capture?.status === 'capturing' ? 2000 : 10000)
    return () => window.clearInterval(timer)
  }, [analysisId, capture?.status])

  const visible = useMemo(() => source === 'all' ? events : events.filter(event => event.source === source), [events, source])
  const sources = Object.keys(summary?.sources || {})
  const current = analyses.find(item => item.id === analysisId)

  async function uploadLogs(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]; if (!file) return
    setUploading(true); setError('')
    const form = new FormData(); form.append('file', file)
    try {
      const result = await fetchJSON<Analysis>(`${API}/ingest`, { method: 'POST', body: form })
      const list = await fetchJSON<Analysis[]>(`${API}/analyses`); setAnalyses(list); setAnalysisId(result.id); setReload(value => value + 1)
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setUploading(false); event.target.value = '' }
  }

  async function uploadContext(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]; if (!file || !analysisId) return
    try {
      const payload = JSON.parse(await file.text())
      await fetchJSON(`${API}/analyses/${analysisId}/lab-context`, { method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload) })
      setReload(value => value + 1)
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { event.target.value = '' }
  }

  function exportCSV() {
    const cells = (values: unknown[]) => values.map(value => `"${String(value ?? '').replaceAll('"', '""')}"`).join(',')
    const csv = [cells(['timestamp','source','category','process','pid','action','target','detail']), ...visible.map(event => cells([event.timestamp,event.source,event.category,event.process_name,event.process_pid,event.action,targetOf(event),event.detail]))].join('\r\n')
    const link = document.createElement('a'); link.href = URL.createObjectURL(new Blob([csv], {type: 'text/csv'})); link.download = `${current?.name || 'localrun'}-events.csv`; link.click(); URL.revokeObjectURL(link.href)
  }

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Radar size={19}/></div><span>LOCAL<b>RUN</b></span><em>VIEWER</em></div>
      <div className="scope-label">INVESTIGATION</div>
      <nav>{nav.map(item => <button key={item.id} onClick={() => setCategory(item.id)} className={category === item.id ? 'active' : ''}>
        <item.icon size={16}/><span>{item.label}</span><b>{item.id === 'all' ? summary?.total_events : summary?.categories[item.id] || 0}</b>
      </button>)}</nav>
      <div className="scope-label">LAB STATUS</div>
      <button className="lab-nav" onClick={() => contextInput.current?.click()}><ServerCog size={17}/><div><strong>{lab?.present ? `${lab.environment_type.toUpperCase()} · ${lab.hostname || 'guest'}` : 'No lab metadata'}</strong><span>{lab?.present ? `Readiness: ${lab.overall}` : 'Import lab context JSON'}</span></div><i className={`dot ${lab?.overall || 'unknown'}`}/></button>
      <div className="sidebar-foot"><CircleDot size={9} fill="currentColor"/><span>{health?.status === 'ok' ? 'LOCAL API ONLINE' : 'API OFFLINE'}</span><b>v0.2</b></div>
    </aside>

    <main>
      <header>
        <div className="case-wrap"><span>CASE</span><button className="case-button" onClick={() => setCaseOpen(!caseOpen)}>{current?.name || 'Select analysis'}<ChevronDown size={14}/></button>
          {caseOpen && <div className="case-menu">{analyses.map(item => <button key={item.id} onClick={() => { setAnalysisId(item.id); setCaseOpen(false) }} className={item.id === analysisId ? 'selected' : ''}><div><strong>{item.name}</strong><span>{item.source_name || 'local data'} · {formatDate(item.created_at)}</span></div>{item.id === analysisId && <Check size={14}/>}</button>)}</div>}
        </div>
        <div className="header-actions">
          <label className="search"><Search size={15}/><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search paths, processes, domains…"/>{query && <button onClick={() => setQuery('')}><X size={13}/></button>}</label>
          <button className="quiet-button" onClick={exportCSV}><Download size={15}/> Export</button>
          <input ref={logInput} hidden type="file" accept=".evtx,.csv,.pcap,.pcapng,.txt,.log" onChange={uploadLogs}/>
          <input ref={contextInput} hidden type="file" accept=".json" onChange={uploadContext}/>
          <button className="primary-button" disabled={uploading} onClick={() => logInput.current?.click()}>{uploading ? <RefreshCw className="spin" size={15}/> : <FileUp size={15}/>} {uploading ? 'Importing' : 'Import evidence'}</button>
        </div>
      </header>

      <section className="case-hero">
        <div><div className="eyebrow"><span>ANALYSIS WORKSPACE</span><b>{capture?.status === 'capturing' ? 'LIVE CAPTURE' : capture?.native ? 'NATIVE CAPTURE' : 'VIEWER ONLY'}</b></div><h1>{current?.name || 'Local analysis'}</h1><p>{current?.source_name || 'No source'} <i/> {formatDate(summary?.first_event)} — {formatDate(summary?.last_event)}</p></div>
        <div className="verdict"><Info size={16}/><div><small>ASSESSMENT</small><strong>No automated verdict</strong></div></div>
      </section>

      <section className="metric-strip">
        <Metric icon={Activity} label="NORMALIZED EVENTS" value={summary?.total_events || 0} color="#7b8fa6"/>
        <Metric icon={TerminalSquare} label="PROCESSES" value={summary?.processes || 0} color="#ad8cff"/>
        <Metric icon={HardDrive} label="FILE CHANGES" value={summary?.files_changed || 0} color="#4eb8e9"/>
        <Metric icon={Network} label="NETWORK EVENTS" value={summary?.connections || 0} color="#3bc89b"/>
        <Metric icon={Globe2} label="UNIQUE IOCS" value={(summary?.domains.length || 0) + (summary?.ips.length || 0) + (summary?.hashes.length || 0)} color="#f0b84c"/>
      </section>

      {error && <div className="error-banner"><Info size={15}/>{error}<button onClick={() => setReload(value => value + 1)}>Retry</button></div>}

      <section className={`workspace-grid ${selectedEvent ? 'with-inspector' : ''}`}>
        <div className="center-column">
          <Timeline events={visible}/>
          <div className="panel event-panel">
            <div className="panel-title"><div><Activity size={16}/><strong>{nav.find(item => item.id === category)?.label}</strong><span>{visible.length} shown</span></div><div className="table-actions">
              <label><SlidersHorizontal size={13}/><select value={source} onChange={e => setSource(e.target.value)}><option value="all">All sources</option>{sources.map(item => <option key={item}>{item}</option>)}</select></label>
              <button onClick={() => setReload(value => value + 1)}><RefreshCw size={13}/> Refresh</button>
            </div></div>
            <div className="event-head"><span>TIME</span><span>TYPE</span><span>PROCESS</span><span>ACTION</span><span>TARGET / DETAILS</span></div>
            <div className="event-list">{loading ? <LoadingRows/> : visible.map(event => <button className={`event-row ${selectedEvent?.id === event.id ? 'selected' : ''}`} key={event.id} onClick={() => setSelectedEvent(event)}>
              <time>{formatTime(event.timestamp)}</time><span className="event-type" style={{color: tones[event.category] || '#8b98a6'}}><i style={{background: tones[event.category] || '#8b98a6'}}/>{event.category}</span>
              <span className="process"><b>{event.process_name || 'system'}</b><small>{event.process_pid ? `PID ${event.process_pid}` : event.source}</small></span><span className="action">{event.action}</span><span className="target">{targetOf(event)}</span>
            </button>)}{!loading && !visible.length && <div className="empty">No normalized events match the current filters.</div>}</div>
          </div>
        </div>

        <aside className="right-column">
          <LabPosture lab={lab} health={health} onImport={() => contextInput.current?.click()}/>
          <ProcessTree processes={processes}/>
          <IocPanel summary={summary}/>
        </aside>
        {selectedEvent && <EventInspector event={selectedEvent} onClose={() => setSelectedEvent(null)}/>} 
      </section>
    </main>
  </div>
}

function Timeline({events}: {events: Event[]}) {
  const buckets = useMemo(() => { const values = Array.from({length: 28}, () => ({} as Record<string, number>)); if (!events.length) return values; const times = events.map(e => new Date(e.timestamp).getTime()); const min = Math.min(...times), span = Math.max(1, Math.max(...times) - min); events.forEach((event, index) => { const bucket = Math.min(27, Math.floor(((times[index] - min) / span) * 28)); values[bucket][event.category] = (values[bucket][event.category] || 0) + 1 }); return values }, [events])
  const max = Math.max(1, ...buckets.map(bucket => Object.values(bucket).reduce((a,b) => a+b, 0)))
  return <div className="timeline-panel"><div><Activity size={14}/><span>ACTIVITY DENSITY</span></div><div className="bars">{buckets.map((bucket, i) => <div className="bar" key={i}>{Object.entries(bucket).map(([type,count]) => <i key={type} style={{height: `${Math.max(3, count/max*38)}px`, background: tones[type] || '#718095'}}/>)}</div>)}</div><time>{events.length ? formatTime(events[0].timestamp) : '—'}</time><time>{events.length ? formatTime(events.at(-1)!.timestamp) : '—'}</time></div>
}
function Metric({icon: Icon,label,value,color}: {icon: typeof Activity; label: string; value: number; color: string}) { return <div className="metric"><div style={{color,background:`${color}12`}}><Icon size={17}/></div><span>{label}<strong>{value.toLocaleString()}</strong></span></div> }
function LoadingRows() { return <>{Array.from({length: 6},(_,i) => <div className="loading-row" key={i}><i/><i/><i/></div>)}</> }

function LabPosture({lab,health,onImport}: {lab: LabContext|null; health:{status:string;tshark:boolean}|null; onImport:()=>void}) {
  const checks = [{label:'Network isolation',value:lab?.checks.isolation || 'unknown'},{label:'Clean checkpoint',value:lab?.checks.checkpoint || 'unknown'},{label:'Sysmon sensor',value:lab?.checks.sysmon || 'unknown'},{label:'PCAP parser',value:health?.tshark ? 'pass' : 'unknown'}]
  return <div className="panel posture-panel"><div className="panel-title"><div><ShieldCheck size={16}/><strong>Lab posture</strong></div><span className={`readiness ${lab?.overall || 'unknown'}`}>{lab?.overall || 'unknown'}</span></div><div className="lab-identity"><div><ServerCog size={19}/></div><span><strong>{lab?.present ? lab.hostname || 'Unnamed guest' : 'Metadata not provided'}</strong><small>{lab?.present ? `${lab.environment_type} · ${lab.os_name || 'Unknown OS'} ${lab.os_build || ''}` : 'No live VM probing is performed'}</small></span></div><div className="checks">{checks.map(item => <div key={item.label}><span>{item.label}</span><b className={item.value}>{item.value}</b></div>)}</div><button className="context-import" onClick={onImport}><FileUp size={13}/>{lab?.present ? 'Replace lab context' : 'Import lab context JSON'}</button></div>
}
function ProcessTree({processes}: {processes: Process[]}) {
  const rows = useMemo(() => {
    const byParent = new Map<number, Process[]>(), known = new Set(processes.map(process => process.pid))
    const roots: Process[] = []
    processes.forEach(process => {
      if (!process.ppid || !known.has(process.ppid) || process.ppid === process.pid) roots.push(process)
      else byParent.set(process.ppid, [...(byParent.get(process.ppid) || []), process])
    })
    const result: {process: Process; depth: number}[] = [], visited = new Set<Process>()
    const visit = (process: Process, depth: number) => { if (visited.has(process)) return; visited.add(process); result.push({process, depth}); (byParent.get(process.pid) || []).forEach(child => visit(child, depth + 1)) }
    roots.forEach(process => visit(process, 0)); processes.forEach(process => visit(process, 0))
    return result
  }, [processes])
  return <div className="panel process-panel"><div className="panel-title"><div><GitBranch size={16}/><strong>Process tree</strong><span>{processes.length}</span></div></div><div className="tree">{rows.map(({process,depth},index) => <div className={`tree-row ${depth ? 'child' : ''}`} style={{paddingLeft: 7 + depth * 20}} key={`${process.pid}-${index}`}><span className="tree-line"/><div className="proc-icon"><TerminalSquare size={13}/></div><div><strong>{process.name}</strong><small>PID {process.pid}{process.ppid ? ` · PPID ${process.ppid}` : ''}</small></div></div>)}{!processes.length && <div className="empty small">No process-create events.</div>}</div></div>
}
function IocPanel({summary}: {summary: Summary|null}) { const groups = [{label:'DOMAINS',values:summary?.domains||[]},{label:'IP ADDRESSES',values:summary?.ips||[]},{label:'PORTS',values:(summary?.ports||[]).map(String)},{label:'FILE HASHES',values:summary?.hashes||[]}]; return <div className="panel ioc-panel"><div className="panel-title"><div><Globe2 size={16}/><strong>Indicators</strong></div></div>{groups.map(group => <div className="ioc-group" key={group.label}><label>{group.label}<span>{group.values.length}</span></label>{group.values.slice(0,3).map(value => <code title={value} key={value}>{value}</code>)}{!group.values.length && <em>None observed</em>}</div>)}</div> }
function EventInspector({event,onClose}: {event: Event; onClose:()=>void}) { const fields: [string, unknown][] = [['Timestamp',formatDate(event.timestamp)],['Source',event.source],['Category',event.category],['Action',event.action],['Process',event.process_name],['PID',event.process_pid],['Parent PID',event.process_ppid],['Image path',event.process_path],['Target',event.target],['Detail',event.detail],['Protocol',event.protocol],['Source endpoint',[event.src_ip,event.src_port].filter(Boolean).join(':')],['Destination endpoint',[event.dst_ip,event.dst_port].filter(Boolean).join(':')],['Domain',event.domain],['MD5',event.md5],['SHA-1',event.sha1],['SHA-256',event.sha256]]; return <aside className="inspector"><div className="inspector-head"><div><span>EVENT #{event.id}</span><strong>{event.action}</strong></div><button onClick={onClose}><X size={16}/></button></div><div className="inspector-body"><div className="inspector-summary"><i style={{background:tones[event.category]||'#8391a0'}}/><span>{event.category}</span><strong>{event.process_name||'system'}</strong><small>{formatTime(event.timestamp)}</small></div>{fields.filter(([,value]) => value !== null && value !== undefined && value !== '').map(([label,value]) => <div className="detail-field" key={label}><label>{label}</label><div><code>{String(value)}</code><button onClick={() => navigator.clipboard.writeText(String(value))} title={`Copy ${label}`}><Clipboard size={12}/></button></div></div>)}</div></aside> }
