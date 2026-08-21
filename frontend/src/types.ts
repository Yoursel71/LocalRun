export type Category = 'all' | 'process' | 'file' | 'registry' | 'service' | 'task' | 'persistence' | 'network' | 'dns'

export interface Analysis {
  id: number
  name: string
  source_name: string | null
  created_at: string
}

export interface Event {
  id: number
  analysis_id: number
  timestamp: string
  source: string
  category: Exclude<Category, 'all'> | string
  action: string
  process_pid: number | null
  process_ppid: number | null
  process_name: string | null
  process_path: string | null
  target: string | null
  detail: string | null
  protocol: string | null
  src_ip: string | null
  src_port: number | null
  dst_ip: string | null
  dst_port: number | null
  domain: string | null
  md5: string | null
  sha1: string | null
  sha256: string | null
}

export interface Summary {
  total_events: number
  categories: Record<string, number>
  domains: string[]
  ips: string[]
  ports: number[]
  hashes: string[]
  files_changed: number
  processes: number
  connections: number
  sources: Record<string, number>
  first_event: string | null
  last_event: string | null
}

export interface Process {
  pid: number
  ppid: number | null
  name: string
  path: string | null
  command_line: string | null
  timestamp: string
}

export interface LabContext {
  present: boolean
  overall: 'ready' | 'review' | 'unknown'
  environment_type: string
  hostname?: string | null
  os_name?: string | null
  os_build?: string | null
  network_mode: string
  checkpoint_name?: string | null
  sysmon_installed?: boolean | null
  sysmon_running?: boolean | null
  collector_versions?: Record<string, string>
  captured_at?: string | null
  checks: Record<'isolation' | 'checkpoint' | 'sysmon' | 'tshark', 'pass' | 'warn' | 'fail' | 'unknown'>
  coverage: Record<string, number>
}

export interface CaptureStatus {
  native: boolean
  status: 'capturing' | 'stopped' | 'imported'
  session_id?: string
  hostname?: string | null
  agent_version?: string | null
  last_seen_at?: string
}
