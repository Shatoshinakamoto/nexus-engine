/**
 * File: deprecated/desktop-rust/frontend/src/api.ts
 * Purpose: Typed wrapper over the Tauri commands exposed by src/main.rs.
 *          All network operations run strictly on loopback via the Rust host.
 */
import { invoke } from '@tauri-apps/api/core';

export type ModelFormat =
  | 'gguf'
  | 'safetensors'
  | 'nexus-ternary'
  | 'nxm-v2'
  | 'onnx'
  | 'pytorch'
  | 'numpy'
  | 'raw';

export interface ModelFile {
  name: string;
  path: string;
  format: ModelFormat;
  bytes: number;
  convertible: boolean;
  arch: string;
}

export interface ProxyHealth {
  status: string;
  supervised: boolean;
  base_url?: string;
}

export interface ModelSource {
  id: string;
  label: string;
  status: string;
  kind: string;
  formats: string[];
  note: string;
  browse_url: string | null;
}

export interface PullStep {
  step: string;
  title: string;
  transport: string;
  host?: string;
}

export interface PullPlan {
  source: string;
  ref: string;
  targetFormat: string;
  executable: boolean;
  steps: PullStep[];
}

export interface GraphNode {
  id: string;
  type: 'source' | 'router' | 'cluster' | 'convert' | 'runtime' | 'sink';
  label: string;
  params: Record<string, unknown>;
  position: { x: number; y: number };
}

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
}

export interface SwarmGraph {
  version: number;
  name: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface GraphIssue {
  level: 'error' | 'warn';
  code: string;
  nodeId?: string;
  message: string;
}

export interface SwarmGraphSnapshot {
  ok?: boolean;
  error?: string;
  graph: SwarmGraph;
  validation: {
    ok: boolean;
    issues: GraphIssue[];
    order: string[];
    stats: { nodes: number; edges: number };
  };
}

export interface ProxyCallResult<T = unknown> {
  ok: boolean;
  status?: number;
  data?: T;
  headers?: Record<string, string>;
  error?: string;
}

export const api = {
  health: () => invoke<ProxyHealth>('proxy_health'),
  scanModels: (roots?: string[]) => invoke<ModelFile[]>('scan_models', { roots: roots ?? null }),
  startProxy: (opts?: { host?: string; port?: number; mock_ollama?: boolean }) =>
    invoke<boolean>('start_proxy', {
      host: opts?.host ?? null,
      port: opts?.port ?? null,
      mockOllama: opts?.mock_ollama ?? null,
    }),
  stopProxy: () => invoke<boolean>('stop_proxy'),
  catalogSources: () => invoke<ModelSource[]>('catalog_sources'),
  catalogPlan: (source: string, modelRef: string, target?: string) =>
    invoke<PullPlan>('catalog_plan', { source, modelRef, target: target ?? null }),
  graphGet: (reload = false) => invoke<SwarmGraphSnapshot>('graph_get', { reload }),
  graphApply: (op: Record<string, unknown>) => invoke<SwarmGraphSnapshot>('graph_apply', { op }),
  proxyCall: <T = unknown>(action: string, body?: Record<string, unknown>) =>
    invoke<ProxyCallResult<T>>('proxy_call', { action, body: body ?? null }),
};

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** exponent;
  return `${value >= 10 || exponent === 0 ? Math.round(value) : value.toFixed(1)} ${units[exponent]}`;
}
