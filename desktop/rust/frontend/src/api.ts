/**
 * File: desktop/rust/frontend/src/api.ts
 * Purpose: Typed wrapper over the Tauri commands exposed by src/main.rs. Every
 *          call is read-only or a lifecycle action; nothing here opens a socket.
 */
import { invoke } from '@tauri-apps/api/core';

export type ModelFormat = 'gguf' | 'safetensors' | 'nexus-ternary' | 'onnx' | 'pytorch' | 'numpy' | 'raw';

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
}

export const api = {
  health: () => invoke<ProxyHealth>('proxy_health'),
  scanModels: (roots?: string[]) => invoke<ModelFile[]>('scan_models', { roots: roots ?? null }),
  startProxy: (port?: number) => invoke<boolean>('start_proxy', { port: port ?? null }),
  stopProxy: () => invoke<boolean>('stop_proxy'),
};

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** exponent;
  return `${value >= 10 || exponent === 0 ? Math.round(value) : value.toFixed(1)} ${units[exponent]}`;
}
