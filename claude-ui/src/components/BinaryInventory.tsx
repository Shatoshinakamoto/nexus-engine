/**
 * File: claude-ui/src/components/BinaryInventory.tsx
 * Purpose: Table of the bundled programs (proxy, runtime, gateway, Ollama helper) with live version and state.
 *          Shared by Router, Runtime (Backends tab) and Settings.
 */
import { Badge, TableWrap } from "./ui";
import { binaryInventory, stateTone } from "../lib/binaries";
import { useApp } from "../lib/store";

export function BinaryInventory({ label = "Bundled programs" }: { label?: string }) {
  const services = useApp((s) => s.services);
  const config = useApp((s) => s.config);
  const rows = binaryInventory(services, config);
  return (
    <TableWrap label={label}>
      <table className="table">
        <thead>
          <tr><th>Program</th><th>Role</th><th>Launched as</th><th>Version</th><th>Port</th><th>PID</th><th>State</th></tr>
        </thead>
        <tbody>
          {rows.map((b) => (
            <tr key={b.id}>
              <td>{b.name}</td>
              <td>{b.role}</td>
              <td className="mono small">{b.program ?? (b.managed ? "—" : "not launched by the app")}</td>
              <td>{b.version ?? "unknown"}</td>
              <td>{b.port ?? "—"}</td>
              <td>{b.pid ?? "—"}</td>
              <td><Badge tone={stateTone(b.state)}>{b.state}</Badge></td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}
