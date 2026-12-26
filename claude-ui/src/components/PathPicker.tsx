/**
 * File: claude-ui/src/components/PathPicker.tsx
 * Purpose: Reusable path input with a native Browse button and quick-pick suggestions dropdown (UIX-02, CCR-3).
 *          Keeps manual typing available as a fallback while offering friendlier pickers first.
 * Security: renders labels and suggestions as plain React text (CWE-79); does not touch the filesystem directly.
 *           Browse opens the shell's own window; only the path the person picks there comes back (CWE-22).
 */
import { useBridge } from "../lib/bridge-context";
import { toast } from "../lib/store";
import { Button, Input, Select } from "./ui";

export interface PathPickerProps {
  id?: string;
  ariaLabel?: string;
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  suggestions?: { value: string; label?: string }[];
  suggestionsLabel?: string;
  /** Browse for a folder instead of a file. */
  folder?: boolean;
  disabled?: boolean;
}

export function PathPicker({
  id,
  ariaLabel,
  value,
  onChange,
  placeholder,
  suggestions = [],
  suggestionsLabel = "Choose a known path",
  folder = false,
  disabled = false,
}: PathPickerProps) {
  const bridge = useBridge();
  const browse = async () => {
    const r = await (folder ? bridge.dialog.pickFolder() : bridge.dialog.pickFile()).catch(() => null);
    if (r === null) toast("danger", `Could not open the ${folder ? "folder" : "file"} window`, "Type or paste the path instead.");
    else if (!r.cancelled && r.paths[0]) onChange(r.paths[0]);
  };
  const unique = suggestions.filter((s, idx, arr) => s.value && arr.findIndex((x) => x.value === s.value) === idx);
  return (
    <div className="stack" style={{ gap: 6 }}>
      {unique.length > 0 ? (
        <Select
          aria-label={suggestionsLabel}
          disabled={disabled}
          value={unique.some((s) => s.value === value) ? value : ""}
          onChange={(e) => {
            if (e.target.value) onChange(e.target.value);
          }}
          options={[{ value: "", label: `${suggestionsLabel}…` }, ...unique.map((s) => ({ value: s.value, label: s.label ?? s.value }))]}
        />
      ) : null}
      <div className="row" style={{ gap: 6 }}>
        <Input
          id={id}
          aria-label={ariaLabel}
          value={value}
          placeholder={placeholder}
          disabled={disabled}
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
        />
        <Button size="sm" icon="folder" disabled={disabled} style={{ flex: "none" }} aria-label={ariaLabel ? `Browse… ${ariaLabel}` : undefined} title={folder ? "Choose a folder" : "Choose a file"} onClick={() => void browse()}>
          Browse…
        </Button>
        {value ? (
          <Button size="sm" variant="ghost" icon="x" disabled={disabled} label="Clear path" onClick={() => onChange("")} />
        ) : null}
      </div>
    </div>
  );
}
