/**
 * File: claude-ui/src/lib/threadFolder.ts
 * Purpose: SHP-3: the folder a Develop chat works in. When the open thread owns an agent worktree and its folder is
 *          attached, that folder comes first, so file changes, checks and the branch line use it.
 * Inputs: the attached folders, the open thread, `worktreeList` answers. Outputs: the same folders in another order.
 * Security: only folders the person attached are ever used; this changes their order and adds none (NIST AC-3).
 */
import { useEffect, useMemo, useState } from "react";

import type { AgentWorktree } from "../bridge/develop-types";
import type { WorkspaceInfo } from "../bridge/types";
import { useBridge } from "./bridge-context";

/** A path without Windows' `\\?\` prefix. */
const plain = (p: string): string => (p.startsWith("\\\\?\\") && !p.startsWith("\\\\?\\UNC\\") ? p.slice(4) : p);

/** The attached folder of a worktree, if any. Pure. */
export const attachedAs = (folder: string, workspaces: WorkspaceInfo[]): WorkspaceInfo | undefined => workspaces.find((w) => plain(w.path) === plain(folder));

/** The thread's own folder first; the rest as they are. Pure (tests/develop-trees.test.ts). */
export function ownFirst(workspaces: WorkspaceInfo[], worktrees: AgentWorktree[], threadId: string | null): WorkspaceInfo[] {
  const own = threadId ? worktrees.find((w) => w.thread === threadId && w.state === "ready") : undefined;
  const at = own && attachedAs(own.folder, workspaces);
  return at ? [at, ...workspaces.filter((w) => w !== at)] : workspaces;
}

/** `ownFirst` with the worktrees of every attached folder's repository, read again when thread, folders or `tick` change. */
export function useOwnFirst(workspaces: WorkspaceInfo[], threadId: string | null, tick: number): WorkspaceInfo[] {
  const bridge = useBridge();
  const [trees, setTrees] = useState<AgentWorktree[]>([]);
  const ids = workspaces.map((w) => w.id).join(",");
  useEffect(() => {
    let stop = false;
    if (!threadId || !ids) {
      setTrees([]);
      return;
    }
    void Promise.all(ids.split(",").map((workspaceId) => bridge.develop.act("worktreeList", { workspaceId }).catch(() => null))).then((all) => {
      // A folder that is no git checkout answers with an error; it simply has no worktrees.
      if (!stop) setTrees(all.flatMap((r) => (r?.ok ? (r.value as { worktrees: AgentWorktree[] }).worktrees : [])));
    });
    return () => {
      stop = true;
    };
  }, [bridge, ids, threadId, tick]);
  return useMemo(() => ownFirst(workspaces, trees, threadId), [workspaces, trees, threadId]);
}
