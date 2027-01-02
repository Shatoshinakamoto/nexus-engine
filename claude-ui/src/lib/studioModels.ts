/**
 * File: claude-ui/src/lib/studioModels.ts
 * Purpose: Matches the models Studio needs with the download list (roadmap UIX-25). Pure, so it is tested without a window.
 * Inputs: the shell's list and its download jobs. Outputs: the state of one model.
 * Security: reads only; a job counts for a model when both its title and its repository fit, so a download with the same
 *           repository from Models › Discover is not mistaken for this one.
 */

import type { HubJob, StudioModel } from "../bridge/hub-types";

/** The unfinished downloads of a model; the fast voice has two, because its dictionary comes from another place. */
export function studioJobs(m: StudioModel, jobs: readonly HubJob[]): HubJob[] {
  return jobs.filter((j) => j.label === m.title && m.repos.includes(j.repo) && j.state !== "done" && j.state !== "cancelled");
}

/** "there" when every file is present, "busy" while a download is listed, else "missing". */
export function studioState(m: StudioModel, jobs: readonly HubJob[]): "there" | "busy" | "missing" {
  return m.installed ? "there" : studioJobs(m, jobs).length > 0 ? "busy" : "missing";
}

/**
 * The runtime's error in words for this app: where it names a script that fetches a model, the text says where the button
 * is. Every other error stays as it is, so nothing is hidden.
 */
export function taskErrorText(error: string): string {
  return /fetch_models\.py|install the sd-turbo model folder/.test(error)
    ? "This needs a model that is not on this computer yet. Get it under “Models for Studio” on the Studio page."
    : error;
}
