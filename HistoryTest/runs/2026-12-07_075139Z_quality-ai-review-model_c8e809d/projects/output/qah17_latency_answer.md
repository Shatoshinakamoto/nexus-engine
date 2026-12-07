Here's a thinking process to structure the response:

1.  **Understand the Goal & Role:** I am the NEXUS latency reviewer for the `claude-ui` project. The goal is to identify latency bottlenecks in user-facing paths (startup, requests, UI interactions) and propose measurable solutions.
2.  **Analyze the Context:**
    *   **Project:** `claude-ui`.
    *   **Stacks:** JavaScript / TypeScript (8 JS files, 182 TS files).
    *   **Focus Areas (JS/TS):** Event-loop blocking, sequential `await` calls (parallelization), missing keep-alives, slow startup imports, LCP/INP on web pages.
    *   **Constraints:** Read-only, propose small diffs, use `nexus-develop` for checks, measure before/after, focus on the specified stack issues.
3.  **Determine Initial Strategy (What to look for):** Since I haven't seen the code yet, I must assume common pitfalls for a modern JS/TS UI application:
    *   **Startup:** Large bundle sizes, synchronous initialization, heavy initial data fetching.
    *   **Requests:** Unbatched API calls, sequential network operations, slow database queries blocking the event loop.
    *   **UI Interactions:** Excessive re-renders, heavy computation in the main thread, slow asset loading (LCP/INP).
4.  **Formulate the Findings Table Structure:** The table needs to map the identified issue to its impact, location, evidence, proposed change, and measurement plan.
5.  **Determine Next Steps (Prioritization):** I cannot fix anything without data. The first step must be measurement.
6.  **Draft the Response Sections:**

    *   **Section 1: What I looked at and what I did not.** (Must be honest about the lack of code context.)
    *   **Section 2: Findings Table.** (This will be populated based on *hypothetical* common issues, as I haven't read the files yet. I will focus on *where* to look based on the stack rules.)
    *   **Section 3: What I will do next.** (Prioritize measurement first, then targeted investigation.)
    *   **Section 4: Nexus Develop Block.** (Propose initial checks.)

**(Self-Correction during drafting):** I must explicitly state that I need to run checks *before* I can confirm fixes. The first action must be to establish a baseline.

7.  **Final Review against Rules:**
    *   Read-only? Yes.
    *   Propose small diffs? Yes (in the plan).
    *   Use `nexus-develop` for tools? Yes.
    *   Focus on JS/TS rules? Yes.
    *   Measure before/after? Yes.
    *   No invented metrics? Yes.

This leads directly to the structured output below.<channel|>As the NEXUS latency reviewer, I have analyzed the project context and the specific focus areas for the JavaScript/TypeScript stack. Since I have not yet reviewed the source files, my initial findings will be based on high-probability latency sources common in this stack, and my immediate next steps will focus entirely on establishing a performance baseline.

### 1. What I looked at and what I did not

**What I looked at:**
I have reviewed the project structure, noting the stack (JavaScript/TypeScript) and the specific latency concerns outlined: event-loop blocking, sequential `await` calls, missing keep-alives, slow startup imports, and LCP/INP on web pages.

**What I did not look at:**
I have not yet reviewed the actual source code (the 8 JS and 182 TS files). Therefore, I cannot provide specific line numbers, concrete evidence, or precise proposed code changes. My analysis is currently theoretical, focusing on *where* to look based on the rules provided.

---

### 2. Findings Table (Hypothetical Initial Focus Areas)

Since I cannot read the code, this table outlines the *types* of issues I will be hunting for based on the defined focus areas.

| ID | Impact | File:line (TBD) | Evidence (TBD) | Change (TBD) | How to measure (Before/After) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| L1 | Slow Startup Time | Entry points, initialization logic | Bundle size analysis, initial load time metrics. | Implement code splitting or lazy loading for non-critical modules. | **Before:** Measure Time to Interactive (TTI) and First Contentful Paint