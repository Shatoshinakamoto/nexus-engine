// =============================================================================
// File: benchmarks/baseline-runner/src/tools.ts
// Purpose: 20 realistic MCP tool definitions with complete schemas (`F-02`).
// Inputs: None (static tool catalogue).
// Outputs: Array of 20 MCP tool definitions adhering to @modelcontextprotocol/sdk.
// Security Controls:
//   - CWE-20, NIST SP 800-53, OWASP ASVS L2: Parameterized schema definitions with strict type descriptors.
// =============================================================================

import { McpToolDefinition } from '@nexus-engine/mcp-gateway';

export const BENCHMARK_MCP_TOOLS: McpToolDefinition[] = [
  {
    name: 'fs_read_file',
    description: 'Reads the complete contents of a file from the local filesystem with optional byte offset and length slicing.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute or relative filesystem path to the target file.' },
        encoding: { type: 'string', description: 'Text character encoding (utf8, ascii, base64).', default: 'utf8' },
        offset: { type: 'integer', description: 'Byte offset to begin reading from.' },
        length: { type: 'integer', description: 'Maximum number of bytes to read.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'fs_write_file',
    description: 'Writes binary or text data to the specified filesystem path with configurable file creation modes.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Target destination file path.' },
        content: { type: 'string', description: 'Content payload to write to disk.' },
        overwrite: { type: 'boolean', description: 'Whether to overwrite existing file.', default: false },
        mode: { type: 'string', description: 'File permission mode octal string (e.g. 0644).' },
      },
      required: ['path', 'content'],
    },
  },
  {
    name: 'fs_list_dir',
    description: 'Lists all directory entries, subdirectories, file sizes, and metadata with recursive depth control.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Directory path to enumerate.' },
        recursive: { type: 'boolean', description: 'Whether to recursively descend into subdirectories.', default: false },
        max_depth: { type: 'integer', description: 'Maximum recursion depth limit.', default: 3 },
        include_hidden: { type: 'boolean', description: 'Include dotfiles and hidden folders.', default: false },
      },
      required: ['path'],
    },
  },
  {
    name: 'git_status',
    description: 'Inspects the working tree and staging area status of the local git repository.',
    inputSchema: {
      type: 'object',
      properties: {
        repo_path: { type: 'string', description: 'Path to git working tree repository root.' },
        show_untracked: { type: 'boolean', description: 'Whether to list untracked files.', default: true },
        porcelain: { type: 'boolean', description: 'Machine-readable output format.', default: true },
      },
      required: ['repo_path'],
    },
  },
  {
    name: 'git_log',
    description: 'Retrieves commit history, author metadata, cryptographic signatures, and commit messages.',
    inputSchema: {
      type: 'object',
      properties: {
        repo_path: { type: 'string', description: 'Repository root path.' },
        max_count: { type: 'integer', description: 'Maximum number of commit entries to return.', default: 20 },
        since: { type: 'string', description: 'ISO-8601 or git relative time window (e.g. 2.weeks.ago).' },
        author: { type: 'string', description: 'Filter commits by author name or email pattern.' },
        path: { type: 'string', description: 'Filter commits touching specific file path.' },
      },
      required: ['repo_path'],
    },
  },
  {
    name: 'git_diff',
    description: 'Computes line-by-line diff patches between commits, branches, or working tree state.',
    inputSchema: {
      type: 'object',
      properties: {
        repo_path: { type: 'string', description: 'Repository root directory.' },
        commit_a: { type: 'string', description: 'Source commit hash or branch ref.' },
        commit_b: { type: 'string', description: 'Target commit hash or branch ref (defaults to HEAD).' },
        file_path: { type: 'string', description: 'Optional specific file to restrict diff inspection to.' },
      },
      required: ['repo_path', 'commit_a'],
    },
  },
  {
    name: 'db_query',
    description: 'Executes a read-only SQL query against the configured relational database connection.',
    inputSchema: {
      type: 'object',
      properties: {
        sql: { type: 'string', description: 'Parameterized SQL SELECT query statement.' },
        parameters: { type: 'array', items: { type: 'string' }, description: 'Positional parameter bindings.' },
        timeout_ms: { type: 'integer', description: 'Query execution deadline in milliseconds.', default: 5000 },
        max_rows: { type: 'integer', description: 'Maximum number of rows returned.', default: 100 },
      },
      required: ['sql'],
    },
  },
  {
    name: 'db_execute',
    description: 'Executes an INSERT, UPDATE, or DDL statement within an isolated database transaction.',
    inputSchema: {
      type: 'object',
      properties: {
        sql: { type: 'string', description: 'SQL mutation statement.' },
        parameters: { type: 'array', items: { type: 'string' }, description: 'Parameter bindings.' },
        atomic_rollback: { type: 'boolean', description: 'Automatically rollback on failure.', default: true },
      },
      required: ['sql'],
    },
  },
  {
    name: 'http_fetch',
    description: 'Performs an HTTP GET or HEAD request to a remote endpoint with custom headers and redirects.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Fully qualified HTTP/HTTPS destination URL.' },
        headers: { type: 'object', description: 'Custom HTTP request headers.' },
        follow_redirects: { type: 'boolean', description: 'Follow 3xx redirect status codes.', default: true },
        timeout_ms: { type: 'integer', description: 'Socket timeout in milliseconds.', default: 10000 },
      },
      required: ['url'],
    },
  },
  {
    name: 'http_post',
    description: 'Sends an HTTP POST payload with JSON or multipart data to remote web services.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Target endpoint URL.' },
        body: { type: 'string', description: 'Request payload data.' },
        content_type: { type: 'string', description: 'MIME type header.', default: 'application/json' },
        headers: { type: 'object', description: 'Additional request headers.' },
      },
      required: ['url', 'body'],
    },
  },
  {
    name: 'docker_ps',
    description: 'Lists active and stopped Docker container instances with health and port mapping metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        all: { type: 'boolean', description: 'Show all containers including stopped.', default: false },
        filters: { type: 'object', description: 'Label and status filter expressions.' },
        limit: { type: 'integer', description: 'Max container entries to return.' },
      },
    },
  },
  {
    name: 'docker_logs',
    description: 'Extracts stdout and stderr console logs from a specified Docker container container_id.',
    inputSchema: {
      type: 'object',
      properties: {
        container_id: { type: 'string', description: 'Name or hex container identifier.' },
        tail: { type: 'integer', description: 'Number of trailing lines to inspect.', default: 100 },
        timestamps: { type: 'boolean', description: 'Include RFC3339 timestamps.', default: true },
        since: { type: 'string', description: 'Log time filter threshold.' },
      },
      required: ['container_id'],
    },
  },
  {
    name: 'search_code',
    description: 'Executes AST and regex code search across workspace directories with ripgrep backend.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search term or regex pattern.' },
        directory: { type: 'string', description: 'Root directory to search inside.' },
        extensions: { type: 'array', items: { type: 'string' }, description: 'File extension filters.' },
        case_sensitive: { type: 'boolean', description: 'Case sensitive matching.', default: false },
      },
      required: ['query'],
    },
  },
  {
    name: 'search_docs',
    description: 'Performs hybrid semantic and keyword search against project technical documentation.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Natural language question or search query.' },
        tags: { type: 'array', items: { type: 'string' }, description: 'Categorical topic tags.' },
        top_k: { type: 'integer', description: 'Max number of document excerpts.', default: 5 },
      },
      required: ['query'],
    },
  },
  {
    name: 'lint_check',
    description: 'Runs project linter rulesets against staged code files and reports warnings and errors.',
    inputSchema: {
      type: 'object',
      properties: {
        files: { type: 'array', items: { type: 'string' }, description: 'List of files to lint.' },
        fix: { type: 'boolean', description: 'Automatically apply safe lint fixes.', default: false },
        ruleset: { type: 'string', description: 'Lint configuration profile.' },
      },
      required: ['files'],
    },
  },
  {
    name: 'test_run',
    description: 'Executes automated test suites with filter expressions, timeouts, and coverage summaries.',
    inputSchema: {
      type: 'object',
      properties: {
        suite: { type: 'string', description: 'Test suite target name (unit, e2e, integration).' },
        filter: { type: 'string', description: 'Pattern filter for specific test names.' },
        timeout_ms: { type: 'integer', description: 'Test run deadline in milliseconds.' },
        coverage: { type: 'boolean', description: 'Generate code coverage metrics.', default: false },
      },
      required: ['suite'],
    },
  },
  {
    name: 'secret_scan',
    description: 'Scans source files and git commits for accidentally committed secrets, tokens, and keys.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Root directory to scan.' },
        depth: { type: 'integer', description: 'Git commit history scan depth.' },
        entropy_threshold: { type: 'number', description: 'Shannon entropy threshold.', default: 4.5 },
      },
      required: ['path'],
    },
  },
  {
    name: 'jira_get_issue',
    description: 'Retrieves issue metadata, description, comments, assignees, and changelog from Jira.',
    inputSchema: {
      type: 'object',
      properties: {
        issue_key: { type: 'string', description: 'Jira issue key (e.g. PROJ-1234).' },
        expand: { type: 'array', items: { type: 'string' }, description: 'Fields to expand (changelog, renderedFields).' },
      },
      required: ['issue_key'],
    },
  },
  {
    name: 'slack_post_message',
    description: 'Publishes notification message or rich block payload to a Slack workspace channel.',
    inputSchema: {
      type: 'object',
      properties: {
        channel: { type: 'string', description: 'Slack channel ID or #name.' },
        text: { type: 'string', description: 'Plain text notification content.' },
        thread_ts: { type: 'string', description: 'Parent message timestamp for threading.' },
      },
      required: ['channel', 'text'],
    },
  },
  {
    name: 's3_download',
    description: 'Downloads an object artifact from an Amazon S3 or compatible object storage bucket.',
    inputSchema: {
      type: 'object',
      properties: {
        bucket: { type: 'string', description: 'S3 bucket name.' },
        key: { type: 'string', description: 'Object storage key path.' },
        destination: { type: 'string', description: 'Local destination file path.' },
        verify_checksum: { type: 'boolean', description: 'Verify SHA-256 or MD5 integrity.', default: true },
      },
      required: ['bucket', 'key', 'destination'],
    },
  },
];
