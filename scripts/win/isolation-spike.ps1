<#
.SYNOPSIS
  UNX-RUN-21 Windows isolation spike: runs a program under each Windows isolation primitive and records what works.
.DESCRIPTION
  TEST TOOLING (measurement only; nothing here changes the product). The universal .nxm plan declares a Windows
  sandbox for the CPU parser helper and the GPU backend (Job Object, restricted / low-integrity token, AppContainer
  without network capabilities, handle allow-list) but nxm had never measured it on Windows. This script launches:
  the probe (isolation-probe.rs), the real parser (`nexus-ollama inspect <gguf>`) and the real GPU path
  (`nexus-runtime gpu-test`) under four modes:
    none          plain process (control)
    job           Job Object: KILL_ON_JOB_CLOSE, ACTIVE_PROCESS=1, PROCESS_MEMORY, UI restrictions; handle list
    lowtoken      job + CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) at Low integrity
    appcontainer  job + AppContainer with zero capabilities (no network)
  Inputs / trust boundary: -BinDir (programs built from this repository), -Model (a digest-verified local GGUF from
  scripts/real/fetch_models.py), -Work (a new scratch folder this script creates). Output: <Work>\spike.txt.
  Security controls: no elevation; only the scratch folder's permissions are changed (read/execute for
  ALL APPLICATION PACKAGES, needed so an AppContainer can start the copied programs, CWE-732 limited to a throwaway
  folder); the temporary AppContainer profile is deleted at the end; arguments are passed as an argument string built
  from quoted paths, no shell (CWE-78). Dependencies: PowerShell 7, rustc, Win32 APIs (kernel32, advapi32, userenv).
.PARAMETER BinDir
  Folder holding nexus-runtime.exe and nexus-ollama.exe (a release build of this checkout).
.PARAMETER Model
  A .gguf file to inspect in the parser case.
.PARAMETER Work
  New folder for copies, canary and results. Must not exist.
.EXAMPLE
  pwsh -File scripts/win/isolation-spike.ps1 -BinDir target\release -Model m.gguf -Work $env:TEMP\spike1
#>
param(
  [Parameter(Mandatory)][string]$BinDir,
  [Parameter(Mandatory)][string]$Model,
  [Parameter(Mandatory)][string]$Work
)
$ErrorActionPreference = 'Stop'
# Inputs are checked first so a typo fails with a clear message before anything is created (CWE-20).
if (-not (Test-Path -LiteralPath $BinDir -PathType Container)) { throw "-BinDir is not a folder: $BinDir" }
if (-not (Test-Path -LiteralPath $Model -PathType Leaf)) { throw "-Model is not a file: $Model" }
# Fail closed rather than overwrite anything (CWE-73).
if (Test-Path $Work) { throw "-Work already exists: $Work" }
$Work = (New-Item -ItemType Directory $Work).FullName
$app = (New-Item -ItemType Directory (Join-Path $Work 'app')).FullName
$scratch = (New-Item -ItemType Directory (Join-Path $Work 'scratch')).FullName
Copy-Item (Join-Path $BinDir 'nexus-runtime.exe'), (Join-Path $BinDir 'nexus-ollama.exe'), $Model $app
& rustc -O (Join-Path $PSScriptRoot 'isolation-probe.rs') -o (Join-Path $app 'isolation-probe.exe')
if ($LASTEXITCODE -ne 0) { throw 'probe build failed' }
# SECURITY: S-1-15-2-1 = ALL APPLICATION PACKAGES; read and execute on the throwaway copy folder only.
& icacls $app /grant '*S-1-15-2-1:(OI)(CI)RX' /Q | Out-Null
$canary = Join-Path $Work 'canary.txt'
Set-Content $canary 'canary: a private user file' -NoNewline

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class Sandbox {
  [StructLayout(LayoutKind.Sequential)] struct SA { public int n; public IntPtr sd; public int inherit; }
  [StructLayout(LayoutKind.Sequential)] struct STARTUPINFO { public int cb; IntPtr a, b, c; int d, e, f, g, h, i, j; public int flags; short k, l; IntPtr m; public IntPtr hIn, hOut, hErr; }
  [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO si; public IntPtr attrs; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr hProcess, hThread; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] struct BASIC { long a, b; public uint flags; UIntPtr c, d; public uint active; UIntPtr e; uint f, g; }
  [StructLayout(LayoutKind.Sequential)] struct IOC { ulong a, b, c, d, e, f; }
  [StructLayout(LayoutKind.Sequential)] struct EXT { public BASIC basic; IOC io; public UIntPtr processMemory; UIntPtr jobMemory, p1, p2; }
  [StructLayout(LayoutKind.Sequential)] struct SECCAPS { public IntPtr sid; public IntPtr caps; public uint count; public uint reserved; }
  [StructLayout(LayoutKind.Sequential)] struct SIDATTR { public IntPtr sid; public uint attr; }

  [DllImport("kernel32", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateFile(string n, uint access, uint share, ref SA sa, uint disp, uint flags, IntPtr t);
  [DllImport("kernel32", SetLastError=true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32", SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr a, IntPtr n);
  [DllImport("kernel32", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr j, int cls, ref EXT info, int len);
  [DllImport("kernel32", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr j, int cls, ref uint info, int len);
  [DllImport("kernel32", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
  [DllImport("kernel32", SetLastError=true)] static extern uint ResumeThread(IntPtr t);
  [DllImport("kernel32", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  [DllImport("kernel32", SetLastError=true)] static extern bool TerminateProcess(IntPtr h, uint code);
  [DllImport("kernel32", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
  [DllImport("kernel32", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr value, IntPtr size, IntPtr prev, IntPtr ret);
  [DllImport("kernel32", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CreateProcessW(string app, System.Text.StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PI pi);
  [DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CreateProcessAsUserW(IntPtr token, string app, System.Text.StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PI pi);
  [DllImport("advapi32", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
  [DllImport("advapi32", SetLastError=true)] static extern bool CreateRestrictedToken(IntPtr t, uint flags, uint a, IntPtr b, uint c, IntPtr d, uint e, IntPtr f, out IntPtr n);
  [DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
  [DllImport("advapi32", SetLastError=true)] static extern bool SetTokenInformation(IntPtr t, int cls, ref SIDATTR info, int len);
  [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
  [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name, string display, string desc, IntPtr caps, uint count, out IntPtr sid);
  [DllImport("userenv", CharSet=CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string name);
  [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);

  static void Check(bool ok, string what) { if (!ok) throw new Exception(what + " failed, win32 error " + Marshal.GetLastWin32Error()); }
  static IntPtr Open(string path, bool write, bool inheritable) {
    var sa = new SA { n = Marshal.SizeOf<SA>(), inherit = inheritable ? 1 : 0 };
    var h = CreateFile(path, write ? 0x40000000u : 0x80000000u, 3u, ref sa, write ? 2u : 3u, 0x80u, IntPtr.Zero);
    if (h == new IntPtr(-1)) throw new Exception("open " + path + " error " + Marshal.GetLastWin32Error());
    return h;
  }

  // Runs exe under `mode`. {HANDLE} in args becomes the number of an inheritable handle that is NOT listed.
  public static string Run(string mode, string exe, string args, string stdin, string stdout, string secret, ulong memLimitBytes, string container, uint timeoutMs) {
    IntPtr hIn = Open(stdin, false, true), hOut = Open(stdout, true, true), hSecret = Open(secret, false, true);
    IntPtr job = IntPtr.Zero, token = IntPtr.Zero, list = IntPtr.Zero, handles = IntPtr.Zero, caps = IntPtr.Zero;
    var pi = new PI();
    try {
      var cmd = new System.Text.StringBuilder("\"" + exe + "\" " + args.Replace("{HANDLE}", hSecret.ToInt64().ToString()));
      var si = new STARTUPINFOEX();
      si.si.cb = Marshal.SizeOf<STARTUPINFOEX>(); si.si.flags = 0x100; si.si.hIn = hIn; si.si.hOut = hOut; si.si.hErr = hOut;
      uint flags = 0x00080000u | 0x4u | 0x08000000u; // EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW
      bool ac = mode == "appcontainer", listed = mode != "none";
      if (listed) {
        int n = ac ? 2 : 1; IntPtr size = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, n, 0, ref size);
        list = Marshal.AllocHGlobal(size);
        Check(InitializeProcThreadAttributeList(list, n, 0, ref size), "InitializeProcThreadAttributeList");
        handles = Marshal.AllocHGlobal(IntPtr.Size * 2);
        Marshal.WriteIntPtr(handles, 0, hIn); Marshal.WriteIntPtr(handles, IntPtr.Size, hOut);
        Check(UpdateProcThreadAttribute(list, 0, (IntPtr)0x00020002, handles, (IntPtr)(IntPtr.Size * 2), IntPtr.Zero, IntPtr.Zero), "handle list");
        si.attrs = list;
      }
      if (ac) {
        IntPtr sid;
        int hr = CreateAppContainerProfile(container, container, "NEXUS isolation spike (temporary)", IntPtr.Zero, 0, out sid);
        if (hr != 0 && DeriveAppContainerSidFromAppContainerName(container, out sid) != 0) throw new Exception("AppContainer profile hr=0x" + hr.ToString("X8"));
        var sc = new SECCAPS { sid = sid };
        caps = Marshal.AllocHGlobal(Marshal.SizeOf<SECCAPS>()); Marshal.StructureToPtr(sc, caps, false);
        Check(UpdateProcThreadAttribute(list, 0, (IntPtr)0x00020009, caps, (IntPtr)Marshal.SizeOf<SECCAPS>(), IntPtr.Zero, IntPtr.Zero), "security capabilities");
      }
      if (!listed) { si.si.cb = Marshal.SizeOf<STARTUPINFO>(); flags &= ~0x00080000u; }
      bool created;
      if (mode == "lowtoken") {
        IntPtr own, low;
        Check(OpenProcessToken(GetCurrentProcess(), 0xF01FF, out own), "OpenProcessToken");
        Check(CreateRestrictedToken(own, 1, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out token), "CreateRestrictedToken");
        CloseHandle(own);
        Check(ConvertStringSidToSid("S-1-16-4096", out low), "low SID");
        var label = new SIDATTR { sid = low, attr = 0x20 };
        Check(SetTokenInformation(token, 25, ref label, Marshal.SizeOf<SIDATTR>() + 12), "set low integrity");
        created = CreateProcessAsUserW(token, exe, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, Path.GetDirectoryName(exe), ref si, out pi);
      } else {
        created = CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, Path.GetDirectoryName(exe), ref si, out pi);
      }
      if (!created) return "START-FAILED win32 error " + Marshal.GetLastWin32Error();
      if (mode != "none") {
        job = CreateJobObject(IntPtr.Zero, IntPtr.Zero); Check(job != IntPtr.Zero, "CreateJobObject");
        var ext = new EXT();
        ext.basic.flags = 0x2000u | 0x8u | 0x100u; // KILL_ON_JOB_CLOSE | ACTIVE_PROCESS | PROCESS_MEMORY
        ext.basic.active = 1; ext.processMemory = (UIntPtr)memLimitBytes;
        Check(SetInformationJobObject(job, 9, ref ext, Marshal.SizeOf<EXT>()), "job limits");
        uint ui = 0xFF; Check(SetInformationJobObject(job, 4, ref ui, 4), "job UI restrictions");
        // A hardening failure must not run the child unconfined (fail closed).
        if (!AssignProcessToJobObject(job, pi.hProcess)) { TerminateProcess(pi.hProcess, 99); return "JOB-ASSIGN-FAILED " + Marshal.GetLastWin32Error(); }
      }
      ResumeThread(pi.hThread);
      if (WaitForSingleObject(pi.hProcess, timeoutMs) != 0) { TerminateProcess(pi.hProcess, 98); return "TIMEOUT"; }
      uint code; GetExitCodeProcess(pi.hProcess, out code);
      return "exit 0x" + code.ToString("X8");
    } finally {
      foreach (var h in new[] { hIn, hOut, hSecret, pi.hThread, pi.hProcess, job, token }) if (h != IntPtr.Zero) CloseHandle(h);
      foreach (var p in new[] { list, handles, caps }) if (p != IntPtr.Zero) Marshal.FreeHGlobal(p);
    }
  }
}
'@

$container = "nexus.spike.$([guid]::NewGuid().ToString('N').Substring(0,12))"
$stdin = Join-Path $Work 'stdin.txt'; Set-Content $stdin 'input bytes' -NoNewline
$secret = Join-Path $Work 'secret.txt'; Set-Content $secret 'UNLISTED handle content' -NoNewline
$modelCopy = Join-Path $app (Split-Path $Model -Leaf)
$cases = @(
  @{ name = 'probe';  exe = 'isolation-probe.exe'; args = "`"$canary`" `"$scratch`" {HANDLE} 3072"; mem = 2GB }
  @{ name = 'parser'; exe = 'nexus-ollama.exe';    args = "inspect `"$modelCopy`""; mem = 2GB }
  @{ name = 'gpu';    exe = 'nexus-runtime.exe';   args = 'gpu-test';               mem = 8GB }
)
$report = Join-Path $Work 'spike.txt'
try {
  foreach ($c in $cases) {
    foreach ($mode in 'none', 'job', 'lowtoken', 'appcontainer') {
      $out = Join-Path $Work "$($c.name)-$mode.out"
      $result = [Sandbox]::Run($mode, (Join-Path $app $c.exe), $c.args, $stdin, $out, $secret, [uint64]$c.mem, $container, 180000)
      "=== $($c.name) / $mode : $result" | Tee-Object -FilePath $report -Append
      Get-Content $out -ErrorAction SilentlyContinue | Select-Object -First 60 | Tee-Object -FilePath $report -Append
      Remove-Item (Join-Path $scratch 'probe-write.txt') -ErrorAction SilentlyContinue
    }
  }
} finally {
  # Remove the temporary AppContainer profile whatever happened.
  [void][Sandbox]::DeleteAppContainerProfile($container)
}
