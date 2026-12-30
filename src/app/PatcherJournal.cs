using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace AGDNS {
 public sealed class PatcherException : IOException {
  public string Code { get; }
  public PatcherException(string code, string message, Exception inner = null)
   : base(message ?? code, inner) {
   Code = code;
  }
 }

 // Handle-based reparse point and atomic file primitives shared across Patcher modules.
 // Opens files/directories with FILE_FLAG_OPEN_REPARSE_POINT and validates FileAttributeTagInfo
 // on the open handle to prevent symlink/junction TOCTOU attacks.
 internal static class PatcherNativeIo {
  const uint GENERIC_READ = 0x80000000;
  const uint GENERIC_WRITE = 0x40000000;
  const uint FILE_READ_ATTRIBUTES = 0x0080;
  const uint FILE_SHARE_READ = 0x00000001;
  const uint FILE_SHARE_WRITE = 0x00000002;
  const uint FILE_SHARE_DELETE = 0x00000004;
  const uint CREATE_NEW = 1;
  const uint OPEN_EXISTING = 3;
  const uint OPEN_ALWAYS = 4;
  const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
  const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
  const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
  const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
  const uint FILE_FLAG_WRITE_THROUGH = 0x80000000;
  const uint TH32CS_SNAPPROCESS = 0x00000002;
  const uint PROCESS_TERMINATE = 0x0001;
  const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
  const uint SYNCHRONIZE = 0x00100000;
  const int FileAttributeTagInfo = 9;
  const int ERROR_ACCESS_DENIED = 5;
  const int ERROR_SHARING_VIOLATION = 32;
  const int ERROR_LOCK_VIOLATION = 33;
  const int ERROR_HANDLE_DISK_FULL = 39;
  const int ERROR_DISK_FULL = 112;

  [StructLayout(LayoutKind.Sequential)]
  struct FILE_ATTRIBUTE_TAG_INFO {
   public uint FileAttributes;
   public uint ReparseTag;
  }

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct PROCESSENTRY32W {
   public uint dwSize;
   public uint cntUsage;
   public uint th32ProcessID;
   public IntPtr th32DefaultHeapID;
   public uint th32ModuleID;
   public uint cntThreads;
   public uint th32ParentProcessID;
   public int pcPriClassBase;
   public uint dwFlags;
   [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
   public string szExeFile;
  }

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern SafeFileHandle CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool Process32FirstW(SafeFileHandle hSnapshot, ref PROCESSENTRY32W lppe);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool Process32NextW(SafeFileHandle hSnapshot, ref PROCESSENTRY32W lppe);

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern SafeFileHandle OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool QueryFullProcessImageNameW(SafeFileHandle hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool TerminateProcess(SafeFileHandle hProcess, uint uExitCode);

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern uint WaitForSingleObject(SafeFileHandle hHandle, uint dwMilliseconds);

  internal sealed record RunningAntigravityProcess(uint Pid, string Name, string Path, string ParentName, string Category);

  static readonly Regex AntigravityLsExeRegex = new Regex(@"^language_server(?:_[a-z0-9_]+)?\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

  internal static bool IsOwnAgdnsProcess(uint pid, string name, string path, uint currentPid, string currentExePath) {
   if (pid == 0 || pid == currentPid) return true;
   if (!string.IsNullOrWhiteSpace(currentExePath) && !string.IsNullOrWhiteSpace(path)) {
    try {
     if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(currentExePath), StringComparison.OrdinalIgnoreCase)) return true;
    } catch { }
   }
   string stem = Path.GetFileNameWithoutExtension(string.IsNullOrWhiteSpace(name) ? (path ?? "") : name);
   if (string.IsNullOrWhiteSpace(stem)) return false;
   return stem.Equals("AGDNS", StringComparison.OrdinalIgnoreCase) ||
          stem.StartsWith("AGDNS-", StringComparison.OrdinalIgnoreCase) ||
          stem.Equals("AntigravityDnsUnlocker", StringComparison.OrdinalIgnoreCase) ||
          stem.Equals("AntigravityGeminiDns", StringComparison.OrdinalIgnoreCase) ||
          stem.Equals("Antigravity-Gemini DNS", StringComparison.OrdinalIgnoreCase);
  }

  static string TryQueryProcessImagePath(uint pid) {
   try {
    using var proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
    if (proc == null || proc.IsInvalid) return null;
    var sb = new StringBuilder(1024);
    uint len = (uint)sb.Capacity;
    if (QueryFullProcessImageNameW(proc, 0, sb, ref len) && len > 0) {
     return sb.ToString(0, (int)len);
    }
   } catch { }
   return null;
  }

  static List<(uint Pid, uint ParentPid, string Name, string Path)> CaptureProcessSnapshot() {
   var list = new List<(uint Pid, uint ParentPid, string Name, string Path)>();
   try {
    using var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == null || snap.IsInvalid) return list;
    var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
    if (!Process32FirstW(snap, ref entry)) return list;
    do {
     if (entry.th32ProcessID == 0) continue;
     string p = TryQueryProcessImagePath(entry.th32ProcessID);
     list.Add((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile ?? (string.IsNullOrEmpty(p) ? "" : Path.GetFileName(p)), p ?? ""));
    } while (Process32NextW(snap, ref entry));
   } catch { }
   return list;
  }

  static readonly HashSet<string> UnsafeSharedDirNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
   "users", "desktop", "downloads", "documents", "program files", "program files (x86)", "programdata", "windows", "temp", "tmp", "appdata", "local", "roaming", "programs"
  };

  internal static string DeriveElectronAppRoot(string canonicalPath) {
   if (string.IsNullOrWhiteSpace(canonicalPath)) return null;
   string dir = Path.GetDirectoryName(canonicalPath);
   for (int depth = 0; depth < 6 && !string.IsNullOrEmpty(dir); depth++) {
    if (string.Equals(Path.GetFileName(dir), "resources", StringComparison.OrdinalIgnoreCase)) {
     string parent = Path.GetDirectoryName(dir);
     if (string.IsNullOrEmpty(parent)) return null;
     string normalized = parent.TrimEnd('\\') + "\\";
     string root = Path.GetPathRoot(parent);
     if (!string.IsNullOrEmpty(root) && string.Equals(normalized, root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) return null;
     string leaf = Path.GetFileName(parent.TrimEnd('\\'));
     if (string.IsNullOrWhiteSpace(leaf) || UnsafeSharedDirNames.Contains(leaf)) return null;
     string grandParentLeaf = Path.GetFileName((Path.GetDirectoryName(parent.TrimEnd('\\')) ?? "").TrimEnd('\\'));
     bool namedAntigravity = leaf.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0 ||
                             (leaf.StartsWith("app-", StringComparison.OrdinalIgnoreCase) &&
                              grandParentLeaf.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0);
     if (!namedAntigravity) return null;
     return normalized;
    }
    dir = Path.GetDirectoryName(dir);
   }
   return null;
  }

  internal static List<RunningAntigravityProcess> FindRunningAntigravityProcesses(
   string targetPath,
   IEnumerable<string> additionalPaths = null,
   bool includeHostWide = true
  ) {
   string localApp = null;
   try { localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData); } catch { }
   return FindRunningAntigravityProcessesFromSnapshot(
    CaptureProcessSnapshot(),
    (uint)Environment.ProcessId,
    Environment.ProcessPath,
    targetPath,
    additionalPaths,
    localApp,
    includeHostWide
   );
  }

  internal static List<RunningAntigravityProcess> FindRunningAntigravityProcessesFromSnapshot(
   IEnumerable<(uint Pid, uint ParentPid, string Name, string Path)> snapshot,
   uint currentPid,
   string currentExePath,
   string targetPath,
   IEnumerable<string> additionalPaths,
   string localAppData,
   bool includeHostWide
  ) {
   var rows = snapshot?.ToList() ?? new List<(uint Pid, uint ParentPid, string Name, string Path)>();
   var hits = new List<RunningAntigravityProcess>();
   if (rows.Count == 0) return hits;

   var exactTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var appRoots = new List<string>();
   void AddTarget(string raw) {
    if (string.IsNullOrWhiteSpace(raw)) return;
    try {
     string full = Path.GetFullPath(raw);
     exactTargets.Add(full);
     string ar = DeriveElectronAppRoot(full);
     if (!string.IsNullOrEmpty(ar) && !appRoots.Contains(ar, StringComparer.OrdinalIgnoreCase)) appRoots.Add(ar);
    } catch { }
   }
   AddTarget(targetPath);
   if (additionalPaths != null) {
    foreach (string extra in additionalPaths) AddTarget(extra);
   }

   // Build own AGDNS process tree so we never touch our own child processes (e.g. network-worker, powershell).
   var agdnsPids = new HashSet<uint> { currentPid };
   foreach (var r in rows) {
    if (IsOwnAgdnsProcess(r.Pid, r.Name, r.Path, currentPid, currentExePath)) agdnsPids.Add(r.Pid);
   }
   bool expandedAgdns = true;
   while (expandedAgdns) {
    expandedAgdns = false;
    foreach (var r in rows) {
     if (!agdnsPids.Contains(r.Pid) && agdnsPids.Contains(r.ParentPid)) {
      agdnsPids.Add(r.Pid);
      expandedAgdns = true;
     }
    }
   }

   var pidNames = new Dictionary<uint, string>();
   foreach (var r in rows) {
    if (r.Pid != 0 && !string.IsNullOrWhiteSpace(r.Name)) pidNames[r.Pid] = r.Name;
   }

   var matchedPids = new Dictionary<uint, (string Name, string Path, uint ParentPid, string Category)>();
   var electronHostPids = new HashSet<uint>();

   foreach (var r in rows) {
    if (agdnsPids.Contains(r.Pid) || string.IsNullOrWhiteSpace(r.Path)) continue;
    string procPath;
    try { procPath = Path.GetFullPath(r.Path); } catch { continue; }
    string exeName = string.IsNullOrWhiteSpace(r.Name) ? Path.GetFileName(procPath) : r.Name;

    string category = null;
    if (exactTargets.Contains(procPath)) {
     category = "target";
    } else if (appRoots.Any(ar => procPath.StartsWith(ar, StringComparison.OrdinalIgnoreCase))) {
     category = "electron";
    } else if (includeHostWide) {
     if (exeName.Equals("Antigravity.exe", StringComparison.OrdinalIgnoreCase)) {
      category = "desktop";
      electronHostPids.Add(r.Pid);
     } else if (exeName.Equals("Antigravity IDE.exe", StringComparison.OrdinalIgnoreCase) ||
                exeName.Equals("AntigravityIDE.exe", StringComparison.OrdinalIgnoreCase)) {
      category = "ide";
      electronHostPids.Add(r.Pid);
     } else if (AntigravityLsExeRegex.IsMatch(exeName) &&
                (procPath.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 procPath.IndexOf(@"\.gemini\", StringComparison.OrdinalIgnoreCase) >= 0)) {
      category = "language_server";
     } else if (exeName.Equals("agy.exe", StringComparison.OrdinalIgnoreCase) &&
                (procPath.IndexOf(@"\.gemini\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 procPath.IndexOf(@"\agy\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 procPath.IndexOf(@"\.antigravity\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 procPath.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0)) {
      category = "cli";
     } else if ((procPath.IndexOf(@"-updater\pending\", StringComparison.OrdinalIgnoreCase) >= 0 &&
                 procPath.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0) ||
                (procPath.EndsWith(@"-updater\installer.exe", StringComparison.OrdinalIgnoreCase) &&
                 procPath.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0) ||
                (!string.IsNullOrWhiteSpace(localAppData) &&
                 procPath.StartsWith(localAppData.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase) &&
                 procPath.Substring(localAppData.TrimEnd('\\').Length + 1).IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0 &&
                 (exeName.Equals("Update.exe", StringComparison.OrdinalIgnoreCase) || exeName.Equals("Squirrel.exe", StringComparison.OrdinalIgnoreCase)))) {
      category = "updater";
     }
    }

    if (category != null) {
     if (category == "electron" &&
         (exeName.Equals("Antigravity.exe", StringComparison.OrdinalIgnoreCase) ||
          exeName.Equals("Antigravity IDE.exe", StringComparison.OrdinalIgnoreCase))) {
      electronHostPids.Add(r.Pid);
     }
     matchedPids[r.Pid] = (exeName, procPath, r.ParentPid, category);
    }
   }

   // Include direct/transitive child processes of confirmed Antigravity Desktop/IDE Electron hosts (renderers/gpu/workers),
   // strictly excluding AGDNS processes.
   if (includeHostWide && electronHostPids.Count > 0) {
    bool added = true;
    while (added) {
     added = false;
     foreach (var r in rows) {
      if (agdnsPids.Contains(r.Pid) || matchedPids.ContainsKey(r.Pid) || string.IsNullOrWhiteSpace(r.Path)) continue;
      if (electronHostPids.Contains(r.ParentPid)) {
       string procPath;
       try { procPath = Path.GetFullPath(r.Path); } catch { continue; }
       string exeName = string.IsNullOrWhiteSpace(r.Name) ? Path.GetFileName(procPath) : r.Name;
       if (exeName.Equals("Antigravity.exe", StringComparison.OrdinalIgnoreCase) ||
           exeName.Equals("Antigravity IDE.exe", StringComparison.OrdinalIgnoreCase) ||
           AntigravityLsExeRegex.IsMatch(exeName) ||
           exeName.Equals("agy.exe", StringComparison.OrdinalIgnoreCase) ||
           procPath.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0) {
        matchedPids[r.Pid] = (exeName, procPath, r.ParentPid, "child");
        electronHostPids.Add(r.Pid);
        added = true;
       }
      }
     }
    }
   }

   foreach (var kv in matchedPids.OrderBy(k => k.Value.Category == "desktop" || k.Value.Category == "ide" ? 0 : 1).ThenBy(k => k.Value.Name, StringComparer.OrdinalIgnoreCase).ThenBy(k => k.Key)) {
    string parent = null;
    if (pidNames.TryGetValue(kv.Value.ParentPid, out string pn) &&
        !string.Equals(pn, kv.Value.Name, StringComparison.OrdinalIgnoreCase) &&
        (pn.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0 || pn.IndexOf("agy", StringComparison.OrdinalIgnoreCase) >= 0)) {
     parent = Path.GetFileNameWithoutExtension(pn);
    }
    hits.Add(new RunningAntigravityProcess(kv.Key, kv.Value.Name, kv.Value.Path, parent, kv.Value.Category));
   }
   return hits;
  }

  internal static bool IsSafeConfirmedAntigravityProcess(uint pid, string expectedPath) {
   uint currentPid = (uint)Environment.ProcessId;
   if (pid == 0 || pid == currentPid || string.IsNullOrWhiteSpace(expectedPath)) return false;
   string livePath = TryQueryProcessImagePath(pid);
   if (string.IsNullOrWhiteSpace(livePath)) return false;
   if (IsOwnAgdnsProcess(pid, Path.GetFileName(livePath), livePath, currentPid, Environment.ProcessPath)) return false;
   try {
    return string.Equals(Path.GetFullPath(livePath), Path.GetFullPath(expectedPath), StringComparison.OrdinalIgnoreCase);
   } catch {
    return false;
   }
  }

  internal static void RequestGracefulClose(IEnumerable<RunningAntigravityProcess> processes) {
   if (processes == null) return;
   foreach (var item in processes) {
    if (!IsSafeConfirmedAntigravityProcess(item.Pid, item.Path)) continue;
    try {
     using var proc = System.Diagnostics.Process.GetProcessById((int)item.Pid);
     if (!proc.HasExited && proc.MainWindowHandle != IntPtr.Zero) {
      proc.CloseMainWindow();
     }
    } catch { }
   }
  }

  static string TryQueryProcessImagePathFromHandle(SafeFileHandle handle) {
   if (handle == null || handle.IsInvalid) return null;
   try {
    var sb = new StringBuilder(1024);
    uint len = (uint)sb.Capacity;
    if (QueryFullProcessImageNameW(handle, 0, sb, ref len) && len > 0) return sb.ToString();
   } catch { }
   return null;
  }

  internal static (int Killed, List<RunningAntigravityProcess> Failed) ForceTerminateConfirmed(IEnumerable<RunningAntigravityProcess> processes) {
   int killed = 0;
   var failed = new List<RunningAntigravityProcess>();
   if (processes == null) return (0, failed);
   uint currentPid = (uint)Environment.ProcessId;
   string currentExe = Environment.ProcessPath;
   foreach (var item in processes) {
    if (item == null || item.Pid == 0 || item.Pid == currentPid || string.IsNullOrWhiteSpace(item.Path)) continue;
    string expectedFull;
    try { expectedFull = Path.GetFullPath(item.Path); } catch { continue; }
    // Open a single handle for verification + termination to eliminate PID-reuse TOCTOU.
    using var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, false, item.Pid);
    if (h == null || h.IsInvalid) {
     int err = Marshal.GetLastWin32Error();
     // ERROR_INVALID_PARAMETER (87) means process already exited; access denied / other errors mean we failed to terminate.
     if (err != 87 && IsSafeConfirmedAntigravityProcess(item.Pid, expectedFull)) {
      failed.Add(item);
     }
     continue;
    }
    string livePath = TryQueryProcessImagePathFromHandle(h);
    if (string.IsNullOrWhiteSpace(livePath)) continue;
    if (IsOwnAgdnsProcess(item.Pid, Path.GetFileName(livePath), livePath, currentPid, currentExe)) continue;
    string liveFull;
    try { liveFull = Path.GetFullPath(livePath); } catch { continue; }
    if (!string.Equals(liveFull, expectedFull, StringComparison.OrdinalIgnoreCase)) continue;
    if (TerminateProcess(h, 1)) {
     WaitForSingleObject(h, 1500);
     killed++;
    } else {
     // Re-check if already signaled (exited right before TerminateProcess).
     if (WaitForSingleObject(h, 0) != 0) {
      failed.Add(item);
     }
    }
   }
   return (killed, failed);
  }

  internal static List<(uint Pid, string Name, string Path)> FindRunningProcessesUsingPath(
   string targetPath,
   bool includeParentElectronApp = false,
   bool includeUpdater = false
  ) {
   return FindRunningProcessDetailsUsingPath(targetPath, includeParentElectronApp, includeUpdater)
    .Select(x => (x.Pid, x.Name, x.Path))
    .ToList();
  }

  internal static string FormatRunningProcessList(IEnumerable<(uint Pid, string Name, string Path, string ParentName)> hits) {
   return string.Join(", ", hits.Select(r => string.IsNullOrWhiteSpace(r.ParentName)
    ? $"{r.Name} (PID {r.Pid})"
    : $"{r.Name} (PID {r.Pid} · {r.ParentName})"));
  }

  internal static List<(uint Pid, string Name, string Path, string ParentName)> FindRunningProcessDetailsUsingPath(
   string targetPath,
   bool includeParentElectronApp = false,
   bool includeUpdater = false
  ) {
   var hits = new List<(uint Pid, string Name, string Path, string ParentName)>();
   if (string.IsNullOrWhiteSpace(targetPath)) return hits;
   string canonicalTarget;
   try { canonicalTarget = Path.GetFullPath(targetPath); } catch { return hits; }

   string appRoot = includeParentElectronApp ? DeriveElectronAppRoot(canonicalTarget) : null;

   string localApp = null;
   if (includeUpdater) {
    try { localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData); } catch { }
   }

   uint currentPid = (uint)Environment.ProcessId;
   var pidNames = new Dictionary<uint, string>();
   var rawMatches = new List<(uint Pid, uint ParentPid, string Name, string Path)>();
   try {
    using var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == null || snap.IsInvalid) return hits;
    var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
    if (!Process32FirstW(snap, ref entry)) return hits;
    var sb = new StringBuilder(1024);
    do {
     if (entry.th32ProcessID != 0 && !string.IsNullOrWhiteSpace(entry.szExeFile)) {
      pidNames[entry.th32ProcessID] = entry.szExeFile;
     }
     if (entry.th32ProcessID == 0 || entry.th32ProcessID == currentPid) continue;
     string procPath = null;
     try {
      using var proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, entry.th32ProcessID);
      if (proc != null && !proc.IsInvalid) {
       sb.Clear();
       uint len = (uint)sb.Capacity;
       if (QueryFullProcessImageNameW(proc, 0, sb, ref len) && len > 0) {
        procPath = sb.ToString(0, (int)len);
       }
      }
     } catch { }
     if (string.IsNullOrEmpty(procPath)) continue;
     if (IsOwnAgdnsProcess(entry.th32ProcessID, entry.szExeFile, procPath, currentPid, Environment.ProcessPath)) continue;

     bool matched = string.Equals(procPath, canonicalTarget, StringComparison.OrdinalIgnoreCase);
     if (!matched && !string.IsNullOrEmpty(appRoot) && procPath.StartsWith(appRoot, StringComparison.OrdinalIgnoreCase)) {
      matched = true;
     }
     string localAppPrefix = string.IsNullOrEmpty(localApp) ? null : localApp.TrimEnd('\\') + "\\";
     if (!matched && includeUpdater && !string.IsNullOrEmpty(localAppPrefix) &&
         procPath.StartsWith(localAppPrefix, StringComparison.OrdinalIgnoreCase) &&
         procPath.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0 &&
         (procPath.IndexOf("-updater\\pending\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
          procPath.EndsWith("-updater\\installer.exe", StringComparison.OrdinalIgnoreCase))) {
      matched = true;
     }
     if (matched) {
      rawMatches.Add((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile ?? Path.GetFileName(procPath), procPath));
     }
    } while (Process32NextW(snap, ref entry));
   } catch { }
   foreach (var m in rawMatches) {
    string parent = null;
    if (pidNames.TryGetValue(m.ParentPid, out string pn) &&
        !string.Equals(pn, m.Name, StringComparison.OrdinalIgnoreCase) &&
        (pn.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0 || pn.IndexOf("agy", StringComparison.OrdinalIgnoreCase) >= 0)) {
     parent = Path.GetFileNameWithoutExtension(pn);
    }
    hits.Add((m.Pid, m.Name, m.Path, parent));
   }
   return hits;
  }

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern SafeFileHandle CreateFileW(
   string lpFileName,
   uint dwDesiredAccess,
   uint dwShareMode,
   IntPtr lpSecurityAttributes,
   uint dwCreationDisposition,
   uint dwFlagsAndAttributes,
   IntPtr hTemplateFile);

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool GetFileInformationByHandleEx(
   SafeFileHandle hFile,
   int FileInformationClass,
   out FILE_ATTRIBUTE_TAG_INFO lpFileInformation,
   int dwBufferSize);

  internal static void AssertHandleNotReparse(SafeFileHandle handle, string path, bool expectDirectory) {
   if (handle == null || handle.IsInvalid) {
    throw new PatcherException(PatcherCodes.ReadFailed, "Invalid handle for " + path);
   }
   if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, out var info, Marshal.SizeOf<FILE_ATTRIBUTE_TAG_INFO>())) {
    int err = Marshal.GetLastWin32Error();
    throw new PatcherException(PatcherCodes.ReadFailed, $"Failed to inspect handle attributes for {path} (Win32={err})", new Win32Exception(err));
   }
   if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    throw new PatcherException(PatcherCodes.SymlinkOrReparseRejected, "Symlink or reparse point refused: " + path);
   }
   bool isDir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
   if (expectDirectory && !isDir) {
    throw new PatcherException(PatcherCodes.ReadFailed, "Expected directory but found file: " + path);
   }
   if (!expectDirectory && isDir) {
    throw new PatcherException(PatcherCodes.ReadFailed, "Expected file but found directory: " + path);
   }
  }

  // Walks every existing path segment from root down to fullPath (or parent if allowMissingTail)
  // using FILE_FLAG_OPEN_REPARSE_POINT + GetFileInformationByHandleEx.
  internal static void VerifyNoReparseInPath(string fullPath, bool allowMissingTail = false) {
   string canonical = Path.GetFullPath(fullPath);
   string root = Path.GetPathRoot(canonical);
   if (string.IsNullOrEmpty(root)) throw new ArgumentException("Path must be rooted: " + fullPath);

   var segments = new List<string>();
   string cur = canonical;
   while (!string.IsNullOrEmpty(cur) && !string.Equals(cur, root, StringComparison.OrdinalIgnoreCase)) {
    segments.Add(cur);
    cur = Path.GetDirectoryName(cur);
   }
   segments.Reverse();

   // Check root directory attributes (e.g. C:\) when accessible.
   using (var rootHandle = CreateFileW(root, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero)) {
    if (!rootHandle.IsInvalid) {
     AssertHandleNotReparse(rootHandle, root, expectDirectory: true);
    }
   }

   for (int i = 0; i < segments.Count; i++) {
    string seg = segments[i];
    bool isLast = i == segments.Count - 1;
    bool existsDir = Directory.Exists(seg);
    bool existsFile = !existsDir && File.Exists(seg);
    if (!existsDir && !existsFile) {
     // Even a dangling symlink/junction may have ReparsePoint attribute without Directory/File.Exists returning true.
     using var probe = CreateFileW(seg, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
     if (!probe.IsInvalid) {
      if (GetFileInformationByHandleEx(probe, FileAttributeTagInfo, out var tag, Marshal.SizeOf<FILE_ATTRIBUTE_TAG_INFO>()) &&
          (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
       throw new PatcherException(PatcherCodes.SymlinkOrReparseRejected, "Symlink or reparse point refused: " + seg);
      }
     }
     if (allowMissingTail) return;
     throw new FileNotFoundException("Path segment missing: " + seg, seg);
    }

    uint flags = FILE_FLAG_OPEN_REPARSE_POINT | (existsDir ? FILE_FLAG_BACKUP_SEMANTICS : 0);
    using var h = CreateFileW(seg, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero);
    if (h.IsInvalid) {
     int err = Marshal.GetLastWin32Error();
     if (err == ERROR_ACCESS_DENIED) throw new UnauthorizedAccessException("Access denied inspecting path: " + seg);
     if (allowMissingTail && isLast) return;
     throw new PatcherException(PatcherCodes.ReadFailed, $"Cannot inspect path {seg} (Win32={err})", new Win32Exception(err));
    }
    AssertHandleNotReparse(h, seg, expectDirectory: existsDir);
   }
  }

  internal static byte[] ReadAllBytesSafe(string fullPath, out string sha256, long maxBytes = 512L * 1024 * 1024) {
   string canonical = Path.GetFullPath(fullPath);
   VerifyNoReparseInPath(canonical, allowMissingTail: false);
   long limit = (maxBytes > 0 && maxBytes <= 512L * 1024 * 1024) ? maxBytes : 512L * 1024 * 1024;

   var h = CreateFileW(canonical, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
   if (h.IsInvalid) {
    int err = Marshal.GetLastWin32Error();
    if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
     h.Dispose();
     // Retry read with full share if another reader/writer permits read-sharing during scan, still verifying handle reparse bit.
     h = CreateFileW(canonical, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
     if (h.IsInvalid) {
      int err2 = Marshal.GetLastWin32Error();
      h.Dispose();
      if (err2 == ERROR_ACCESS_DENIED) throw new UnauthorizedAccessException("Access denied reading: " + canonical);
      if (err2 == ERROR_SHARING_VIOLATION || err2 == ERROR_LOCK_VIOLATION) throw new PatcherException(PatcherCodes.TargetInUse, "Target file is exclusively locked by another process: " + canonical, new Win32Exception(err2));
      throw new PatcherException(PatcherCodes.ReadFailed, $"Cannot open {canonical} (Win32={err2})", new Win32Exception(err2));
     }
    } else {
     h.Dispose();
     if (err == ERROR_ACCESS_DENIED) throw new UnauthorizedAccessException("Access denied reading: " + canonical);
     throw new PatcherException(PatcherCodes.ReadFailed, $"Cannot open {canonical} (Win32={err})", new Win32Exception(err));
    }
   }

   using (h) {
    AssertHandleNotReparse(h, canonical, expectDirectory: false);
    using var fs = new FileStream(h, FileAccess.Read, 65536, isAsync: false);
    if (fs.Length > limit) {
     throw new PatcherException(PatcherCodes.ReadFailed, $"Target file exceeds {limit / (1024L * 1024L)} MiB safety limit: " + canonical);
    }
    byte[] data;
    try {
     data = new byte[fs.Length];
    } catch (OutOfMemoryException ex) {
     throw new PatcherException(PatcherCodes.ReadFailed, "Not enough memory to read file: " + canonical, ex);
    }
    int offset = 0;
    while (offset < data.Length) {
     int read = fs.Read(data, offset, data.Length - offset);
     if (read <= 0) break;
     offset += read;
    }
    if (offset != data.Length) {
     try { Array.Resize(ref data, offset); }
     catch (OutOfMemoryException ex) { throw new PatcherException(PatcherCodes.ReadFailed, "Not enough memory to read file: " + canonical, ex); }
    }
    sha256 = Sha256Hex(data);
    return data;
   }
  }

  internal static string ComputeSha256Safe(string fullPath) {
   string canonical = Path.GetFullPath(fullPath);
   VerifyNoReparseInPath(canonical, allowMissingTail: false);

   var h = CreateFileW(canonical, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
   if (h.IsInvalid) {
    int err = Marshal.GetLastWin32Error();
    if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
     h.Dispose();
     h = CreateFileW(canonical, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
     if (h.IsInvalid) {
      int err2 = Marshal.GetLastWin32Error();
      h.Dispose();
      if (err2 == ERROR_ACCESS_DENIED) throw new UnauthorizedAccessException("Access denied reading: " + canonical);
      if (err2 == ERROR_SHARING_VIOLATION || err2 == ERROR_LOCK_VIOLATION) throw new PatcherException(PatcherCodes.TargetInUse, "Target file is exclusively locked by another process: " + canonical, new Win32Exception(err2));
      throw new PatcherException(PatcherCodes.ReadFailed, $"Cannot open {canonical} (Win32={err2})", new Win32Exception(err2));
     }
    } else {
     h.Dispose();
     if (err == ERROR_ACCESS_DENIED) throw new UnauthorizedAccessException("Access denied reading: " + canonical);
     throw new PatcherException(PatcherCodes.ReadFailed, $"Cannot open {canonical} (Win32={err})", new Win32Exception(err));
    }
   }

   using (h) {
    AssertHandleNotReparse(h, canonical, expectDirectory: false);
    using var fs = new FileStream(h, FileAccess.Read, 65536, isAsync: false);
    if (fs.Length > 512L * 1024 * 1024) {
     throw new PatcherException(PatcherCodes.ReadFailed, "Target file exceeds 512 MiB safety limit: " + canonical);
    }
    // Stream in 1 MiB chunks: SHA256.HashData(Stream) on large vault backups was ~2x slower
    // (~600 ms vs ~280 ms for 244 MiB) due to tiny stream reads. Digest and result are identical.
    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    byte[] buffer = new byte[1024 * 1024];
    int read;
    while ((read = fs.Read(buffer, 0, buffer.Length)) > 0) {
     hash.AppendData(buffer, 0, read);
    }
    return Convert.ToHexString(hash.GetHashAndReset());
   }
  }

  internal static string Sha256Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data));

  internal static (bool InUse, bool NeedsElevation) ProbeWriteAccess(string fullPath) {
   string canonical = Path.GetFullPath(fullPath);
   VerifyNoReparseInPath(canonical, allowMissingTail: false);

   using var h = CreateFileW(canonical, GENERIC_READ | GENERIC_WRITE, 0, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
   if (!h.IsInvalid) {
    AssertHandleNotReparse(h, canonical, expectDirectory: false);
    return (false, false);
   }
   int err = Marshal.GetLastWin32Error();
   if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
    return (true, false);
   }
   if (err == ERROR_ACCESS_DENIED) {
    // On Windows, running PE executables frequently fail GENERIC_WRITE with ERROR_ACCESS_DENIED (5)
    // due to mapped image sections rather than ERROR_SHARING_VIOLATION (32).
    if (FindRunningProcessesUsingPath(canonical, includeParentElectronApp: false, includeUpdater: false).Count > 0) {
     return (true, false);
    }
    // Distinguish user lacking ACL write rights vs DOS ReadOnly attribute.
    bool hasAclWrite = CurrentUserCanWritePath(canonical);
    if (hasAclWrite) {
     try {
      if ((File.GetAttributes(canonical) & FileAttributes.ReadOnly) != 0) {
       return (false, false);
      }
     } catch { }
    }
    return (false, !hasAclWrite);
   }
   throw new PatcherException(PatcherCodes.ReadFailed, $"Write probe failed on {canonical} (Win32={err})", new Win32Exception(err));
  }

  internal static bool CurrentUserCanWriteDirectory(string dirPath) {
   try {
    if (Program.IsAdmin()) return true;
    using var identity = WindowsIdentity.GetCurrent();
    if (identity == null) return false;
    string full = Path.GetFullPath(dirPath);
    return Directory.Exists(full) && HasAccess(new DirectoryInfo(full).GetAccessControl(), identity, FileSystemRights.CreateFiles | FileSystemRights.WriteData);
   } catch (UnauthorizedAccessException) {
    return false;
   } catch {
    return false;
   }
  }

  internal static bool IsWritableByNonAdmin(string filePath) {
   try {
    if (string.IsNullOrWhiteSpace(filePath)) return false;
    string full = Path.GetFullPath(filePath);
    string dir = Path.GetDirectoryName(full);
    if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return false;
    bool dirProtected = ConflictResolver.AssertProtectedMachineAcl(dir, true, out _);
    bool fileProtected = !File.Exists(full) || ConflictResolver.AssertProtectedMachineAcl(full, false, out _);
    return !(dirProtected && fileProtected);
   } catch {
    return false;
   }
  }

  internal static bool CurrentUserCanWritePath(string filePath) {
   try {
    if (Program.IsAdmin()) return true;
    using var identity = WindowsIdentity.GetCurrent();
    if (identity == null) return false;
    string dir = Path.GetDirectoryName(Path.GetFullPath(filePath));
    bool canFile = File.Exists(filePath) && HasAccess(new FileInfo(filePath).GetAccessControl(), identity, FileSystemRights.WriteData | FileSystemRights.AppendData);
    bool canDir = !string.IsNullOrEmpty(dir) && Directory.Exists(dir) && HasAccess(new DirectoryInfo(dir).GetAccessControl(), identity, FileSystemRights.CreateFiles | FileSystemRights.WriteData);
    return canFile && canDir;
   } catch (UnauthorizedAccessException) {
    return false;
   } catch {
    return false;
   }
  }

  static bool HasAccess(FileSystemSecurity security, WindowsIdentity identity, FileSystemRights required) {
   var sids = new HashSet<string>(StringComparer.Ordinal);
   if (identity.User != null) {
    sids.Add(identity.User.Value);
    try {
     if (security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier ownerSid && ownerSid == identity.User) {
      sids.Add("S-1-3-4"); // OWNER RIGHTS well-known SID applies when the current user owns the object.
     }
    } catch { }
   }
   if (identity.Groups != null) {
    foreach (var g in identity.Groups) sids.Add(g.Value);
   }
   FileSystemRights allowed = 0;
   FileSystemRights denied = 0;
   foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
    if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
    string sid = rule.IdentityReference.Value;
    if (!sids.Contains(sid)) continue;
    if (rule.AccessControlType == AccessControlType.Deny) denied |= rule.FileSystemRights;
    else if (rule.AccessControlType == AccessControlType.Allow) allowed |= rule.FileSystemRights;
   }
   return (denied & required) == 0 && (allowed & required) == required;
  }

  // Handle-verifies only the specified leaf file or directory (without walking ancestor OS profile junctions).
  internal static void AssertLeafNotReparse(string fullPath, bool expectDirectory = false) {
   string canonical = Path.GetFullPath(fullPath);
   uint flags = FILE_FLAG_OPEN_REPARSE_POINT | (expectDirectory ? FILE_FLAG_BACKUP_SEMANTICS : 0);
   using var h = CreateFileW(canonical, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero);
   if (h.IsInvalid) {
    int err = Marshal.GetLastWin32Error();
    if (err == ERROR_ACCESS_DENIED) throw new UnauthorizedAccessException("Access denied inspecting path: " + canonical);
    throw new PatcherException(PatcherCodes.ReadFailed, $"Cannot inspect path {canonical} (Win32={err})", new Win32Exception(err));
   }
   AssertHandleNotReparse(h, canonical, expectDirectory: expectDirectory);
  }

  internal static FileStream OpenExclusiveLockSafe(string lockPath) {
   string canonical = Path.GetFullPath(lockPath);
   VerifyNoReparseInPath(canonical, allowMissingTail: true);
   var h = CreateFileW(canonical, GENERIC_READ | GENERIC_WRITE, 0, IntPtr.Zero, OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
   if (h.IsInvalid) {
    int err = Marshal.GetLastWin32Error();
    h.Dispose();
    if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
     throw new IOException("Lock file is busy.", unchecked((int)(0x80070000 | (uint)err)));
    }
    if (err == ERROR_ACCESS_DENIED) throw new UnauthorizedAccessException("Access denied opening lock file: " + canonical);
    throw new PatcherException(PatcherCodes.ReadFailed, $"Cannot open lock file {canonical} (Win32={err})", new Win32Exception(err));
   }
   try {
    AssertHandleNotReparse(h, canonical, expectDirectory: false);
    return new FileStream(h, FileAccess.ReadWrite);
   } catch {
    h.Dispose();
    throw;
   }
  }

  internal const string PostReplaceErrorDataKey = "AgdnsPostReplace";

  internal static bool IsPostReplaceError(Exception ex) =>
   ex?.Data != null && ex.Data.Contains(PostReplaceErrorDataKey);

  static PatcherException MarkPostReplace(PatcherException ex) {
   ex.Data[PostReplaceErrorDataKey] = true;
   return ex;
  }

  internal static void AtomicWriteNewOrReplace(
   string targetPath,
   byte[] data,
   string expectedSha256,
   Func<string, bool> beforeReplaceTestHook = null,
   string expectedDestinationSha256 = null,
   bool requireExistingDestination = false,
   Action<int> beforeReplaceAttemptTestHook = null,
   bool retainPreviousOnMismatch = false
#if TESTS
   , Action<string> afterDestShaCheckBeforeReplaceTestHook = null
   , Func<string, int, Exception> readbackFaultTestHook = null
#endif
  ) {
   string canonical = Path.GetFullPath(targetPath);
   string dir = Path.GetDirectoryName(canonical) ?? throw new ArgumentException("Target has no parent directory.");
   VerifyNoReparseInPath(dir, allowMissingTail: false);

   if (File.Exists(canonical)) {
    VerifyNoReparseInPath(canonical, allowMissingTail: false);
   } else if (requireExistingDestination) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Целевой файл исчез перед заменой; повторное создание отменено."));
   }

   // Proactive free-space check before staging large binaries so low-disk failures fail fast and cleanly.
   try {
    string root = Path.GetPathRoot(dir);
    if (!string.IsNullOrWhiteSpace(root) && !root.StartsWith(@"\\", StringComparison.Ordinal)) {
     var di = new DriveInfo(root);
     if (di.IsReady) {
      long required = data.LongLength + (data.LongLength > 1024L * 1024L ? 8L * 1024L * 1024L : 64L * 1024L);
      if (di.AvailableFreeSpace < required) {
       throw new PatcherException(PatcherCodes.InsufficientSpace, L.T("Недостаточно места на диске для записи файла."));
      }
     }
    }
   } catch (PatcherException) {
    throw;
   } catch { }

   // Best-effort sweep of stale orphaned temp files (>10 min old) from interrupted prior writes.
   // *.agdns.prev files are intentionally NOT auto-swept because they may hold the sole copy of a
   // displaced file for manual recovery after a post-replace mismatch or readback failure (F03).
   try {
    string prefix = "." + Path.GetFileName(canonical) + ".";
    DateTime cutoff = DateTime.UtcNow.AddMinutes(-10);
    foreach (string orphan in Directory.GetFiles(dir, prefix + "*.agdns.tmp")) {
     try {
      var attrs = File.GetAttributes(orphan);
      if ((attrs & FileAttributes.ReparsePoint) != 0) continue;
      if (File.GetLastWriteTimeUtc(orphan) < cutoff) File.Delete(orphan);
     } catch { }
    }
   } catch { }

   string tempPath = Path.Combine(dir, "." + Path.GetFileName(canonical) + "." + Guid.NewGuid().ToString("N") + ".agdns.tmp");
   try {
    using (var h = CreateFileW(tempPath, GENERIC_READ | GENERIC_WRITE, 0, IntPtr.Zero, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, IntPtr.Zero)) {
     if (h.IsInvalid) {
      int err = Marshal.GetLastWin32Error();
      if (err == ERROR_ACCESS_DENIED) throw new UnauthorizedAccessException("Cannot create staging file in " + dir);
      if (err == ERROR_DISK_FULL || err == ERROR_HANDLE_DISK_FULL) {
       throw new PatcherException(PatcherCodes.InsufficientSpace, L.T("Недостаточно места на диске для записи файла."), new Win32Exception(err));
      }
      throw new PatcherException(PatcherCodes.ReadFailed, $"Cannot create staging file {tempPath} (Win32={err})", new Win32Exception(err));
     }
     AssertHandleNotReparse(h, tempPath, expectDirectory: false);
     using var fs = new FileStream(h, FileAccess.ReadWrite, 65536, isAsync: false);
     try {
      fs.Write(data, 0, data.Length);
      fs.Flush(true);
     } catch (IOException ex) when ((ex.HResult & 0xffff) == ERROR_DISK_FULL || (ex.HResult & 0xffff) == ERROR_HANDLE_DISK_FULL) {
      throw new PatcherException(PatcherCodes.InsufficientSpace, L.T("Недостаточно места на диске для записи файла."), ex);
     }

     if (beforeReplaceTestHook != null && !beforeReplaceTestHook(tempPath)) {
      throw new PatcherException(PatcherCodes.PostWriteVerifyFailed, "Staged temp write aborted by validation hook.");
     }

     fs.Position = 0;
     string actualTempHash = Convert.ToHexString(SHA256.HashData(fs));
     if (!string.Equals(actualTempHash, expectedSha256, StringComparison.OrdinalIgnoreCase)) {
      throw new PatcherException(PatcherCodes.PostWriteVerifyFailed, "Staging temp file SHA-256 verification failed before replace.");
     }
    }

    bool wasReadOnly = false;
    string prevBackupPath = null;
    bool keepPrevBackup = false;
    bool replaceCompleted = false;
    string ReadPostReplaceSha(string path, out Exception lastError) {
     lastError = null;
     for (int rb = 0; rb < 4; rb++) {
      try {
#if TESTS
       Exception injected = readbackFaultTestHook?.Invoke(path, rb);
       if (injected != null) throw injected;
#endif
       string sha = ComputeSha256Safe(path);
       lastError = null;
       return sha;
      } catch (Exception rex) {
       lastError = rex;
       bool retryable = rex is IOException || rex is UnauthorizedAccessException;
       if (rex is PatcherException pe && pe.Code == PatcherCodes.SymlinkOrReparseRejected) {
        retryable = false;
       }
       if (rb < 3 && retryable) {
        int delayMs = rb switch { 0 => 100, 1 => 250, _ => 500 };
        System.Threading.Thread.Sleep(delayMs);
        continue;
       }
       break;
      }
     }
     return null;
    }
    try {
     for (int replaceAttempt = 0; ; replaceAttempt++) {
      try {
       beforeReplaceAttemptTestHook?.Invoke(replaceAttempt);
       bool existsNow = File.Exists(canonical);
       if (requireExistingDestination && !existsNow) {
        throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Целевой файл исчез перед заменой; повторное создание отменено."));
       }
       if (existsNow) {
        VerifyNoReparseInPath(canonical, allowMissingTail: false);
        if (!string.IsNullOrWhiteSpace(expectedDestinationSha256)) {
         string liveSha = ComputeSha256Safe(canonical);
         if (!string.Equals(liveSha, expectedDestinationSha256, StringComparison.OrdinalIgnoreCase)) {
          throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Целевой файл изменился перед заменой; запись отменена, обе версии сохранены."));
         }
        }
#if TESTS
        afterDestShaCheckBeforeReplaceTestHook?.Invoke(canonical);
#endif
        var attrs = File.GetAttributes(canonical);
        if ((attrs & FileAttributes.ReadOnly) != 0) {
         wasReadOnly = true;
         File.SetAttributes(canonical, attrs & ~FileAttributes.ReadOnly);
        }
        if (retainPreviousOnMismatch) {
         string candidatePrev = Path.Combine(dir, "." + Path.GetFileName(canonical) + "." + Guid.NewGuid().ToString("N") + ".agdns.prev");
         if (File.Exists(candidatePrev)) {
          throw new PatcherException(PatcherCodes.ReadFailed, "Displaced backup path collision: " + candidatePrev);
         }
         VerifyNoReparseInPath(candidatePrev, allowMissingTail: true);
         prevBackupPath = candidatePrev;
         keepPrevBackup = true;
        }
        File.Replace(tempPath, canonical, prevBackupPath, ignoreMetadataErrors: true);
        replaceCompleted = true;
        if (retainPreviousOnMismatch && prevBackupPath != null) {
         string readbackSha = ReadPostReplaceSha(canonical, out Exception lastRb);
         if (lastRb != null || !string.Equals(readbackSha, expectedSha256, StringComparison.OrdinalIgnoreCase)) {
          throw MarkPostReplace(new PatcherException(PatcherCodes.PostWriteVerifyFailed, "Post-replace readback mismatch; previous file preserved at " + prevBackupPath, lastRb));
         }
         string displacedSha = ReadPostReplaceSha(prevBackupPath, out Exception lastPrevRb);
         if (lastPrevRb != null) {
          throw MarkPostReplace(new PatcherException(PatcherCodes.PostWriteVerifyFailed, "Post-replace displaced backup readback failed; previous file preserved at " + prevBackupPath, lastPrevRb));
         }
         if (!string.IsNullOrWhiteSpace(expectedDestinationSha256) &&
             !string.Equals(displacedSha, expectedDestinationSha256, StringComparison.OrdinalIgnoreCase)) {
          throw MarkPostReplace(new PatcherException(PatcherCodes.TargetChangedSinceScan, "Displaced destination hash mismatch after replace; previous file preserved at " + prevBackupPath));
         }
         keepPrevBackup = false;
        }
       } else {
        VerifyNoReparseInPath(canonical, allowMissingTail: true);
        File.Move(tempPath, canonical, overwrite: true);
        replaceCompleted = true;
       }
       break;
      } catch (PatcherException ex) {
       if (replaceCompleted || (prevBackupPath != null && File.Exists(prevBackupPath))) {
        throw MarkPostReplace(ex);
       }
       throw;
      } catch (IOException ex) when ((ex.HResult & 0xffff) == ERROR_DISK_FULL || (ex.HResult & 0xffff) == ERROR_HANDLE_DISK_FULL) {
       if (replaceCompleted || (prevBackupPath != null && File.Exists(prevBackupPath))) {
        throw MarkPostReplace(new PatcherException(PatcherCodes.InsufficientSpace, L.T("Недостаточно места на диске для записи файла."), ex));
       }
       throw new PatcherException(PatcherCodes.InsufficientSpace, L.T("Недостаточно места на диске для записи файла."), ex);
      } catch (IOException ex) when ((ex.HResult & 0xffff) == ERROR_SHARING_VIOLATION || (ex.HResult & 0xffff) == ERROR_LOCK_VIOLATION || (ex.HResult & 0xffff) == 1175 || (ex.HResult & 0xffff) == 1176) {
       if (replaceCompleted || (prevBackupPath != null && File.Exists(prevBackupPath))) {
        throw MarkPostReplace(new PatcherException(PatcherCodes.PostWriteVerifyFailed, "Replace outcome uncertain; previous file preserved at " + prevBackupPath, ex));
       }
       if (replaceAttempt >= 2) {
        throw new PatcherException(PatcherCodes.TargetInUse, "Target file became locked before atomic replace: " + canonical, ex);
       }
       System.Threading.Thread.Sleep(40);
      } catch (Exception ex) when (replaceCompleted || (prevBackupPath != null && File.Exists(prevBackupPath))) {
       throw MarkPostReplace(new PatcherException(PatcherCodes.PostWriteVerifyFailed, "Replace outcome uncertain; previous file preserved at " + prevBackupPath, ex));
      }
     }
    } finally {
     if (wasReadOnly && File.Exists(canonical)) {
      try { File.SetAttributes(canonical, File.GetAttributes(canonical) | FileAttributes.ReadOnly); } catch { }
     }
     if (!keepPrevBackup && prevBackupPath != null && File.Exists(prevBackupPath)) {
      try {
       if ((File.GetAttributes(prevBackupPath) & FileAttributes.ReparsePoint) == 0) File.Delete(prevBackupPath);
      } catch { }
     }
    }
   } finally {
    try {
     if (File.Exists(tempPath) && (File.GetAttributes(tempPath) & FileAttributes.ReparsePoint) == 0) File.Delete(tempPath);
    } catch { }
   }
  }
 }

 public sealed class PatchJournalEntry {
  public PatchTargetId TargetId { get; set; }
  public string TargetPath { get; set; }
  public string Phase { get; set; }
  public string RuleId { get; set; }
  public string Version { get; set; }
  public string OrigHash { get; set; }
  public string PatchedHash { get; set; }
  public long OrigSize { get; set; }
  public long PatchedSize { get; set; }
  public string CreatedUtc { get; set; }
  public string UpdatedUtc { get; set; }
  public string LastErrorCode { get; set; }
  public string OrigSignatureState { get; set; }
  public string OrigSigner { get; set; }
 }

 public sealed class PatchJournalDocument {
  public int Schema { get; set; } = 1;
  public long Generation { get; set; }
  public string WriterVersion { get; set; } = AppInfo.Version;
  public List<PatchJournalEntry> Entries { get; set; } = new List<PatchJournalEntry>();
 }

 internal sealed record PatchJournalSnapshot(
  PatchJournalDocument Document,
  string FileSha256,
  long Generation
 );

 internal readonly record struct ResolvedPatcherPaths(
  bool IsFixtureMode,
  bool IsIsolatedMode,
  bool IncludeHostPaths,
  bool AllowElevation,
  string FixtureRoot,
  string VaultRoot,
  string PendingRoot,
  string ReceiptRoot,
  string CallerUserProfileOverride
 );

 // Centralized path validation and isolation boundary for fixture / non-host patcher runs (G01).
 internal static class PatcherIsolation {
#if TESTS
  internal static string[] ForbiddenRootsOverrideForTests;
#endif

  internal static string[] GetForbiddenHostRoots() {
#if TESTS
   if (ForbiddenRootsOverrideForTests != null) return ForbiddenRootsOverrideForTests;
#endif
   var roots = new List<string>();
   void AddIfSet(string p) {
    if (!string.IsNullOrWhiteSpace(p)) {
     try { roots.Add(Path.GetFullPath(p).TrimEnd('\\')); } catch { }
    }
   }
   string appData = "";
   string localApp = "";
   string safeLocal = "";
   string progData = "";
   string progFiles = "";
   string progFilesX86 = "";
   string userProfile = "";
   try { appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData); } catch { }
   try { localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData); } catch { }
   try { safeLocal = AppPaths.SafeLocalAppData(); } catch { }
   try { progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData); } catch { }
   try { progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles); } catch { }
   try { progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86); } catch { }
   try { userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile); } catch { }

   // Never allow isolated/fixture runs into Roaming AppData (Electron caches), ProgramData, or Program Files.
   AddIfSet(appData);
   AddIfSet(progData);
   AddIfSet(progFiles);
   AddIfSet(progFilesX86);
   // Block real AGDNS storage/vault/pending/beta-gate and standard user client roots while allowing %TEMP%.
   foreach (string la in new[] { localApp, safeLocal }.Distinct(StringComparer.OrdinalIgnoreCase)) {
    if (string.IsNullOrWhiteSpace(la)) continue;
    AddIfSet(Path.Combine(la, AppIdentity.StorageName));
    AddIfSet(Path.Combine(la, "Programs", "Antigravity"));
    AddIfSet(Path.Combine(la, "Programs", "Antigravity IDE"));
    AddIfSet(Path.Combine(la, "Programs", "agy"));
    AddIfSet(Path.Combine(la, "Antigravity"));
    AddIfSet(Path.Combine(la, "Antigravity IDE"));
    AddIfSet(Path.Combine(la, "agy"));
    AddIfSet(Path.Combine(la, "Microsoft", "WinGet", "Packages"));
   }
   if (!string.IsNullOrWhiteSpace(userProfile)) {
    AddIfSet(Path.Combine(userProfile, ".gemini"));
    AddIfSet(Path.Combine(userProfile, ".antigravity"));
    AddIfSet(Path.Combine(userProfile, ".local"));
    AddIfSet(Path.Combine(userProfile, "scoop"));
   }
   return roots.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
  }

  internal static bool IsUncOrRelative(string raw) {
   if (string.IsNullOrWhiteSpace(raw)) return true;
   string clean = raw.Trim().Trim('"', '\'');
   return string.IsNullOrWhiteSpace(clean) ||
          !Path.IsPathFullyQualified(clean) ||
          clean.StartsWith(@"\\", StringComparison.Ordinal) ||
          clean.StartsWith("//", StringComparison.Ordinal);
  }

  internal static bool IsPathWithin(string root, string candidate) {
   if (string.IsNullOrWhiteSpace(root) || string.IsNullOrWhiteSpace(candidate)) return false;
   try {
    string r = Path.GetFullPath(root).TrimEnd('\\', '/');
    string c = Path.GetFullPath(candidate).TrimEnd('\\', '/');
    if (string.IsNullOrEmpty(r) || string.IsNullOrEmpty(c)) return false;
    if (string.Equals(c, r, StringComparison.OrdinalIgnoreCase)) return true;
    return c.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase);
   } catch {
    return false;
   }
  }

  internal static bool ConflictsWithForbiddenHostRoot(string fullPath) {
   foreach (string forbidden in GetForbiddenHostRoots()) {
    if (string.IsNullOrWhiteSpace(forbidden)) continue;
    if (IsPathWithin(forbidden, fullPath) || IsPathWithin(fullPath, forbidden)) return true;
   }
   return false;
  }

  static string NormalizeValidatedIsolatedPath(string raw, string label, bool allowMissingTail, string requiredRoot = null) {
   if (IsUncOrRelative(raw)) {
    throw new PatcherException(PatcherCodes.InvalidRule, label + " must be a local absolute path.");
   }
   string full;
   try {
    full = Path.GetFullPath(raw.Trim().Trim('"', '\''));
   } catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException) {
    throw new PatcherException(PatcherCodes.InvalidRule, label + " is not a valid local path.", ex);
   }
   if (ConflictsWithForbiddenHostRoot(full)) {
    throw new PatcherException(PatcherCodes.InvalidRule, label + " cannot target host AppData, ProgramData, or user client directories in isolated/fixture mode.");
   }
   if (!string.IsNullOrWhiteSpace(requiredRoot) && !IsPathWithin(requiredRoot, full)) {
    throw new PatcherException(PatcherCodes.InvalidRule, label + " must stay inside FixtureRoot in fixture mode.");
   }
   PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: allowMissingTail);
   return full;
  }

  internal static string ValidateIsolatedRoot(string raw, string label, bool allowMissingTail) =>
   NormalizeValidatedIsolatedPath(raw, label, allowMissingTail);

  internal static string ValidateTargetOverride(in ResolvedPatcherPaths paths, string rawOverride) {
   if (string.IsNullOrWhiteSpace(rawOverride)) return null;
   if (!paths.IsIsolatedMode) return rawOverride;
   return NormalizeValidatedIsolatedPath(
    rawOverride,
    "TargetPathOverride",
    allowMissingTail: true,
    requiredRoot: paths.IsFixtureMode ? paths.FixtureRoot : null);
  }

  // Re-verifies a resolved target path AFTER launcher/directory/discovery resolution and BEFORE version read, scan, storage choice, or write.
  internal static string ValidateResolvedTarget(in ResolvedPatcherPaths paths, string resolvedPath, bool allowMissingTail = false) {
   if (string.IsNullOrWhiteSpace(resolvedPath)) {
    throw new PatcherException(PatcherCodes.InvalidRule, "Resolved target path is empty.");
   }
   if (!paths.IsIsolatedMode) {
    string hostFull;
    try {
     hostFull = Path.GetFullPath(resolvedPath.Trim().Trim('"', '\''));
    } catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException) {
     throw new PatcherException(PatcherCodes.InvalidRule, "Resolved target path is invalid.", ex);
    }
    PatcherNativeIo.VerifyNoReparseInPath(hostFull, allowMissingTail: allowMissingTail);
    return hostFull;
   }
   return NormalizeValidatedIsolatedPath(
    resolvedPath,
    "Resolved target",
    allowMissingTail: allowMissingTail,
    requiredRoot: paths.IsFixtureMode ? paths.FixtureRoot : null);
  }

  internal static ResolvedPatcherPaths Resolve(
   string fixtureRoot,
   string vaultRoot,
   string pendingRoot,
   string receiptRoot,
   bool includeHostPaths,
   bool allowElevation,
   string targetPathForVault,
   string callerUserProfileOverride,
   bool allowMissingVaultForReadOnly = false
  ) {
   bool isFixture = !string.IsNullOrWhiteSpace(fixtureRoot);
   bool isIsolated = isFixture || !includeHostPaths;
   if (!isIsolated) {
    string effVault = PatchJournal.ResolveEffectiveVaultRoot(vaultRoot, targetPathForVault, callerUserProfileOverride);
    string effPending = string.IsNullOrWhiteSpace(pendingRoot) ? PatcherPendingLatch.DefaultPendingRoot : Path.GetFullPath(pendingRoot);
    string effReceipt = string.IsNullOrWhiteSpace(receiptRoot) ? Path.Combine(effVault, "receipts") : Path.GetFullPath(receiptRoot);
    return new ResolvedPatcherPaths(false, false, true, allowElevation, null, effVault, effPending, effReceipt, callerUserProfileOverride);
   }

   string effFixture = isFixture ? ValidateIsolatedRoot(fixtureRoot, "FixtureRoot", allowMissingTail: true) : null;
   string effIsoVault = null;
   if (!string.IsNullOrWhiteSpace(vaultRoot)) {
    effIsoVault = ValidateIsolatedRoot(vaultRoot, "VaultRoot", allowMissingTail: true);
   } else if (effFixture != null) {
    effIsoVault = Path.Combine(effFixture, ".agdns-test", "vault");
   } else if (!allowMissingVaultForReadOnly) {
    throw new PatcherException(PatcherCodes.InvalidRule, "VaultRoot is required when IncludeHostPaths is false without FixtureRoot.");
   }

   string effIsoPending = !string.IsNullOrWhiteSpace(pendingRoot)
    ? ValidateIsolatedRoot(pendingRoot, "PendingRoot", allowMissingTail: true)
    : (effIsoVault != null ? Path.Combine(effIsoVault, "pending") : null);
   string effIsoReceipt = !string.IsNullOrWhiteSpace(receiptRoot)
    ? ValidateIsolatedRoot(receiptRoot, "ReceiptRoot", allowMissingTail: true)
    : (effIsoVault != null ? Path.Combine(effIsoVault, "receipts") : null);

   if (effIsoVault != null) PatcherNativeIo.VerifyNoReparseInPath(effIsoVault, allowMissingTail: true);
   if (effIsoPending != null) PatcherNativeIo.VerifyNoReparseInPath(effIsoPending, allowMissingTail: true);
   if (effIsoReceipt != null) PatcherNativeIo.VerifyNoReparseInPath(effIsoReceipt, allowMissingTail: true);
   return new ResolvedPatcherPaths(isFixture, true, false, false, effFixture, effIsoVault, effIsoPending, effIsoReceipt, null);
  }

  internal static bool ContainsReparseDescendant(string directory) {
   try {
    foreach (var info in new DirectoryInfo(directory).EnumerateFileSystemInfos("*", SearchOption.AllDirectories)) {
     if ((info.Attributes & FileAttributes.ReparsePoint) != 0) return true;
    }
   } catch {
    return true;
   }
   return false;
  }
 }

 internal enum PatchRestoreEligibility {
  NoBackup,
  MissingOrUnreadable,
  AlreadyOriginal,
  RestorePatched,
  RestoreProvenPartial,
  StaleExternalChange
 }

 // Shared restore authorization predicate used by Scanner, Executor, GUI, and CLI (G02).
 internal static class PatcherRestorePolicy {
  internal static string NormalizeVersion(string version) =>
   string.IsNullOrWhiteSpace(version) ? "" : version.Trim();

  // A journal entry is bound to the exact build version it was recorded for. A non-empty live
  // version that differs from a non-empty recorded version means the file belongs to a new build,
  // even if its bytes still equal PatchedHash or look like a proven partial write.
  public static bool IsVersionMismatch(PatchJournalEntry entry, string currentVersion) {
   if (entry == null) return false;
   string recorded = NormalizeVersion(entry.Version);
   string live = NormalizeVersion(currentVersion);
   if (recorded.Length == 0 || live.Length == 0) return false;
   if (PatchRuleCatalog.TryParseNormalizedVersion(recorded, out var recVer) &&
       PatchRuleCatalog.TryParseNormalizedVersion(live, out var liveVer)) {
    return recVer != liveVer;
   }
   return !string.Equals(recorded, live, StringComparison.Ordinal);
  }

  public static PatchRestoreEligibility Evaluate(
   PatchJournalEntry entry,
   string canonicalTargetPath,
   string currentSha,
   bool hasVerifiedBackup,
   byte[] origBytes = null,
   byte[] currentBytes = null,
   PatchRule recordedRule = null,
   string currentVersion = null
  ) {
   if (entry == null || string.IsNullOrWhiteSpace(entry.OrigHash) || string.IsNullOrWhiteSpace(entry.TargetPath)) {
    return PatchRestoreEligibility.NoBackup;
   }
   string entryPath;
   try { entryPath = Path.GetFullPath(entry.TargetPath); } catch { return PatchRestoreEligibility.StaleExternalChange; }
   if (!string.Equals(entryPath, Path.GetFullPath(canonicalTargetPath), StringComparison.OrdinalIgnoreCase)) {
    return PatchRestoreEligibility.StaleExternalChange;
   }
   bool isRestorablePhase = entry.Phase == "Patched" || entry.Phase == "Applying" || entry.Phase == "Restoring" || entry.Phase == "Failed";
   bool isIdempotentRestored = entry.Phase == "Restored" &&
    !string.IsNullOrWhiteSpace(currentSha) &&
    string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase);
   if (!isRestorablePhase && !isIdempotentRestored) {
    return PatchRestoreEligibility.NoBackup;
   }
   if (string.IsNullOrWhiteSpace(currentSha)) {
    return PatchRestoreEligibility.MissingOrUnreadable;
   }
   if (!hasVerifiedBackup) {
    return PatchRestoreEligibility.NoBackup;
   }
   if (string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase)) {
    return PatchRestoreEligibility.AlreadyOriginal;
   }
   bool versionMismatch = IsVersionMismatch(entry, currentVersion);
   if (!versionMismatch && !string.IsNullOrWhiteSpace(entry.PatchedHash) &&
       string.Equals(currentSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase)) {
    return PatchRestoreEligibility.RestorePatched;
   }
   if (!versionMismatch &&
       (entry.Phase == "Applying" || entry.Phase == "Restoring" || entry.Phase == "Failed") &&
       IsProvenPartialWrite(recordedRule, origBytes, currentBytes)) {
    return PatchRestoreEligibility.RestoreProvenPartial;
   }
   return PatchRestoreEligibility.StaleExternalChange;
  }

  // Strictly proves that EVERY byte differing from origBytes belongs solely to a subset of exact
  // replacement edits generated by recordedRule on origBytes. Zero foreign bytes are permitted.
  public static bool IsProvenPartialWrite(PatchRule rule, byte[] origBytes, byte[] currentBytes) {
   if (rule == null || rule.Kind != PatchKind.BinaryFixedLength ||
       origBytes == null || currentBytes == null ||
       origBytes.Length == 0 || origBytes.Length != currentBytes.Length) {
    return false;
   }
   var eval = PatchRuleEvaluator.EvaluateBytesOnly(rule, origBytes, computePredictedBytes: false);
   if (!eval.Compatible || eval.Edits.IsDefaultOrEmpty || eval.Edits.Length < 2) {
    return false;
   }
   var edits = eval.Edits.OrderBy(e => e.Offset).ToArray();
   int pos = 0;
   int patchedCount = 0;
   int unpatchedCount = 0;
   foreach (var edit in edits) {
    int len = edit.ReplacementBytes?.Length ?? 0;
    if (len <= 0 || edit.OriginalBytes == null || edit.OriginalBytes.Length != len || edit.Offset < pos || edit.Offset + len > origBytes.Length) {
     return false;
    }
    for (int i = pos; i < edit.Offset; i++) {
     if (currentBytes[i] != origBytes[i]) return false;
    }
    bool matchesOrig = true;
    bool matchesRepl = true;
    for (int j = 0; j < len; j++) {
     byte cur = currentBytes[edit.Offset + j];
     if (cur != edit.OriginalBytes[j]) matchesOrig = false;
     if (cur != edit.ReplacementBytes[j]) matchesRepl = false;
    }
    if (matchesRepl) patchedCount++;
    else if (matchesOrig) unpatchedCount++;
    else return false;
    pos = edit.Offset + len;
   }
   for (int i = pos; i < origBytes.Length; i++) {
    if (currentBytes[i] != origBytes[i]) return false;
   }
   return patchedCount > 0 && unpatchedCount > 0;
  }
 }

 public sealed class PatchJournal {
  const string SystemSid = "S-1-5-18";
  const string AdminsSid = "S-1-5-32-544";
  static readonly Regex Sha256Regex = new Regex("^[A-F0-9]{64}$", RegexOptions.Compiled);

  public static string DefaultVaultRoot => Path.Combine(
   Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
   AppIdentity.StorageName,
   "patcher"
  );

  public static string UserVaultRoot => Path.Combine(
   AppPaths.SafeLocalAppData(),
   AppIdentity.StorageName,
   "patcher"
  );

  internal static bool CanWriteVaultWithoutElevation(string vaultRoot) {
   try {
    string root = Path.GetFullPath(string.IsNullOrWhiteSpace(vaultRoot) ? DefaultVaultRoot : vaultRoot);
    PatcherNativeIo.VerifyNoReparseInPath(root, allowMissingTail: true);
    bool isUserVault = string.Equals(root, Path.GetFullPath(UserVaultRoot), StringComparison.OrdinalIgnoreCase);
    // Never walk up to %ProgramData%: creating %ProgramData%\AntigravityDnsUnlocker non-elevated
    // makes it user-owned and breaks ScriptStore/Engine SYSTEM+Administrators ownership checks.
    if (!Directory.Exists(root)) {
     if (!isUserVault) return false;
     string userBase = Path.GetDirectoryName(root);
     if (string.IsNullOrWhiteSpace(userBase)) return false;
     PatcherNativeIo.VerifyNoReparseInPath(userBase, allowMissingTail: true);
     string probeDir = Directory.Exists(userBase) ? userBase : Path.GetDirectoryName(userBase);
     if (string.IsNullOrWhiteSpace(probeDir) || !Directory.Exists(probeDir)) return false;
     string userProbe = Path.Combine(probeDir, ".agdns-vault-probe-" + Guid.NewGuid().ToString("N"));
     using (new FileStream(userProbe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
     return true;
    }
    string probe = Path.Combine(root, ".agdns-vault-probe-" + Guid.NewGuid().ToString("N"));
    using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
    return true;
   } catch {
    return false;
   }
  }

  internal static string ResolveCallerUserVaultRoot(string callerUserProfileOverride, string fallbackUserVaultRoot) {
   if (PatchScanner.TryValidateCallerUserProfile(callerUserProfileOverride, out string validCaller)) {
    try {
     string candidate = Path.Combine(validCaller, "AppData", "Local", AppIdentity.StorageName, "patcher");
     if (Directory.Exists(candidate)) {
      PatcherNativeIo.VerifyNoReparseInPath(candidate, allowMissingTail: false);
      return candidate;
     }
    } catch { }
   }
   return fallbackUserVaultRoot;
  }

  internal static string ResolveEffectiveVaultRoot(string explicitVaultRoot, string targetPath, string callerUserProfileOverride = null) {
   bool userWritableTarget = !string.IsNullOrWhiteSpace(targetPath) &&
    (Program.IsAdmin() ? PatcherNativeIo.IsWritableByNonAdmin(targetPath) : PatcherNativeIo.CurrentUserCanWritePath(targetPath));
   string effectiveUserVault = Program.IsAdmin()
    ? ResolveCallerUserVaultRoot(callerUserProfileOverride, UserVaultRoot)
    : UserVaultRoot;
   return ResolveEffectiveVaultRootForRoots(explicitVaultRoot, targetPath, DefaultVaultRoot, effectiveUserVault, Program.IsAdmin(), userWritableTarget);
  }

  internal static string ResolveEffectiveVaultRootForRoots(
   string explicitVaultRoot,
   string targetPath,
   string defaultVaultRoot,
   string userVaultRoot,
   bool isAdmin,
   bool userWritableTarget
  ) {
   if (!string.IsNullOrWhiteSpace(explicitVaultRoot)) return Path.GetFullPath(explicitVaultRoot);

   if (isAdmin) {
    if (userWritableTarget && !string.IsNullOrWhiteSpace(targetPath) && Directory.Exists(userVaultRoot)) {
     try {
      var defaultEntry = Directory.Exists(defaultVaultRoot)
       ? new PatchJournal(defaultVaultRoot, enforceProtectedAcl: false).FindEntryReadOnly(targetPath)
       : null;
      bool activeInDefault = defaultEntry != null && !string.Equals(defaultEntry.Phase, "Restored", StringComparison.OrdinalIgnoreCase);
      var userEntry = new PatchJournal(userVaultRoot, enforceProtectedAcl: false).FindEntryReadOnly(targetPath);
      bool activeInUser = userEntry != null && !string.Equals(userEntry.Phase, "Restored", StringComparison.OrdinalIgnoreCase);
      if (activeInUser && !activeInDefault) return userVaultRoot;
      if (userEntry != null && defaultEntry == null) return userVaultRoot;
     } catch { }
    }
    return defaultVaultRoot;
   }

   if (userWritableTarget) {
    try {
     if (Directory.Exists(defaultVaultRoot)) {
      var defaultEntry = new PatchJournal(defaultVaultRoot, enforceProtectedAcl: false).FindEntryReadOnly(targetPath);
      if (defaultEntry != null && !string.Equals(defaultEntry.Phase, "Restored", StringComparison.OrdinalIgnoreCase)) {
       return defaultVaultRoot;
      }
     }
    } catch { }
    if (CanWriteVaultWithoutElevation(defaultVaultRoot)) return defaultVaultRoot;
    return userVaultRoot;
   }

   return defaultVaultRoot;
  }

  public string VaultRoot { get; }
  public string BackupsDirectory => Path.Combine(VaultRoot, "backups");
  public string ReceiptsDirectory => Path.Combine(VaultRoot, "receipts");
  public string JournalPath => Path.Combine(VaultRoot, "patcher-journal.json");
  public string LockPath => Path.Combine(VaultRoot, "patcher.lock");
  public bool EnforceProtectedAcl { get; }

  public PatchJournal(string vaultRoot = null, bool? enforceProtectedAcl = null) {
   VaultRoot = Path.GetFullPath(string.IsNullOrWhiteSpace(vaultRoot) ? DefaultVaultRoot : vaultRoot);
   bool isDefaultMachineRoot = string.Equals(VaultRoot, Path.GetFullPath(DefaultVaultRoot), StringComparison.OrdinalIgnoreCase);
   EnforceProtectedAcl = enforceProtectedAcl ?? (isDefaultMachineRoot && Program.IsAdmin());
  }

  public void EnsureInitialized() {
   if (EnforceProtectedAcl) {
    string parent = Path.GetDirectoryName(VaultRoot);
    if (!string.IsNullOrEmpty(parent)) EnsureProtectedDirectory(parent);
    EnsureProtectedDirectory(VaultRoot);
    EnsureProtectedDirectory(BackupsDirectory);
    EnsureProtectedDirectory(ReceiptsDirectory);
   } else {
    PatcherNativeIo.VerifyNoReparseInPath(VaultRoot, allowMissingTail: true);
    Directory.CreateDirectory(VaultRoot);
    PatcherNativeIo.VerifyNoReparseInPath(VaultRoot, allowMissingTail: false);
    PatcherNativeIo.VerifyNoReparseInPath(BackupsDirectory, allowMissingTail: true);
    Directory.CreateDirectory(BackupsDirectory);
    PatcherNativeIo.VerifyNoReparseInPath(BackupsDirectory, allowMissingTail: false);
    PatcherNativeIo.VerifyNoReparseInPath(ReceiptsDirectory, allowMissingTail: true);
    Directory.CreateDirectory(ReceiptsDirectory);
    PatcherNativeIo.VerifyNoReparseInPath(ReceiptsDirectory, allowMissingTail: false);
   }
  }

  internal static void EnsureProtectedDirectory(string path) {
   PatcherNativeIo.VerifyNoReparseInPath(path, allowMissingTail: true);
   try {
    ScriptStore.EnsureProtectedDirectory(path);
   } catch (IOException ex) when (ex.Message.StartsWith("BIN_DIR_REPARSE_POINT", StringComparison.Ordinal)) {
    throw new PatcherException(PatcherCodes.SymlinkOrReparseRejected, ex.Message, ex);
   } catch (IOException ex) when (ex.Message.StartsWith("BIN_DIR_UNTRUSTED", StringComparison.Ordinal)) {
    throw new PatcherException(PatcherCodes.VaultUntrustedAcl, ex.Message, ex);
   }
   VerifyVaultDirectoryTrust(path);
  }

  internal static void VerifyVaultDirectoryTrust(string path) {
   PatcherNativeIo.VerifyNoReparseInPath(path, allowMissingTail: false);
   var di = new DirectoryInfo(path);
   var acl = di.GetAccessControl();
   var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
   if (owner == null || (owner.Value != SystemSid && owner.Value != AdminsSid)) {
    throw new PatcherException(PatcherCodes.VaultUntrustedAcl, "Vault directory owner is not SYSTEM or Administrators: " + path);
   }
   const FileSystemRights writeRights = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete |
                                        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
                                        FileSystemRights.TakeOwnership;
   foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
    string sid = rule.IdentityReference.Value;
    if (rule.AccessControlType == AccessControlType.Allow &&
        ((rule.FileSystemRights & writeRights) != 0 || ((uint)rule.FileSystemRights & 0x50000000u) != 0) &&
        sid != SystemSid && sid != AdminsSid) {
     throw new PatcherException(PatcherCodes.VaultUntrustedAcl, "Vault directory grants write permissions to non-admin SID: " + sid);
    }
   }
  }

  public IDisposable AcquireLock(TimeSpan? timeout = null) {
   EnsureInitialized();
   var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.Zero);
   while (true) {
    try {
     return PatcherNativeIo.OpenExclusiveLockSafe(LockPath);
    } catch (IOException ex) when ((ex.HResult & 0xffff) == 32 || (ex.HResult & 0xffff) == 33) {
     if (DateTime.UtcNow >= deadline) {
      throw new PatcherException(PatcherCodes.PatcherLockContention, "Another patcher operation holds patcher.lock.", ex);
     }
     System.Threading.Thread.Sleep(25);
    }
   }
  }

  // Read-only view: never creates %ProgramData% folders or mutates state when vault doesn't exist yet.
  internal PatchJournalSnapshot ReadSnapshotReadOnly() {
   if (!Directory.Exists(VaultRoot)) {
    return new PatchJournalSnapshot(new PatchJournalDocument(), "", 0);
   }
   PatcherNativeIo.VerifyNoReparseInPath(VaultRoot, allowMissingTail: false);
   if (EnforceProtectedAcl) VerifyVaultDirectoryTrust(VaultRoot);
   if (!File.Exists(JournalPath)) {
    return new PatchJournalSnapshot(new PatchJournalDocument(), "", 0);
   }
   byte[] bytes = PatcherNativeIo.ReadAllBytesSafe(JournalPath, out string sha, maxBytes: 16L * 1024 * 1024);
   PatchJournalDocument doc;
   try {
    string text = new UTF8Encoding(false, true).GetString(bytes);
    doc = JsonSerializer.Deserialize<PatchJournalDocument>(text, PatcherJson.Options);
   } catch (OutOfMemoryException ex) {
    throw new PatcherException(PatcherCodes.ReadFailed, "Not enough memory to parse patcher journal.", ex);
   } catch (Exception ex) when (ex is JsonException || ex is DecoderFallbackException || ex is ArgumentException) {
    throw new PatcherException(PatcherCodes.VaultCasMismatch, "Patcher journal JSON is corrupted or unreadable.", ex);
   }
   if (doc == null || doc.Schema != 1 || doc.Entries == null || doc.Entries.Any(e => e == null)) {
    throw new PatcherException(PatcherCodes.VaultCasMismatch, "Patcher journal format or schema is invalid.");
   }
   return new PatchJournalSnapshot(doc, sha, doc.Generation);
  }

  public PatchJournalDocument ReadReadOnly() => ReadSnapshotReadOnly().Document;

  public PatchJournalEntry FindEntryReadOnly(string targetPath) {
   if (string.IsNullOrWhiteSpace(targetPath)) return null;
   string full = Path.GetFullPath(targetPath);
   var doc = ReadSnapshotReadOnly().Document;
   return doc.Entries.FirstOrDefault(e => string.Equals(e.TargetPath, full, StringComparison.OrdinalIgnoreCase));
  }

  public PatchBackupState ClassifyBackupForEntry(PatchJournalEntry entry) {
   if (entry == null || string.IsNullOrWhiteSpace(entry.OrigHash)) return PatchBackupState.NotNeeded;
   string upper = entry.OrigHash.ToUpperInvariant();
   if (!Sha256Regex.IsMatch(upper)) return PatchBackupState.Corrupted;
   string path = BackupPathFor(upper);
   if (!File.Exists(path)) {
    return string.Equals(entry.Phase, "Restored", StringComparison.OrdinalIgnoreCase)
     ? PatchBackupState.NotNeeded
     : PatchBackupState.Missing;
   }
   return HasVerifiedBackup(upper) ? PatchBackupState.Valid : PatchBackupState.Corrupted;
  }

  public bool HasVerifiedBackup(string origHash) {
   if (string.IsNullOrWhiteSpace(origHash) || !Sha256Regex.IsMatch(origHash.ToUpperInvariant())) return false;
   string path = BackupPathFor(origHash.ToUpperInvariant());
   if (!File.Exists(path)) return false;
   try {
    string actualSha = PatcherNativeIo.ComputeSha256Safe(path);
    return string.Equals(actualSha, origHash, StringComparison.OrdinalIgnoreCase);
   } catch {
    return false;
   }
  }

  public string BackupPathFor(string origHash) {
   string upper = (origHash ?? "").Trim().ToUpperInvariant();
   if (!Sha256Regex.IsMatch(upper)) throw new ArgumentException("Invalid SHA-256 hash: " + origHash, nameof(origHash));
   return Path.Combine(BackupsDirectory, upper + ".bin");
  }

  public void StoreBackup(byte[] origBytes, string origHash) {
   EnsureInitialized();
   string upper = (origHash ?? "").Trim().ToUpperInvariant();
   if (!Sha256Regex.IsMatch(upper)) throw new ArgumentException("Invalid SHA-256 hash.", nameof(origHash));
   string actualHash = PatcherNativeIo.Sha256Hex(origBytes);
   if (!string.Equals(actualHash, upper, StringComparison.OrdinalIgnoreCase)) {
    throw new PatcherException(PatcherCodes.VaultCasMismatch, "Backup payload SHA-256 does not match expected origHash.");
   }

   string dest = BackupPathFor(upper);
   if (File.Exists(dest)) {
    string existingSha = PatcherNativeIo.ComputeSha256Safe(dest);
    if (!string.Equals(existingSha, upper, StringComparison.OrdinalIgnoreCase)) {
     throw new PatcherException(PatcherCodes.VaultCasMismatch, "Existing vault backup failed SHA-256 integrity verification: " + dest);
    }
    return;
   }
   PatcherNativeIo.AtomicWriteNewOrReplace(dest, origBytes, upper);
  }

  public byte[] ReadVerifiedBackup(string origHash) {
   string upper = (origHash ?? "").Trim().ToUpperInvariant();
   if (!Sha256Regex.IsMatch(upper)) {
    throw new PatcherException(PatcherCodes.NoBackupAvailable, "Backup hash is missing or malformed.");
   }
   string path = BackupPathFor(upper);
   if (!File.Exists(path)) {
    throw new PatcherException(PatcherCodes.NoBackupAvailable, "Vault backup file not found for hash " + upper);
   }
   byte[] bytes = PatcherNativeIo.ReadAllBytesSafe(path, out string actualSha);
   if (!string.Equals(actualSha, upper, StringComparison.OrdinalIgnoreCase)) {
    throw new PatcherException(PatcherCodes.VaultCasMismatch, $"Vault backup hash mismatch: expected {upper}, actual {actualSha}.");
   }
   return bytes;
  }

  internal PatchJournalSnapshot CommitCas(PatchJournalSnapshot expected, Action<PatchJournalDocument> mutate) {
   EnsureInitialized();
   var current = ReadSnapshotReadOnly();
   if (!string.Equals(current.FileSha256, expected.FileSha256, StringComparison.OrdinalIgnoreCase) ||
       current.Generation != expected.Generation) {
    throw new PatcherException(
     PatcherCodes.VaultCasMismatch,
     $"Journal CAS mismatch: expected gen={expected.Generation} ({expected.FileSha256}), actual gen={current.Generation} ({current.FileSha256})."
    );
   }

   var nextDoc = new PatchJournalDocument {
    Schema = 1,
    Generation = current.Generation + 1,
    WriterVersion = AppInfo.Version,
    Entries = current.Document.Entries.Select(CloneEntry).ToList()
   };
   mutate(nextDoc);

   string json = JsonSerializer.Serialize(nextDoc, PatcherJson.Options);
   byte[] bytes = new UTF8Encoding(false).GetBytes(json);
   string nextSha = PatcherNativeIo.Sha256Hex(bytes);
   PatcherNativeIo.AtomicWriteNewOrReplace(JournalPath, bytes, nextSha);
   return new PatchJournalSnapshot(nextDoc, nextSha, nextDoc.Generation);
  }

  internal static PatchJournalEntry CloneEntry(PatchJournalEntry e) => new PatchJournalEntry {
   TargetId = e.TargetId,
   TargetPath = e.TargetPath,
   Phase = e.Phase,
   RuleId = e.RuleId,
   Version = e.Version,
   OrigHash = e.OrigHash,
   PatchedHash = e.PatchedHash,
   OrigSize = e.OrigSize,
   PatchedSize = e.PatchedSize,
   CreatedUtc = e.CreatedUtc,
   UpdatedUtc = e.UpdatedUtc,
   LastErrorCode = e.LastErrorCode,
   OrigSignatureState = e.OrigSignatureState,
   OrigSigner = e.OrigSigner
  };

  internal static void UpsertEntry(PatchJournalDocument doc, PatchJournalEntry entry) {
   string canonical = Path.GetFullPath(entry.TargetPath);
   entry.TargetPath = canonical;
   int idx = doc.Entries.FindIndex(x => string.Equals(x.TargetPath, canonical, StringComparison.OrdinalIgnoreCase));
   if (idx >= 0) doc.Entries[idx] = entry;
   else doc.Entries.Add(entry);
  }
 }

 // Separate UAC elevation latch completely independent from DNS PendingElevation/operation.lock.
 public static class PatcherPendingLatch {
  public enum LatchState { None, Busy, Unresolved }

  static readonly Regex MarkerName = new Regex(@"^patcher-pending-([a-f0-9]{32})\.json$", RegexOptions.CultureInvariant);
  static readonly Regex IdRegex = new Regex("^[a-f0-9]{32}$", RegexOptions.Compiled);
  const int MaxMarkerBytes = 64 * 1024;
  const int MaxReceiptBytes = 1024 * 1024;
  internal static readonly TimeSpan StartGrace = TimeSpan.FromSeconds(30);

  static string ReadBoundedUtf8Safe(string path, int maxBytes, FileShare share) {
   PatcherNativeIo.VerifyNoReparseInPath(path, allowMissingTail: false);
   using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, share);
   PatcherNativeIo.AssertHandleNotReparse(fs.SafeFileHandle, path, expectDirectory: false);
   if (fs.Length < 0 || fs.Length > maxBytes) {
    throw new PatcherException(PatcherCodes.ReadFailed, "Patcher metadata file exceeds size limit: " + path);
   }
   byte[] buf;
   try {
    buf = new byte[(int)fs.Length];
   } catch (OutOfMemoryException ex) {
    throw new PatcherException(PatcherCodes.ReadFailed, "Not enough memory to read patcher metadata file: " + path, ex);
   }
   int off = 0;
   while (off < buf.Length) {
    int n = fs.Read(buf, off, buf.Length - off);
    if (n <= 0) break;
    off += n;
   }
   int start = off >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF ? 3 : 0;
   return new UTF8Encoding(false, true).GetString(buf, start, off - start);
  }

  public static string DefaultPendingRoot => Path.Combine(
   AppPaths.SafeLocalAppData(),
   AppIdentity.StorageName,
   "patcher-pending"
  );

  public static string DefaultReceiptRoot => Path.Combine(
   PatchJournal.DefaultVaultRoot,
   "receipts"
  );

  static bool ValidAction(string action) => action == "patcher-apply" || action == "patcher-restore";

  public static string MarkerPath(string pendingRoot, string id) {
   string root = string.IsNullOrWhiteSpace(pendingRoot) ? DefaultPendingRoot : Path.GetFullPath(pendingRoot);
   return Path.Combine(root, "patcher-pending-" + id + ".json");
  }

  public static string ReceiptPath(string receiptRoot, string id) {
   string root = string.IsNullOrWhiteSpace(receiptRoot) ? DefaultReceiptRoot : Path.GetFullPath(receiptRoot);
   return Path.Combine(root, "patcher-receipt-" + id + ".json");
  }

  public static void Mark(string id, string action, DateTimeOffset notAfter, string pendingRoot = null, PatchTargetId? targetId = null) {
   if (!IdRegex.IsMatch(id ?? "") || !ValidAction(action)) {
    throw new ArgumentException("Invalid patcher pending operation identity or action.");
   }
   string root = string.IsNullOrWhiteSpace(pendingRoot) ? DefaultPendingRoot : Path.GetFullPath(pendingRoot);
   PatcherNativeIo.VerifyNoReparseInPath(root, allowMissingTail: true);
   Directory.CreateDirectory(root);
   string marker = MarkerPath(root, id);
   PatcherNativeIo.VerifyNoReparseInPath(marker, allowMissingTail: true);
   string text = JsonSerializer.Serialize(new {
    OperationId = id,
    Action = action,
    TargetId = targetId?.ToString(),
    StartedUtc = DateTimeOffset.UtcNow,
    BootId = BootIdentity.CurrentBootId(),
    BootUtc = BootIdentity.CurrentBootUtc(),
    NotAfterUtc = notAfter
   });
   using var fs = new FileStream(marker, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, 4096, FileOptions.WriteThrough);
   DurableOperationIO.WriteChecked(fs, text, () => fs.Flush(true));
  }

  // Clears ONLY completed/terminal or previous-boot markers for targetId — never removes another active/unresolved operation's marker (G03).
  public static void ClearForTarget(PatchTargetId targetId, string pendingRoot = null, string receiptRoot = null, string omitId = null) {
   string pRoot = string.IsNullOrWhiteSpace(pendingRoot) ? DefaultPendingRoot : Path.GetFullPath(pendingRoot);
   string rRoot = string.IsNullOrWhiteSpace(receiptRoot) ? DefaultReceiptRoot : Path.GetFullPath(receiptRoot);
   if (!Directory.Exists(pRoot)) return;
   var at = DateTimeOffset.UtcNow;
   try {
    PatcherNativeIo.VerifyNoReparseInPath(pRoot, allowMissingTail: false);
    PatcherNativeIo.VerifyNoReparseInPath(rRoot, allowMissingTail: true);
    foreach (string marker in Directory.GetFiles(pRoot, "patcher-pending-*.json")) {
     var m = MarkerName.Match(Path.GetFileName(marker));
     if (!m.Success) continue;
     string id = m.Groups[1].Value;
     if (!string.IsNullOrEmpty(omitId) && string.Equals(id, omitId, StringComparison.Ordinal)) continue;
     try {
      using var doc = JsonDocument.Parse(ReadBoundedUtf8Safe(marker, MaxMarkerBytes, FileShare.Read));
      var root = doc.RootElement;
      if (!root.TryGetProperty("TargetId", out var tidEl) || tidEl.ValueKind != JsonValueKind.String ||
          !string.Equals(tidEl.GetString(), targetId.ToString(), StringComparison.OrdinalIgnoreCase)) {
       continue;
      }
      string action = root.TryGetProperty("Action", out var actEl) && actEl.ValueKind == JsonValueKind.String ? actEl.GetString() : null;
      bool canClear = IsFromPreviousBoot(root, at);
      if (!canClear && !string.IsNullOrWhiteSpace(action) && ValidAction(action)) {
       string receipt = ReceiptPath(rRoot, id);
       if (File.Exists(receipt)) {
        using var rDoc = JsonDocument.Parse(ReadBoundedUtf8Safe(receipt, MaxReceiptBytes, FileShare.Read));
        canClear = IsTerminalReceipt(rDoc.RootElement, id, action);
       }
      }
      if (canClear) Clear(id, pRoot);
     } catch (Exception ex) {
      // Safe: best-effort cleanup of completed/previous-boot markers; leave the marker intact (fail-closed) on error.
      System.Diagnostics.Trace.TraceWarning("PatcherPendingLatch.ClearForTarget skipped marker: " + ex.GetType().Name);
     }
    }
   } catch (Exception ex) {
    // Safe: if pending directory cannot be enumerated or fails reparse check, leave markers intact (fail-closed).
    System.Diagnostics.Trace.TraceWarning("PatcherPendingLatch.ClearForTarget aborted: " + ex.GetType().Name);
   }
  }

  static bool IsFromPreviousBoot(JsonElement root, DateTimeOffset now) => BootIdentity.IsFromPreviousBoot(root, now);

  public static void Clear(string id, string pendingRoot = null) {
   try {
    string path = MarkerPath(pendingRoot, id);
    if (File.Exists(path)) {
     PatcherNativeIo.VerifyNoReparseInPath(path, allowMissingTail: false);
     File.Delete(path);
    }
   } catch (Exception ex) {
    // Safe: a marker that cannot be deleted stays on disk (fail-closed against premature re-entry); record type only.
    System.Diagnostics.Trace.TraceWarning("PatcherPendingLatch.Clear failed: " + ex.GetType().Name);
   }
  }

  internal static bool IsTerminalReceipt(JsonElement root, string id, string action) =>
   root.ValueKind == JsonValueKind.Object &&
   root.TryGetProperty("OperationId", out var op) && op.ValueKind == JsonValueKind.String && op.GetString() == id &&
   root.TryGetProperty("Action", out var act) && act.ValueKind == JsonValueKind.String && act.GetString() == action &&
   root.TryGetProperty("Quiescent", out var quiet) && quiet.ValueKind == JsonValueKind.True &&
   root.TryGetProperty("ExitCode", out var exit) && exit.ValueKind == JsonValueKind.Number && exit.TryGetInt32(out _) &&
   (!root.TryGetProperty("Status", out var st) || (st.ValueKind == JsonValueKind.String && !string.Equals(st.GetString(), "Started", StringComparison.OrdinalIgnoreCase)));

  public static LatchState Inspect(string pendingRoot = null, string receiptRoot = null, DateTimeOffset? now = null, string omitId = null, PatchTargetId? targetId = null) =>
   InspectCore(pendingRoot, receiptRoot, now, omitId, null, targetId);

  internal static LatchState InspectWithReceipt(string pendingRoot, string receiptRoot, ReceiptSession admittedReceipt, PatchTargetId? targetId = null) =>
   InspectCore(pendingRoot, receiptRoot, null, null, admittedReceipt, targetId);

  static LatchState InspectCore(string pendingRoot, string receiptRoot, DateTimeOffset? now, string omitId, ReceiptSession admittedReceipt, PatchTargetId? filterTarget) {
   var at = now ?? DateTimeOffset.UtcNow;
   string pRoot = string.IsNullOrWhiteSpace(pendingRoot) ? DefaultPendingRoot : Path.GetFullPath(pendingRoot);
   string rRoot = string.IsNullOrWhiteSpace(receiptRoot) ? DefaultReceiptRoot : Path.GetFullPath(receiptRoot);
   if (!Directory.Exists(pRoot)) return LatchState.None;

   bool busy = false;
   bool unresolved = false;
   string[] markers;
   try {
    PatcherNativeIo.VerifyNoReparseInPath(pRoot, allowMissingTail: false);
    markers = Directory.GetFiles(pRoot, "patcher-pending-*.json");
   } catch {
    return LatchState.Unresolved;
   }

   bool receiptRootChecked = false;
   bool receiptRootUnsafe = false;
   foreach (string marker in markers) {
    var m = MarkerName.Match(Path.GetFileName(marker));
    if (!m.Success) continue;
    string id = m.Groups[1].Value;
    string action;
    DateTimeOffset notAfter;
    string markerTarget = null;
    bool priorBoot = false;
    try {
     using var doc = JsonDocument.Parse(ReadBoundedUtf8Safe(marker, MaxMarkerBytes, FileShare.Read));
     var root = doc.RootElement;
     if (root.GetProperty("OperationId").GetString() != id) throw new JsonException("Marker id mismatch");
     action = root.GetProperty("Action").GetString();
     if (!ValidAction(action)) throw new JsonException("Marker action invalid");
     notAfter = root.GetProperty("NotAfterUtc").GetDateTimeOffset();
     if (root.TryGetProperty("TargetId", out var tidEl) && tidEl.ValueKind == JsonValueKind.String) {
      markerTarget = tidEl.GetString();
     }
     priorBoot = IsFromPreviousBoot(root, at);
    } catch {
     unresolved = true;
     continue;
    }

    if (filterTarget.HasValue && !string.IsNullOrWhiteSpace(markerTarget) &&
        !string.Equals(markerTarget, filterTarget.Value.ToString(), StringComparison.OrdinalIgnoreCase)) {
     continue;
    }

    string receipt = ReceiptPath(rRoot, id);
    if (admittedReceipt?.OwnsReceipt(id, action, pRoot, receipt, markerTarget) == true) continue;
    if (!receiptRootChecked) {
     receiptRootChecked = true;
     try {
      PatcherNativeIo.VerifyNoReparseInPath(rRoot, allowMissingTail: true);
     } catch {
      receiptRootUnsafe = true;
     }
    }
    if (receiptRootUnsafe) {
     unresolved = true;
     continue;
    }
    if (!File.Exists(receipt)) {
     if (string.Equals(id, omitId, StringComparison.Ordinal)) continue;
     if (priorBoot) continue; // Read-only Inspect never deletes markers (G03).
     if (at <= notAfter + StartGrace) busy = true;
     else unresolved = true;
     continue;
    }

    try {
     string text = ReadBoundedUtf8Safe(receipt, MaxReceiptBytes, FileShare.None);
     using var doc = JsonDocument.Parse(text);
     if (IsTerminalReceipt(doc.RootElement, id, action) || priorBoot) continue; // Read-only Inspect never deletes markers (G03).
     else unresolved = true;
    } catch (IOException ex) when ((ex.HResult & 0xffff) == 32 || (ex.HResult & 0xffff) == 33) {
     busy = true;
    } catch {
     unresolved = true;
    }
   }

   return busy ? LatchState.Busy : unresolved ? LatchState.Unresolved : LatchState.None;
  }

  internal sealed class ReceiptSession : IDisposable {
   FileStream stream;
   readonly string id;
   internal string OperationId => id;
   readonly string action;
   readonly string pendingRoot;
   readonly PatchTargetId? targetId;
   internal PatchTargetId? TargetId => targetId;
   bool finished;

   ReceiptSession(FileStream stream, string id, string action, string pendingRoot, PatchTargetId? targetId) {
    this.stream = stream;
    this.id = id;
    this.action = action;
    this.pendingRoot = pendingRoot;
    this.targetId = targetId;
   }

   internal bool OwnsReceipt(string markerId, string markerAction, string markerRoot, string receiptPath, string markerTarget = null) =>
    stream != null && !finished && ValidAction(action) &&
    string.Equals(action, markerAction, StringComparison.Ordinal) &&
    string.Equals(id, markerId, StringComparison.Ordinal) &&
    (!targetId.HasValue || (!string.IsNullOrWhiteSpace(markerTarget) && string.Equals(markerTarget, targetId.Value.ToString(), StringComparison.OrdinalIgnoreCase))) &&
    string.Equals(markerRoot, string.IsNullOrWhiteSpace(pendingRoot) ? DefaultPendingRoot : Path.GetFullPath(pendingRoot), StringComparison.OrdinalIgnoreCase) &&
    string.Equals(Path.GetFullPath(stream.Name), Path.GetFullPath(receiptPath), StringComparison.OrdinalIgnoreCase);

   public static ReceiptSession Begin(string id, string action, PatchJournal journal, string pendingRoot = null, PatchTargetId? targetId = null) {
    if (!IdRegex.IsMatch(id ?? "") || !ValidAction(action)) {
     throw new ArgumentException("Invalid patcher operation id or action.");
    }
    journal.EnsureInitialized();
    string receipt = ReceiptPath(journal.ReceiptsDirectory, id);
    PatcherNativeIo.VerifyNoReparseInPath(receipt, allowMissingTail: true);
    var fs = new FileStream(receipt, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, 4096, FileOptions.WriteThrough);
    try {
     PatcherNativeIo.AssertHandleNotReparse(fs.SafeFileHandle, receipt, expectDirectory: false);
     string started = JsonSerializer.Serialize(new {
      OperationId = id,
      Status = "Started",
      Action = action,
      StartedUtc = DateTimeOffset.UtcNow
     });
     DurableOperationIO.WriteChecked(fs, started, () => fs.Flush(true));
     return new ReceiptSession(fs, id, action, pendingRoot, targetId);
    } catch {
     fs.Dispose();
     throw;
    }
   }

   internal void BindApprovedPlan(PatchApprovedPlan plan, string planSha256) {
    approvedPlan = plan;
    approvedPlanSha256 = planSha256;
   }

   PatchApprovedPlan approvedPlan;
   string approvedPlanSha256;

   public string Finish(int exitCode, PatchOperationResult result) {
    if (stream == null || finished) throw new InvalidOperationException("Receipt session already closed.");
    var payload = new {
     OperationId = id,
     Action = action,
     Quiescent = true,
     ExitCode = exitCode,
     PlanSha256 = approvedPlanSha256,
     ApprovedPlan = approvedPlan,
     Result = result
    };
    string text = JsonSerializer.Serialize(payload, PatcherJson.Options);
    byte[] bytes = new UTF8Encoding(false).GetBytes(text);
    string targetPath = stream.Name;
    string receiptDir = Path.GetDirectoryName(targetPath);
    if (!string.IsNullOrEmpty(receiptDir)) {
     PatcherNativeIo.VerifyNoReparseInPath(receiptDir, allowMissingTail: false);
    }
    string tmpPath = targetPath + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp";
    PatcherNativeIo.VerifyNoReparseInPath(tmpPath, allowMissingTail: true);
    bool replaced = false;
    try {
     using (var ts = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) {
      PatcherNativeIo.AssertHandleNotReparse(ts.SafeFileHandle, tmpPath, expectDirectory: false);
      ts.Write(bytes, 0, bytes.Length);
      ts.Flush(true);
     }
     stream.Dispose();
     stream = null;
     PatcherNativeIo.VerifyNoReparseInPath(targetPath, allowMissingTail: false);
     PatcherNativeIo.VerifyNoReparseInPath(tmpPath, allowMissingTail: false);
     File.Replace(tmpPath, targetPath, null, ignoreMetadataErrors: true);
     replaced = true;
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     throw;
    } catch (OutOfMemoryException) {
     throw;
    } catch {
     if (stream == null) throw;
     stream.SetLength(0);
     stream.Seek(0, SeekOrigin.Begin);
     stream.Write(bytes, 0, bytes.Length);
     stream.Flush(true);
     stream.Dispose();
     stream = null;
     replaced = true;
    } finally {
     if (!replaced) {
      try {
       if (File.Exists(tmpPath) && (File.GetAttributes(tmpPath) & FileAttributes.ReparsePoint) == 0) File.Delete(tmpPath);
      } catch { }
     }
    }
    finished = true;
    Clear(id, pendingRoot);
    PatcherApprovedPlanStore.Delete(id, pendingRoot);
    return text;
   }

   public void Dispose() {
    if (stream != null) {
     stream.Dispose();
     stream = null;
    }
   }
  }
 }

 // F04 / G03: Trusted cross-process approved plan record binding an elevated/consented operation
 // and EVERY copy to exact canonical path, SHA-256, version, rule, operationId, expiry, and owner SID.
 internal sealed record PatchApprovedCopy(
  string Path,
  string Sha256,
  string Version,
  string RuleId,
  bool IsPrimary
 );

 internal sealed record PatchApprovedPlan(
  int Schema,
  string OperationId,
  string Action,
  PatchTargetId TargetId,
  string OwnerSid,
  long NotAfterMs,
  bool SyncAdditionalCopies,
  string TargetPathOverride,
  string CallerUserProfile,
  PatchApprovedCopy[] Copies
 );

 internal static class PatcherApprovedPlanStore {
  const int MaxPlanBytes = 65536;
  const long MaxLifetimeMs = 10L * 60L * 1000L;
  const string SystemSid = "S-1-5-18";
  const string AdminsSid = "S-1-5-32-544";
  static readonly Regex IdRegex = new Regex("^[a-f0-9]{32}$", RegexOptions.Compiled);
  static readonly Regex Sha256Regex = new Regex("^[a-fA-F0-9]{64}$", RegexOptions.Compiled);

  static bool ValidAction(string action) => action == "patcher-apply" || action == "patcher-restore";

  internal static string PlanPath(string pendingRoot, string opId) {
   string root = string.IsNullOrWhiteSpace(pendingRoot) ? PatcherPendingLatch.DefaultPendingRoot : Path.GetFullPath(pendingRoot);
   return Path.Combine(root, "patcher-plan-" + opId + ".json");
  }

  internal static string CurrentOwnerSid() {
   try {
    using var id = WindowsIdentity.GetCurrent();
    return id?.User?.Value;
   } catch {
    return null;
   }
  }

  static bool IsValidSid(string sid) {
   if (string.IsNullOrWhiteSpace(sid)) return false;
   try {
    _ = new SecurityIdentifier(sid.Trim());
    return true;
   } catch {
    return false;
   }
  }

  static string NormalizeOptPath(string p) {
   if (string.IsNullOrWhiteSpace(p)) return "";
   return Path.GetFullPath(p.Trim()).TrimEnd('\\');
  }

  static void ValidatePlanShape(PatchApprovedPlan plan) {
   if (plan == null || plan.Schema != 1) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan schema is invalid; fresh consent required.");
   }
   if (!IdRegex.IsMatch(plan.OperationId ?? "") || !ValidAction(plan.Action)) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan operation identity or action is invalid.");
   }
   if (!IsValidSid(plan.OwnerSid)) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan owner SID is invalid.");
   }
   if (plan.NotAfterMs <= 0) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan expiry is invalid.");
   }
   if (plan.SyncAdditionalCopies && !string.IsNullOrWhiteSpace(plan.TargetPathOverride)) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan cannot combine TargetPathOverride with SyncAdditionalCopies.");
   }
   if (!string.IsNullOrWhiteSpace(plan.CallerUserProfile) && !plan.SyncAdditionalCopies) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan CallerUserProfile requires SyncAdditionalCopies.");
   }
   if (plan.Copies == null || plan.Copies.Length == 0) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan copy list is empty; fresh consent required.");
   }
   var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach (var copy in plan.Copies) {
    if (copy == null || PatcherIsolation.IsUncOrRelative(copy.Path)) {
     throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan contains an invalid copy path.");
    }
    string canon = Path.GetFullPath(copy.Path);
    if (!seen.Add(canon)) {
     throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan contains duplicate copy path: " + canon);
    }
    if (string.IsNullOrWhiteSpace(copy.Sha256) || !Sha256Regex.IsMatch(copy.Sha256.Trim())) {
     throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan copy SHA-256 is invalid.");
    }
    if (plan.Action == "patcher-apply" && string.IsNullOrWhiteSpace(copy.RuleId)) {
     throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved apply plan copy is missing rule id.");
    }
   }
   if (!string.IsNullOrWhiteSpace(plan.TargetPathOverride)) {
    string overrideCanon = Path.GetFullPath(plan.TargetPathOverride);
    if (plan.Copies.Length != 1 || !seen.Contains(overrideCanon)) {
     throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan copies do not match explicit TargetPathOverride.");
    }
   }
  }

  internal static string Write(PatchApprovedPlan plan, string pendingRoot = null) {
   ValidatePlanShape(plan);
   string root = string.IsNullOrWhiteSpace(pendingRoot) ? PatcherPendingLatch.DefaultPendingRoot : Path.GetFullPath(pendingRoot);
   PatcherNativeIo.VerifyNoReparseInPath(root, allowMissingTail: true);
   Directory.CreateDirectory(root);
   PatcherNativeIo.VerifyNoReparseInPath(root, allowMissingTail: false);

   string path = PlanPath(root, plan.OperationId);
   PatcherNativeIo.VerifyNoReparseInPath(path, allowMissingTail: true);

   string json = JsonSerializer.Serialize(plan, PatcherJson.Options);
   byte[] bytes = new UTF8Encoding(false).GetBytes(json);
   if (bytes.Length > MaxPlanBytes) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, "Approved plan exceeds maximum allowed size.");
   }
   string sha = PatcherNativeIo.Sha256Hex(bytes);
   using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, 4096, FileOptions.WriteThrough);
   DurableOperationIO.WriteChecked(fs, json, () => fs.Flush(true));
   return sha;
  }

  internal static PatchApprovedPlan LoadAndVerify(
   string opId,
   string action,
   PatchTargetId targetId,
   long notAfterMs,
   string expectedPlanSha256,
   string expectedOwnerSid,
   bool syncAdditionalCopies,
   string targetPathOverride,
   string callerUserProfile,
   string pendingRoot = null
  ) {
   if (!IdRegex.IsMatch(opId ?? "") || !ValidAction(action)) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Некорректный идентификатор или действие подтверждённого плана."));
   }
   if (string.IsNullOrWhiteSpace(expectedPlanSha256) || !Sha256Regex.IsMatch(expectedPlanSha256.Trim())) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Отсутствует или некорректен SHA-256 подтверждённого плана; требуется новое согласие."));
   }
   if (!IsValidSid(expectedOwnerSid)) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Отсутствует или некорректен владелец подтверждённого плана; требуется новое согласие."));
   }
   long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
   if (notAfterMs <= 0 || nowMs > notAfterMs) {
    throw new PatcherException(PatcherCodes.ElevationExpired, L.T("Срок действия подтверждённого плана истёк; изменения не выполнялись."));
   }
   if (notAfterMs > nowMs + MaxLifetimeMs) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Срок действия подтверждённого плана выходит за допустимое окно."));
   }

   string root = string.IsNullOrWhiteSpace(pendingRoot) ? PatcherPendingLatch.DefaultPendingRoot : Path.GetFullPath(pendingRoot);
   string path = PlanPath(root, opId);
   if (!File.Exists(path)) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Файл подтверждённого плана отсутствует; требуется новое согласие."));
   }
   PatcherNativeIo.VerifyNoReparseInPath(path, allowMissingTail: false);

   byte[] bytes;
   try {
    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
    PatcherNativeIo.AssertHandleNotReparse(fs.SafeFileHandle, path, expectDirectory: false);
    if (fs.Length <= 0 || fs.Length > MaxPlanBytes) {
     throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Размер файла подтверждённого плана недопустим."));
    }
    bytes = new byte[fs.Length];
    int offset = 0;
    while (offset < bytes.Length) {
     int read = fs.Read(bytes, offset, bytes.Length - offset);
     if (read <= 0) break;
     offset += read;
    }
    if (offset != bytes.Length) Array.Resize(ref bytes, offset);
   } catch (PatcherException) {
    throw;
   } catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Не удалось безопасно прочитать файл подтверждённого плана."), ex);
   }

   string actualSha = PatcherNativeIo.Sha256Hex(bytes);
   if (!string.Equals(actualSha, expectedPlanSha256.Trim(), StringComparison.OrdinalIgnoreCase)) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Контрольная сумма подтверждённого плана не совпала; изменения отменены."));
   }

   try {
    var owner = new FileInfo(path).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
    if (owner == null ||
        (!string.Equals(owner.Value, expectedOwnerSid.Trim(), StringComparison.OrdinalIgnoreCase) &&
         owner.Value != SystemSid && owner.Value != AdminsSid)) {
     throw new PatcherException(PatcherCodes.VaultUntrustedAcl, L.T("Владелец файла подтверждённого плана не совпадает с инициатором операции."));
    }
   } catch (PatcherException) {
    throw;
   } catch (Exception ex) {
    throw new PatcherException(PatcherCodes.VaultUntrustedAcl, L.T("Не удалось проверить владельца файла подтверждённого плана."), ex);
   }

   PatchApprovedPlan plan;
   try {
    string text = new UTF8Encoding(false, true).GetString(bytes);
    plan = JsonSerializer.Deserialize<PatchApprovedPlan>(text, PatcherJson.Options);
   } catch (Exception ex) when (ex is JsonException || ex is DecoderFallbackException || ex is ArgumentException) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Файл подтверждённого плана повреждён; требуется новое согласие."), ex);
   }

   ValidatePlanShape(plan);
   if (!string.Equals(plan.OperationId, opId, StringComparison.Ordinal) ||
       !string.Equals(plan.Action, action, StringComparison.Ordinal) ||
       plan.TargetId != targetId ||
       !string.Equals(plan.OwnerSid.Trim(), expectedOwnerSid.Trim(), StringComparison.OrdinalIgnoreCase) ||
       plan.NotAfterMs != notAfterMs ||
       plan.SyncAdditionalCopies != syncAdditionalCopies ||
       !string.Equals(NormalizeOptPath(plan.TargetPathOverride), NormalizeOptPath(targetPathOverride), StringComparison.OrdinalIgnoreCase) ||
       !string.Equals(NormalizeOptPath(plan.CallerUserProfile), NormalizeOptPath(callerUserProfile), StringComparison.OrdinalIgnoreCase)) {
    throw new PatcherException(PatcherCodes.TargetChangedSinceScan, L.T("Параметры подтверждённого плана не совпадают с запросом операции; требуется новое согласие."));
   }
   return plan;
  }

  internal static Dictionary<string, (string Sha256, string Version, string RuleId)> ToExpectedCopyPlan(PatchApprovedPlan plan) {
   var map = new Dictionary<string, (string, string, string)>(StringComparer.OrdinalIgnoreCase);
   if (plan?.Copies == null) return map;
   foreach (var copy in plan.Copies) {
    map[Path.GetFullPath(copy.Path)] = (copy.Sha256.Trim(), copy.Version ?? "", copy.RuleId ?? "");
   }
   return map;
  }

  internal static void Delete(string opId, string pendingRoot = null) {
   if (!IdRegex.IsMatch(opId ?? "")) return;
   try {
    string path = PlanPath(pendingRoot, opId);
    if (File.Exists(path)) {
     PatcherNativeIo.VerifyNoReparseInPath(path, allowMissingTail: false);
     File.Delete(path);
    }
   } catch (Exception ex) {
    // Safe: best-effort cleanup of consumed plan file; leave intact on error and record type only.
    System.Diagnostics.Trace.TraceWarning("PatcherApprovedPlanStore.Delete failed: " + ex.GetType().Name);
   }
  }
 }
}
