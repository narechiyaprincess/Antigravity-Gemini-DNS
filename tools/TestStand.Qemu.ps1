#requires -Version 5.1

function Get-TestStandRun($Stand) {
    $path = Join-Path $Stand.StorageRoot 'running.json'
    Assert-TestStandNoReparse $path
    if (-not [IO.File]::Exists($path)) { return }
    $run = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($run.Id -ne $Stand.Id -or $run.ProcessId -lt 1) { throw 'TEST_STAND_RUN_RECORD_INVALID' }
    $process = Get-Process -Id $run.ProcessId -ErrorAction SilentlyContinue
    if (-not $process -or [string]$process.StartTime.ToUniversalTime().Ticks -ne $run.StartTicks) { return }
    if ($process.Path -ine $Stand.Qemu) { throw 'TEST_STAND_PROCESS_IDENTITY_MISMATCH' }
    $null = $process.Handle
    $dir = ConvertTo-TestStandPath $run.Directory
    if (-not (Test-TestStandWithin $dir (Join-Path $Stand.StorageRoot 'runs'))) { throw 'TEST_STAND_RUN_PATH_INVALID' }
    Assert-TestStandNoReparse $dir
    if ($run.Network -notin 'Isolated','Nat') { throw 'TEST_STAND_RUN_NETWORK_INVALID' }
    [pscustomobject]@{ Process = $process; Directory = $dir; Socket = (Join-Path $dir 'qmp.sock'); Network = $run.Network }
}

function Invoke-TestStandQmp($Stand, $Run, [string]$Command, [hashtable]$Arguments = @{}) {
    if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'TEST_STAND_QMP_REQUIRES_POWERSHELL_7' }
    $client = [Net.Sockets.Socket]::new(
        [Net.Sockets.AddressFamily]::Unix, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Unspecified)
    try {
        $client.ReceiveTimeout = 7000
        $client.SendTimeout = 7000
        $client.Connect([Net.Sockets.UnixDomainSocketEndPoint]::new($Run.Socket))
        $stream = [Net.Sockets.NetworkStream]::new($client)
        $encoder = [Text.UTF8Encoding]::new($false)
        $reader = [IO.StreamReader]::new($stream, $encoder)
        $writer = [IO.StreamWriter]::new($stream, $encoder)
        $writer.AutoFlush = $true
        if (-not (($reader.ReadLine() | ConvertFrom-Json).QMP)) { throw 'TEST_STAND_QMP_HANDSHAKE_FAILED' }

        function Request-Qmp([string]$Name, [hashtable]$Parameters) {
            $id = [guid]::NewGuid().ToString()
            $writer.WriteLine((@{ execute = $Name; arguments = $Parameters; id = $id } | ConvertTo-Json -Depth 6 -Compress))
            for ($n = 0; $n -lt 128; $n++) {
                $line = $reader.ReadLine()
                if ($null -eq $line) { throw 'TEST_STAND_QMP_CONNECTION_CLOSED' }
                $response = $line | ConvertFrom-Json
                if ($response.id -ne $id) { continue }
                if ($response.error) { throw "TEST_STAND_QMP_ERROR: $($response.error.desc)" }
                return $response.return
            }
            throw 'TEST_STAND_QMP_RESPONSE_MISSING'
        }

        $null = Request-Qmp 'qmp_capabilities' @{}
        if ((Request-Qmp 'query-uuid' @{}).UUID -ne $Stand.Id) { throw 'TEST_STAND_QMP_GUEST_ID_MISMATCH' }
        Request-Qmp $Command $Arguments
    } finally { $client.Dispose() }
}

function Start-TestStandGuest($Stand, [string]$InstallMedia, [string]$SeedMedia, [bool]$Headless, [bool]$Nat) {
    if ($Stand.Schema -ne 2) { throw 'TEST_STAND_START_REQUIRES_SCHEMA_2' }
    if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'TEST_STAND_START_REQUIRES_POWERSHELL_7' }
    if (Get-TestStandRun $Stand) { throw 'TEST_STAND_ALREADY_RUNNING' }
    if ($InstallMedia) { $InstallMedia = ConvertTo-TestStandPath $InstallMedia }
    if ($SeedMedia) { $SeedMedia = ConvertTo-TestStandPath $SeedMedia }
    if ($InstallMedia -and (Test-Path -LiteralPath (Join-Path $Stand.StorageRoot 'installation-complete.json'))) {
        throw 'TEST_STAND_INSTALLATION_ALREADY_COMPLETE'
    }
    foreach ($media in $InstallMedia, $SeedMedia) {
        if (-not $media) { continue }
        Assert-TestStandNoReparse $media
        if ([IO.Path]::GetExtension($media) -ine '.iso' -or
            -not (Test-TestStandWithin $media $Stand.StorageRoot) -or
            -not (Test-Path -LiteralPath $media -PathType Leaf)) { throw "TEST_STAND_INVALID_MEDIA: $media" }
    }

    $runs = Join-Path $Stand.StorageRoot 'runs'
    Assert-TestStandNoReparse $runs
    $directory = Join-Path $runs ([guid]::NewGuid().ToString('N').Substring(0, 12))
    $socket = Join-Path $directory 'qmp.sock'
    if ([Text.Encoding]::UTF8.GetByteCount($socket) -ge 100) { throw 'TEST_STAND_QMP_PATH_TOO_LONG' }
    [IO.Directory]::CreateDirectory($directory) | Out-Null

    function Format-QemuPath([string]$Value) { $Value.Replace('\','/').Replace(',',',,') }
    $firmware = Format-QemuPath $Stand.Firmware
    $nvram = Format-QemuPath $Stand.Nvram
    $disk = Format-QemuPath $Stand.Chain[0]
    $serial = Format-QemuPath (Join-Path $directory 'guest-serial.log')
    $cpu = if ($Stand.Accelerator -eq 'whpx') { 'host' } else { 'max' }
    $display = if ($Headless) { 'none' } else { 'sdl' }
    $arguments = @(
        '-name','AGDNS-Lab','-uuid',$Stand.Id,'-machine','q35','-accel',$Stand.Accelerator,'-no-reboot',
        '-cpu',$cpu,'-smp',[string]$Stand.CpuCount,'-m',[string]$Stand.MemoryMiB,
        '-drive',"if=pflash,format=raw,unit=0,readonly=on,file=$firmware",
        '-drive',"if=pflash,format=raw,unit=1,file=$nvram",
        '-drive',"if=ide,index=0,format=qcow2,file=$disk",
        '-display',$display,'-vga','std','-device','qemu-xhci','-device','usb-tablet',
        '-qmp',('unix:' + (Format-QemuPath $socket) + ',server=on,wait=off'),'-monitor','none',
        '-serial',"file:$serial"
    )
    if ($Nat -or $Stand.Network -eq 'Nat') {
        $arguments += @('-nic','user,model=e1000,id=guestnet0')
    } else { $arguments += @('-nic','none') }
    if ($InstallMedia) {
        $arguments += @('-drive',('if=ide,index=2,media=cdrom,readonly=on,file=' + (Format-QemuPath $InstallMedia)),
            '-boot','order=c,once=d')
    }
    if ($SeedMedia) {
        $arguments += @('-drive',('if=ide,index=3,media=cdrom,readonly=on,file=' + (Format-QemuPath $SeedMedia)))
    }

    $stderr = Join-Path $directory 'qemu-stderr.txt'
    $stdout = Join-Path $directory 'qemu-stdout.txt'
    $style = if ($Headless) { 'Hidden' } else { 'Normal' }
    $commandLine = ($arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $process = Start-Process -FilePath $Stand.Qemu -WorkingDirectory (Split-Path -Parent $Stand.Qemu) `
        -ArgumentList $commandLine -RedirectStandardError $stderr -RedirectStandardOutput $stdout -WindowStyle $style -PassThru
    if ($process.HasExited) { throw "TEST_STAND_QEMU_EXIT_$($process.ExitCode): $([IO.File]::ReadAllText($stderr))" }
    $run = [ordered]@{
        Id = $Stand.Id; ProcessId = $process.Id
        StartTicks = [string]$process.StartTime.ToUniversalTime().Ticks
        Directory = $directory; Network = $(if ($Nat -or $Stand.Network -eq 'Nat') { 'Nat' } else { 'Isolated' })
    }
    $statePath = Join-Path $Stand.StorageRoot 'running.json'
    Assert-TestStandNoReparse $statePath
    $temp = Join-Path $directory 'running.pending'
    [IO.File]::WriteAllText($temp, ($run | ConvertTo-Json))
    [IO.File]::Move($temp, $statePath, $true)

    for ($i = 0; $i -lt 50; $i++) {
        if ($process.HasExited) { throw "TEST_STAND_QEMU_EXIT_$($process.ExitCode): $([IO.File]::ReadAllText($stderr))" }
        try {
            $live = Get-TestStandRun $Stand
            $run.QmpStatus = (Invoke-TestStandQmp $Stand $live 'query-status').status
            return $run
        } catch { $errorMessage = $_.Exception.Message; Start-Sleep -Milliseconds 200 }
    }
    throw "TEST_STAND_QMP_NOT_READY: $errorMessage"
}

function Wait-TestStandGuestReady($Stand, $Run, [int]$TimeoutSeconds = 180) {
    $serial = Join-Path $Run.Directory 'guest-serial.log'
    $deadline = [DateTime]::UtcNow.AddSeconds([Math]::Max(5, $TimeoutSeconds))
    while ([DateTime]::UtcNow -lt $deadline) {
        $Run.Process.Refresh()
        if ($Run.Process.HasExited) {
            throw "TEST_STAND_GUEST_EXITED_BEFORE_READY: exit=$($Run.Process.ExitCode)"
        }
        if ([IO.File]::Exists($serial)) {
            $fs = [IO.File]::Open($serial, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try {
                $sr = [IO.StreamReader]::new($fs, [Text.UTF8Encoding]::new($false))
                while (-not $sr.EndOfStream) {
                    $line = $sr.ReadLine()
                    if ($line -match '^AGDNS_GUEST_READY (\{.+\})$') {
                        return ($Matches[1] | ConvertFrom-Json)
                    }
                }
            } finally { $fs.Dispose() }
        }
        Start-Sleep -Milliseconds 1000
    }
    throw "TEST_STAND_GUEST_READY_TIMEOUT: waited ${TimeoutSeconds}s for AGDNS_GUEST_READY on $serial"
}

function Convert-TestStandPpmToPng([string]$PpmPath) {
    Assert-TestStandNoReparse $PpmPath
    if (-not ('AgdnsTestStandPpmConverter' -as [type])) {
        $cs = @'
using System;
using System.IO;
using System.IO.Compression;
using System.Text;

public static class AgdnsTestStandPpmConverter {
    static readonly uint[] CrcTable = BuildCrc();
    static uint[] BuildCrc() {
        var t = new uint[256];
        for (uint n = 0; n < 256; n++) {
            uint c = n;
            for (int k = 0; k < 8; k++) c = ((c & 1) != 0) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            t[n] = c;
        }
        return t;
    }
    static uint Crc32(byte[] buf, int offset, int count) {
        uint c = 0xFFFFFFFFu;
        for (int i = 0; i < count; i++) c = CrcTable[(c ^ buf[offset + i]) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFFFFFFu;
    }
    static void WriteBE(Stream s, uint v) {
        s.WriteByte((byte)(v >> 24)); s.WriteByte((byte)(v >> 16)); s.WriteByte((byte)(v >> 8)); s.WriteByte((byte)v);
    }
    static void WriteChunk(Stream s, string type, byte[] data) {
        byte[] chunk = new byte[4 + data.Length];
        Encoding.ASCII.GetBytes(type, 0, 4, chunk, 0);
        Buffer.BlockCopy(data, 0, chunk, 4, data.Length);
        WriteBE(s, (uint)data.Length);
        s.Write(chunk, 0, chunk.Length);
        WriteBE(s, Crc32(chunk, 0, chunk.Length));
    }
    static string NextToken(byte[] data, ref int pos) {
        while (pos < data.Length) {
            byte b = data[pos];
            if (b == 35) { while (pos < data.Length && data[pos] != 10) pos++; continue; }
            if (b == 9 || b == 10 || b == 13 || b == 32) { pos++; continue; }
            break;
        }
        int start = pos;
        while (pos < data.Length) {
            byte b = data[pos];
            if (b == 9 || b == 10 || b == 13 || b == 32 || b == 35) break;
            pos++;
        }
        return Encoding.ASCII.GetString(data, start, pos - start);
    }
    static uint Adler32(byte[] data) {
        uint a = 1, b = 0;
        for (int i = 0; i < data.Length; i++) { a = (a + data[i]) % 65521; b = (b + a) % 65521; }
        return (b << 16) | a;
    }
    public static string Convert(string ppmPath) {
        byte[] data = File.ReadAllBytes(ppmPath);
        int pos = 0;
        string magic = NextToken(data, ref pos);
        if (magic != "P6") throw new InvalidDataException("TEST_STAND_PPM_UNSUPPORTED: " + magic);
        int w = int.Parse(NextToken(data, ref pos));
        int h = int.Parse(NextToken(data, ref pos));
        int maxVal = int.Parse(NextToken(data, ref pos));
        if (w <= 0 || h <= 0 || maxVal != 255) throw new InvalidDataException("TEST_STAND_PPM_INVALID_HEADER");
        pos++;
        int rowBytes = w * 3;
        if (data.Length - pos < rowBytes * h) throw new InvalidDataException("TEST_STAND_PPM_TRUNCATED");
        byte[] raw = new byte[(rowBytes + 1) * h];
        for (int y = 0; y < h; y++) {
            raw[y * (rowBytes + 1)] = 0;
            Buffer.BlockCopy(data, pos + y * rowBytes, raw, y * (rowBytes + 1) + 1, rowBytes);
        }
        byte[] idat;
        using (var ms = new MemoryStream()) {
            ms.WriteByte(0x78); ms.WriteByte(0x9C);
            using (var ds = new DeflateStream(ms, CompressionLevel.Fastest, true)) { ds.Write(raw, 0, raw.Length); }
            WriteBE(ms, Adler32(raw));
            idat = ms.ToArray();
        }
        string pngPath = ppmPath + ".png";
        using (var fs = File.Create(pngPath)) {
            fs.Write(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }, 0, 8);
            byte[] ihdr = new byte[13];
            ihdr[0]=(byte)(w>>24); ihdr[1]=(byte)(w>>16); ihdr[2]=(byte)(w>>8); ihdr[3]=(byte)w;
            ihdr[4]=(byte)(h>>24); ihdr[5]=(byte)(h>>16); ihdr[6]=(byte)(h>>8); ihdr[7]=(byte)h;
            ihdr[8]=8; ihdr[9]=2; ihdr[10]=0; ihdr[11]=0; ihdr[12]=0;
            WriteChunk(fs, "IHDR", ihdr);
            WriteChunk(fs, "IDAT", idat);
            WriteChunk(fs, "IEND", new byte[0]);
        }
        return pngPath;
    }
}
'@
        Add-Type -TypeDefinition $cs
    }
    [AgdnsTestStandPpmConverter]::Convert($PpmPath)
}

function Get-TestStandHostSnapshot {
    $utf8 = [Text.UTF8Encoding]::new($false)
    function Normalize-SnapshotValue($Val) {
        if ($null -eq $Val) { return $null }
        if ($Val -is [string] -or $Val -is [bool] -or $Val -is [int] -or $Val -is [long] -or $Val -is [uint16] -or $Val -is [uint32] -or $Val -is [uint64] -or $Val -is [double]) {
            return $Val
        }
        if ($Val -is [System.Net.IPAddress]) { return $Val.ToString() }
        if ($Val -is [System.Enum]) { return [string]$Val }
        if ($Val -is [System.Collections.IDictionary]) {
            $ord = [ordered]@{}
            foreach ($k in ($Val.Keys | Sort-Object { [string]$_ })) {
                $ord[[string]$k] = Normalize-SnapshotValue $Val[$k]
            }
            return $ord
        }
        if ($Val -is [System.Collections.IEnumerable]) {
            $arr = New-Object 'System.Collections.Generic.List[object]'
            foreach ($el in $Val) { $arr.Add((Normalize-SnapshotValue $el)) }
            return ,($arr.ToArray())
        }
        if ($Val.PSObject -and $Val.PSObject.Properties) {
            $props = @($Val.PSObject.Properties | Where-Object { $_.MemberType -in @('NoteProperty','Property','ScriptProperty','AliasProperty') })
            if ($props.Count -gt 0 -and -not ($Val -is [ValueType])) {
                $ord = [ordered]@{}
                foreach ($p in ($props | Sort-Object Name)) {
                    $ord[[string]$p.Name] = Normalize-SnapshotValue $p.Value
                }
                return $ord
            }
        }
        return [string]$Val
    }
    function Hash-Rows($Items) {
        $list = New-Object 'System.Collections.Generic.List[string]'
        if ($null -ne $Items) {
            foreach ($item in @($Items)) {
                if ($null -eq $item) { continue }
                $norm = Normalize-SnapshotValue $item
                $list.Add((ConvertTo-Json -InputObject $norm -Depth 6 -Compress))
            }
        }
        $rows = [string[]]$list.ToArray()
        [Array]::Sort($rows, [StringComparer]::Ordinal)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { [BitConverter]::ToString($sha.ComputeHash($utf8.GetBytes($rows -join "`n"))).Replace('-', '') }
        finally { $sha.Dispose() }
    }
    $inet = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    $proxyEnv = [ordered]@{}
    foreach ($n in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY') {
        $proxyEnv[$n] = [Environment]::GetEnvironmentVariable($n)
    }
    [ordered]@{
        Schema = 1
        CapturedUtc = [DateTime]::UtcNow.ToString('o')
        LocalNrpt = Hash-Rows (Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Select-Object Name,Namespace,NameServers,Comment,DisplayName)
        EffectiveNrpt = Hash-Rows (Get-DnsClientNrptPolicy -Effective -ErrorAction SilentlyContinue | Select-Object Namespace,NameServers)
        DoH = Hash-Rows (Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | Select-Object ServerAddress,DohTemplate,AutoUpgrade,AllowFallbackToUdp)
        InterfaceDns = Hash-Rows (Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Select-Object InterfaceIndex,AddressFamily,ServerAddresses)
        HostsSha256 = (Get-FileHash -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts" -Algorithm SHA256).Hash
        FirewallAgdns = Hash-Rows (Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'AGDNS|Antigravity|qemu' -or $_.Name -match 'AGDNS|Antigravity|qemu' } | Select-Object Name,DisplayName,Enabled,Direction,Action)
        ProxyWinHttp = (& "$env:SystemRoot\System32\netsh.exe" winhttp show proxy 2>$null | Out-String).Trim()
        ProxyInet = [ordered]@{
            ProxyEnable = $inet.ProxyEnable
            ProxyServer = $inet.ProxyServer
            AutoConfigURL = $inet.AutoConfigURL
        }
        ProxyEnv = $proxyEnv
        DefaultRoutes = Hash-Rows (Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
        Adapters = Hash-Rows (Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name,InterfaceIndex,Status,MacAddress)
    }
}

function Compare-TestStandHostSnapshots($Baseline, $Current) {
    $fields = @('LocalNrpt','EffectiveNrpt','DoH','InterfaceDns','HostsSha256','FirewallAgdns','ProxyWinHttp','DefaultRoutes','Adapters')
    $diff = [ordered]@{}
    $drifted = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $fields) {
        $same = ([string]$Baseline.$f -ceq [string]$Current.$f)
        $diff[$f] = if ($same) { 'UNCHANGED' } else { 'CHANGED' }
        if (-not $same) { $drifted.Add($f) }
    }
    $inetSame = ((ConvertTo-Json -InputObject $Baseline.ProxyInet -Depth 4 -Compress) -ceq (ConvertTo-Json -InputObject $Current.ProxyInet -Depth 4 -Compress))
    $diff['ProxyInet'] = if ($inetSame) { 'UNCHANGED' } else { 'CHANGED' }
    if (-not $inetSame) { $drifted.Add('ProxyInet') }
    if ($Baseline.PSObject.Properties['ProxyEnv']) {
        $envSame = ((ConvertTo-Json -InputObject $Baseline.ProxyEnv -Depth 4 -Compress) -ceq (ConvertTo-Json -InputObject $Current.ProxyEnv -Depth 4 -Compress))
        $diff['ProxyEnv'] = if ($envSame) { 'UNCHANGED' } else { 'CHANGED' }
        if (-not $envSame) { $drifted.Add('ProxyEnv') }
    }
    [ordered]@{
        AllUnchanged = ($drifted.Count -eq 0)
        DriftedFields = @($drifted.ToArray())
        Comparison = $diff
    }
}
