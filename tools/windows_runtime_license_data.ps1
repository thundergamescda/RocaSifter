# Source candidate only. The dedicated workflow is held until a fresh Root scope and review.
$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$frameNames = @('diagnostics/windows-runtime-distribution-license.txt', 'diagnostics/windows-runtime-license-proof.json')
$allowedErrors = @(
    'WINDOWS_REQUIRED', 'INITIAL_MANAGED_CONTEXT_REQUIRED', 'EXACT_CALLER_CONTEXT_REQUIRED',
    'SELECTED_RUNTIME_PATH_REQUIRED', 'NONREPARSE_REGULAR_FILE_REQUIRED', 'SOURCE_READ_BOUND',
    'STABLE_FILE_READ_REQUIRED', 'EXPECTED_RUNTIME_FILE_PIN_REQUIRED', 'EXPECTED_PYTHON_VERSION_REQUIRED',
    'EXPECTED_AMD64_PE_DATA_REQUIRED', 'RUNTIME_LICENSE_MISSING_OR_UNREADABLE', 'RUNTIME_LICENSE_UTF8_REQUIRED',
    'FRAME_BOUND', 'DATA_COLLECTION_FAILED'
)
function Hash-Data([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Need-Data([bool]$Condition, [string]$Code) {
    if (-not $Condition) { throw [InvalidOperationException]::new($Code) }
}
function Check-Ancestors([string]$Path) {
    $item = [IO.FileInfo]::new($Path)
    $parent = $item.Directory
    $depth = 0
    while ($null -ne $parent) {
        $parent.Refresh()
        Need-Data ($parent.Exists -and (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) 'NONREPARSE_REGULAR_FILE_REQUIRED'
        $parent = $parent.Parent
        $depth++
        Need-Data ($depth -le 16) 'NONREPARSE_REGULAR_FILE_REQUIRED'
    }
}
function Read-StableData([string]$Path, [int]$Maximum, [string]$MissingCode) {
    Need-Data ([IO.File]::Exists($Path)) $MissingCode
    Check-Ancestors $Path
    $info = [IO.FileInfo]::new($Path)
    $info.Refresh()
    $forbidden = [IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint
    Need-Data (($info.Attributes -band $forbidden) -eq 0) 'NONREPARSE_REGULAR_FILE_REQUIRED'
    Need-Data ($info.Length -gt 0 -and $info.Length -le $Maximum) 'SOURCE_READ_BOUND'
    $before = @($info.Length, $info.LastWriteTimeUtc.Ticks, $info.CreationTimeUtc.Ticks, [int]$info.Attributes)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        Need-Data ($stream.Length -eq $before[0] -and $stream.Length -le $Maximum) 'STABLE_FILE_READ_REQUIRED'
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            Need-Data ($read -gt 0) 'STABLE_FILE_READ_REQUIRED'
            $offset += $read
        }
        Need-Data ($stream.ReadByte() -eq -1) 'STABLE_FILE_READ_REQUIRED'
        $info.Refresh()
        $after = @($info.Length, $info.LastWriteTimeUtc.Ticks, $info.CreationTimeUtc.Ticks, [int]$info.Attributes)
        for ($i = 0; $i -lt $before.Count; $i++) {
            Need-Data ($before[$i] -eq $after[$i]) 'STABLE_FILE_READ_REQUIRED'
        }
        Need-Data (($info.Attributes -band $forbidden) -eq 0) 'NONREPARSE_REGULAR_FILE_REQUIRED'
        return ,$bytes
    } finally { $stream.Dispose() }
}
function Emit-DataFrame([string]$Name, [byte[]]$Raw, [int]$Maximum) {
    Need-Data ($frameNames -contains $Name -and $Raw.Length -le $Maximum) 'FRAME_BOUND'
    $encoded = [Convert]::ToBase64String($Raw)
    $lines = [Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $encoded.Length; $i += 4096) {
        $lines.Add($encoded.Substring($i, [Math]::Min(4096, $encoded.Length - $i)))
    }
    $payload = [Text.Encoding]::ASCII.GetBytes([string]::Join("`n", $lines))
    $meta = [ordered]@{
        name = $Name; bytes = $payload.Length; sha256 = Hash-Data $payload
        encoding = 'base64'; decoded_bytes = $Raw.Length; decoded_sha256 = Hash-Data $Raw
        convention = 'SHA256 of base64 ASCII lines joined by LF; length excludes separator LF'
    }
    Write-Output ('SS_CI_EVIDENCE_BEGIN ' + ($meta | ConvertTo-Json -Compress))
    foreach ($line in $lines) { Write-Output $line }
    $end = [ordered]@{}
    foreach ($key in $meta.Keys) { $end[$key] = $meta[$key] }
    $end.delivered = $true
    Write-Output ('SS_CI_EVIDENCE_END ' + ($end | ConvertTo-Json -Compress))
}
$proof = [ordered]@{
    format = 'stock-and-sleeve:managed-Windows-runtime-license-data:v1'
    successful = $false; failure_code = $null
    repository = $null; run_id = $null; attempt = $null; source_head = $null; branch = $null
    job_key = 'windows-runtime-license-data'
    expected_parent_external_Root_gate = '0d8500604a29999dfc7ecd332786401292332053'
    actual_parent_verified_by_collector = $false
    runtime_requested = [ordered]@{python = '3.14.10'; architecture = 'x64'; freethreaded = $false}
    phase = 'caller'; current_file_relative_path = $null
    runtime_file_identity = @(); python_file_version = $null
    python_PE_data = $null; actual_Python_flags_queried = $false
    license = $null; collector_created_files = 0; collector_spawned_processes = 0
    no_package_install_import_build_or_application_call = $true
    interpretation = 'Trusted managed-provider file observations, not PE signature/ABI, full native inventory, actual Python flag query, legal licence coverage, or customer acceptance.'
}
$licenseRaw = $null
try {
    Need-Data ([OperatingSystem]::IsWindows()) 'WINDOWS_REQUIRED'
    Need-Data ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_OS -ceq 'Windows' -and $env:GITHUB_RUN_ATTEMPT -ceq '1') 'INITIAL_MANAGED_CONTEXT_REQUIRED'
    Need-Data ($env:GITHUB_REPOSITORY -ceq 'thundergamescda/RocaSifter' -and $env:GITHUB_EVENT_NAME -ceq 'push' -and
        $env:GITHUB_REF -ceq 'refs/heads/stock-sleeve-windows-runtime-license-data-20261207-r1' -and
        $env:GITHUB_JOB -ceq 'windows-runtime-license-data' -and
        $env:GITHUB_RUN_ID -cmatch '^[1-9][0-9]{0,19}$' -and
        $env:GITHUB_SHA -cmatch '^[0-9a-f]{40}$' -and
        $env:WINDOWS_LICENSE_EXPECTED_RUN_ID -ceq $env:GITHUB_RUN_ID -and
        $env:WINDOWS_LICENSE_EXPECTED_HEAD -ceq $env:GITHUB_SHA) 'EXACT_CALLER_CONTEXT_REQUIRED'
    $proof.repository = $env:GITHUB_REPOSITORY
    $proof.run_id = $env:GITHUB_RUN_ID; $proof.attempt = 1
    $proof.source_head = $env:GITHUB_SHA; $proof.branch = $env:GITHUB_REF
    Need-Data ($env:RUNNER_TOOL_CACHE -cmatch '^[A-Za-z]:\\' -and
        $env:WINDOWS_LICENSE_SELECTED_PYTHON -cmatch '^[A-Za-z]:\\') 'SELECTED_RUNTIME_PATH_REQUIRED'
    $cache = [IO.Path]::GetFullPath($env:RUNNER_TOOL_CACHE).TrimEnd('\')
    $prefix = [IO.Path]::GetFullPath((Join-Path $cache 'Python\3.14.10\x64'))
    $python = [IO.Path]::GetFullPath($env:WINDOWS_LICENSE_SELECTED_PYTHON)
    Need-Data ([string]::Equals($python, (Join-Path $prefix 'python.exe'), [StringComparison]::OrdinalIgnoreCase)) 'SELECTED_RUNTIME_PATH_REQUIRED'
    $facts = @(
        @('python.exe', 106208, 'd718435b892db4ad5b547d12fec61be7baa7faf7a58d857ea58053be24c7a000'),
        @('DLLs/_ctypes.pyd', 143072, 'adf71d85781a2fe937fcc44c0961498e2cf30849f9863ff7b5f7510817cea952'),
        @('DLLs/_sqlite3.pyd', 133344, '33e91d0de7924180012c86efb17611ec589b93f90b321ed9ec3c2f4c99fae5be'),
        @('DLLs/_ssl.pyd', 193248, '56fdbe70896e4b3c6d4e8897fad1d011129354172566832371289edca0d85a21'),
        @('DLLs/_hashlib.pyd', 68832, '9052a85ac9947afbbdfdd62b0cad7501b668e6107832cefaa4b76377d710dae0'),
        @('python314.dll', 6816992, 'd8a06cc6ca3348925ea29e343e1c5c5895fe0bb433ff913e1cee44caf358aa6a'),
        @('vcruntime140.dll', 178616, 'd1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7'),
        @('vcruntime140_1.dll', 50112, 'a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e')
    )
    $observed = [Collections.Generic.List[object]]::new()
    $pythonRaw = $null
    foreach ($fact in $facts) {
        $proof.phase = 'runtime-file'; $proof.current_file_relative_path = $fact[0]
        $path = Join-Path $prefix $fact[0]
        $raw = Read-StableData $path ([int]$fact[1]) 'EXPECTED_RUNTIME_FILE_PIN_REQUIRED'
        $sha = Hash-Data $raw
                $pinMatch = $raw.Length -eq $fact[1] -and $sha -ceq $fact[2]
        $observed.Add([ordered]@{root = 'python-base'; relative_path = $fact[0]; bytes = $raw.Length; sha256 = $sha; expected_bytes = $fact[1]; expected_sha256 = $fact[2]; pin_matches = $pinMatch; regular_nonreparse_stable = $true})
        $proof.runtime_file_identity = @($observed.ToArray())
        Need-Data $pinMatch 'EXPECTED_RUNTIME_FILE_PIN_REQUIRED'
        if ($fact[0] -ceq 'python.exe') { $pythonRaw = $raw }
    }
    $proof.runtime_file_identity = @($observed.ToArray())
    $proof.phase = 'version-PE-data'; $proof.current_file_relative_path = 'python.exe'
    $fileVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($python).FileVersion
    Need-Data ($fileVersion -ceq '3.14.10') 'EXPECTED_PYTHON_VERSION_REQUIRED'
    $proof.python_file_version = $fileVersion
    Need-Data ($pythonRaw.Length -ge 64 -and $pythonRaw[0] -eq 77 -and $pythonRaw[1] -eq 90) 'EXPECTED_AMD64_PE_DATA_REQUIRED'
    $pe = [BitConverter]::ToInt32($pythonRaw, 60)
    Need-Data ($pe -ge 64 -and $pe -le $pythonRaw.Length - 26 -and
        [BitConverter]::ToUInt32($pythonRaw, $pe) -eq 17744 -and
        [BitConverter]::ToUInt16($pythonRaw, $pe + 4) -eq 34404 -and
        [BitConverter]::ToUInt16($pythonRaw, $pe + 24) -eq 523) 'EXPECTED_AMD64_PE_DATA_REQUIRED'
    $proof.python_PE_data = [ordered]@{machine = 'AMD64'; machine_value = 34404; optional_header_magic = 523; signature_verification_performed = $false}
    $proof.phase = 'runtime-license'; $proof.current_file_relative_path = 'LICENSE.txt'
    $licensePath = Join-Path $prefix 'LICENSE.txt'
    $licenseRaw = Read-StableData $licensePath 131072 'RUNTIME_LICENSE_MISSING_OR_UNREADABLE'
    try { $null = $utf8.GetString($licenseRaw) } catch { throw [InvalidOperationException]::new('RUNTIME_LICENSE_UTF8_REQUIRED') }
    $proof.license = [ordered]@{
        root = 'python-base'; relative_path = 'LICENSE.txt'; bytes = $licenseRaw.Length
        sha256 = Hash-Data $licenseRaw; strict_utf8 = $true; regular_nonreparse_stable = $true
        leading_utf8_BOM_preserved = ($licenseRaw.Length -ge 3 -and $licenseRaw[0] -eq 239 -and $licenseRaw[1] -eq 187 -and $licenseRaw[2] -eq 191)
        primary_runtime_prefix_role = 'RUNNER_TOOL_CACHE/Python/3.14.10/x64'
        distribution_licence_coverage_review_still_required = $true
    }
    $proof.phase = 'complete'; $proof.current_file_relative_path = $null
    $proof.successful = $true
} catch {
    $candidateCode = $_.Exception.Message
    $proof.failure_code = if ($allowedErrors -ccontains $candidateCode) { $candidateCode } else { 'DATA_COLLECTION_FAILED' }
}
try {
    if ($proof.successful) { Emit-DataFrame $frameNames[0] $licenseRaw 131072 }
    else {
        Write-Output ('SS_CI_EVIDENCE_MISSING ' + ([ordered]@{name = $frameNames[0]; failure_code = $proof.failure_code} | ConvertTo-Json -Compress))
    }
    $proofRaw = $utf8.GetBytes(($proof | ConvertTo-Json -Depth 8 -Compress))
    Emit-DataFrame $frameNames[1] $proofRaw 16384
} catch {
    Write-Output 'WINDOWS_RUNTIME_LICENSE_FRAME_FAILURE'
    exit 1
}
if (-not $proof.successful) { exit 1 }
exit 0
