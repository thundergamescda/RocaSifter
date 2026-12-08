# DATA collector only. No interpreter, archive parsing, dependency install, build, or application call.
$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$frameNames = @('diagnostics/windows-ensurepip-source.txt', 'diagnostics/windows-ensurepip-source-proof.json')
$allowedErrors = @('WINDOWS_REQUIRED', 'INITIAL_MANAGED_CONTEXT_REQUIRED', 'EXACT_CALLER_CONTEXT_REQUIRED', 'SELECTED_RUNTIME_PATH_REQUIRED', 'NONREPARSE_REGULAR_FILE_REQUIRED', 'SOURCE_READ_BOUND', 'STABLE_FILE_READ_REQUIRED', 'ENSUREPIP_SOURCE_REQUIRED', 'BUNDLED_PIP_WHEEL_REQUIRED', 'FRAME_BOUND', 'DATA_COLLECTION_FAILED')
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
    format = 'stock-and-sleeve:managed-Windows-ensurepip-source-data:v1'
    successful = $false; failure_code = $null
    repository = $null; run_id = $null; attempt = $null; source_head = $null; branch = $null
    job_key = 'windows-ensurepip-source-data'
    expected_parent_verified_by_workflow = '406d49e72f998bf497de83b8d5ffca4134d7d792'
    runtime_requested = [ordered]@{python = '3.14.10'; architecture = 'x64'}
    actual_base_path = $null; current_relative_path = $null
    ensurepip_source = $null; bundled_pip_wheel = $null
    python_exe_anchor = [ordered]@{available = $false; bytes = $null; sha256 = $null; matches_known_pin = $false}
    read_limits_bytes = [ordered]@{source = 65536; wheel = 4194304; optional_exe = 1048576; aggregate = 5308416}
    collector_created_files = 0; collector_spawned_processes = 0
    interpretation = 'Fixed preinstalled toolcache DATA only. Optional executable anchor mismatch/absence is recorded, not repaired. No Python flags/version execution, archive contents, ABI, source-equivalence, build retry, or release acceptance is established.'
}
$sourceRaw = $null
try {
    Need-Data ([OperatingSystem]::IsWindows()) 'WINDOWS_REQUIRED'
    Need-Data ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_OS -ceq 'Windows' -and $env:GITHUB_RUN_ATTEMPT -ceq '1') 'INITIAL_MANAGED_CONTEXT_REQUIRED'
    Need-Data ($env:GITHUB_REPOSITORY -ceq 'thundergamescda/RocaSifter' -and $env:GITHUB_EVENT_NAME -ceq 'push' -and
        $env:GITHUB_REF -ceq 'refs/heads/stock-sleeve-windows-ensurepip-data-20261207-r1' -and
        $env:GITHUB_JOB -ceq 'windows-ensurepip-source-data' -and
        $env:GITHUB_RUN_ID -cmatch '^[1-9][0-9]{0,19}$' -and $env:GITHUB_SHA -cmatch '^[0-9a-f]{40}$' -and
        $env:WINDOWS_ENSUREPIP_EXPECTED_RUN_ID -ceq $env:GITHUB_RUN_ID -and
        $env:WINDOWS_ENSUREPIP_EXPECTED_HEAD -ceq $env:GITHUB_SHA -and
        $env:WINDOWS_ENSUREPIP_PARENT_VERIFIED -ceq '406d49e72f998bf497de83b8d5ffca4134d7d792') 'EXACT_CALLER_CONTEXT_REQUIRED'
    $proof.repository = $env:GITHUB_REPOSITORY; $proof.run_id = $env:GITHUB_RUN_ID; $proof.attempt = 1
    $proof.source_head = $env:GITHUB_SHA; $proof.branch = $env:GITHUB_REF
    Need-Data ($env:RUNNER_TOOL_CACHE -cmatch '^[A-Za-z]:\\') 'SELECTED_RUNTIME_PATH_REQUIRED'
    $cache = [IO.Path]::GetFullPath($env:RUNNER_TOOL_CACHE).TrimEnd('\')
    $prefix = [IO.Path]::GetFullPath((Join-Path $cache 'Python\3.14.10\x64'))
    $proof.actual_base_path = $prefix
    $proof.current_relative_path = 'Lib/ensurepip/__init__.py'
    $sourceRaw = Read-StableData (Join-Path $prefix 'Lib\ensurepip\__init__.py') 65536 'ENSUREPIP_SOURCE_REQUIRED'
    $sourceSha = Hash-Data $sourceRaw
    $proof.ensurepip_source = [ordered]@{
        relative_path = 'Lib/ensurepip/__init__.py'; bytes = $sourceRaw.Length; sha256 = $sourceSha
        official_reference_bytes = 8240; official_reference_sha256 = '095dfd9fb261f36c2ec34ae4c7014dbb5fa383f0bd9e98384bbc0d05c333677f'
        exact_official_reference_match = ($sourceRaw.Length -eq 8240 -and $sourceSha -ceq '095dfd9fb261f36c2ec34ae4c7014dbb5fa383f0bd9e98384bbc0d05c333677f')
    }
    $proof.current_relative_path = 'Lib/ensurepip/_bundled/pip-26.2.2-py3-none-any.whl'
    $wheelRaw = Read-StableData (Join-Path $prefix 'Lib\ensurepip\_bundled\pip-26.2.2-py3-none-any.whl') 4194304 'BUNDLED_PIP_WHEEL_REQUIRED'
    $proof.bundled_pip_wheel = [ordered]@{relative_path = $proof.current_relative_path; bytes = $wheelRaw.Length; sha256 = Hash-Data $wheelRaw; content_exported = $false; archive_parsed = $false}
    $wheelRaw = $null
    $proof.current_relative_path = 'python.exe'
    $pythonPath = Join-Path $prefix 'python.exe'
    if ([IO.File]::Exists($pythonPath)) {
        $anchorRaw = Read-StableData $pythonPath 1048576 'SELECTED_RUNTIME_PATH_REQUIRED'
        $anchorSha = Hash-Data $anchorRaw
        $proof.python_exe_anchor = [ordered]@{
            available = $true; bytes = $anchorRaw.Length; sha256 = $anchorSha
            matches_known_pin = ($anchorRaw.Length -eq 106208 -and $anchorSha -ceq 'd718435b892db4ad5b547d12fec61be7baa7faf7a58d857ea58053be24c7a000')
        }
        $anchorRaw = $null
    }
    $proof.current_relative_path = $null
    $proof.successful = $true
} catch {
    $code = [string]$_.Exception.Message
    if ($allowedErrors -notcontains $code) { $code = 'DATA_COLLECTION_FAILED' }
    $proof.failure_code = $code
} finally {
    if ($null -ne $sourceRaw) { Emit-DataFrame $frameNames[0] $sourceRaw 65536 }
    else { Write-Output ('SS_CI_EVIDENCE_MISSING ' + $frameNames[0]) }
    $proofRaw = $utf8.GetBytes(($proof | ConvertTo-Json -Depth 12 -Compress))
    Emit-DataFrame $frameNames[1] $proofRaw 16384
}
if (-not $proof.successful) { exit 1 }
exit 0
