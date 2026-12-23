[CmdletBinding()]
param(
    [string]$Path = (Join-Path $env:ProgramData 'UnlockServer'),
    [string]$InstallDirectory = '',
    [string[]]$ExtraPaths = @()
)
$ErrorActionPreference = 'Stop'

# Exit codes: 0 = passed; 1 = ACL/trust validation failed; 2 = missing path, usage error,
# or missing permission to read the DACL. Only path/owner/DACL metadata is read; no file content is printed.

$SystemSid = 'S-1-5-18'
$AdminsSid = 'S-1-5-32-544'
$FullControlMask = [int64][System.Security.AccessControl.FileSystemRights]::FullControl

# Atomic write/create/append/delete/change-permission/take-ownership bits.
# Do not OR aggregate enum values such as FullControl/Modify here: they also contain read bits,
# which would falsely flag read-only ACEs. Individual bits still catch FullControl/Modify/Write.
$DangerousMask = [int64]0x00000002 -bor [int64]0x00000004 -bor [int64]0x00000010 -bor [int64]0x00000040 -bor
    [int64]0x00000100 -bor [int64]0x00010000 -bor [int64]0x00040000 -bor [int64]0x00080000 -bor
    [int64]0x10000000 -bor [int64]0x40000000

$script:Problems = 0

function Write-Problem {
    param([string]$Message)
    $script:Problems++
    Write-Host "  [FAIL] $Message" -ForegroundColor Red
}

function Write-Pass {
    param([string]$Message)
    Write-Host "  [PASS] $Message" -ForegroundColor Green
}

function Stop-Precondition {
    param([string]$Message)
    Write-Host $Message -ForegroundColor Yellow
    exit 2
}

function Exit-IfFailed {
    if ($script:Problems -gt 0) {
        Write-Host "IPC ACL check FAILED ($($script:Problems) problem(s))." -ForegroundColor Red
        exit 1
    }
}

function Get-OwnerSidText {
    param($Acl)
    try { return $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $null }
}

function Get-ObjectAclRules {
    param($Acl)
    return @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
}

function Resolve-CheckedPath {
    param([string]$InputPath)

    if ([string]::IsNullOrWhiteSpace($InputPath)) {
        Stop-Precondition 'IPC ACL check requires a non-empty -Path.'
    }

    try {
        $full = [System.IO.Path]::GetFullPath($InputPath)
    }
    catch {
        Stop-Precondition "Invalid IPC path: $InputPath"
    }

    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrEmpty($root)) {
        Stop-Precondition "IPC path must be an absolute local path: $InputPath"
    }

    $components = New-Object System.Collections.Generic.List[string]
    $components.Add($root)
    $current = $root
    $rest = $full.Substring($root.Length)
    foreach ($part in $rest.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)) {
        $current = [System.IO.Path]::Combine($current, $part)
        $components.Add($current)
    }

    for ($i = 0; $i -lt $components.Count; $i++) {
        $component = $components[$i]
        $isLast = ($i -eq $components.Count - 1)
        if (-not [System.IO.File]::Exists($component) -and -not [System.IO.Directory]::Exists($component)) {
            Stop-Precondition "IPC path component not found: $component (install/enable local unlock first, or run elevated if access is denied)."
        }
        try {
            $attributes = [System.IO.File]::GetAttributes($component)
        }
        catch [System.UnauthorizedAccessException] {
            Stop-Precondition "Access denied while checking '$component'. Run this script from an elevated administrator PowerShell."
        }
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-Problem "path chain contains a reparse point: $component"
        }
        if (-not $isLast -and (($attributes -band [System.IO.FileAttributes]::Directory) -eq 0)) {
            Write-Problem "path chain component is not a directory: $component"
        }
    }

    return $full
}

function Test-AclObject {
    param(
        [string]$LiteralPath,
        [string]$Label,
        [bool]$ExpectDirectory
    )

    $problemsBefore = $script:Problems
    try {
        $attributes = [System.IO.File]::GetAttributes($LiteralPath)
    }
    catch [System.UnauthorizedAccessException] {
        Stop-Precondition "Access denied while reading attributes of '$LiteralPath'. Run this script from an elevated administrator PowerShell."
    }
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-Problem "${Label}: reparse point is not allowed"
        return $false
    }
    $isDirectory = (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0)
    if ($isDirectory -ne $ExpectDirectory) {
        if ($ExpectDirectory) { Write-Problem "${Label}: expected a directory" }
        else { Write-Problem "${Label}: expected a regular file" }
        return $false
    }

    try {
        $acl = Get-Acl -LiteralPath $LiteralPath
        $rules = Get-ObjectAclRules $acl
    }
    catch [System.UnauthorizedAccessException] {
        Stop-Precondition "Access denied while reading ACL of '$LiteralPath'. Run this script from an elevated administrator PowerShell."
    }

    $owner = Get-OwnerSidText $acl
    if ($owner -ne $SystemSid -and $owner -ne $AdminsSid) {
        $ownerText = if ($owner) { $owner } else { 'unknown' }
        Write-Problem "${Label}: owner is $ownerText, expected $SystemSid (SYSTEM) or $AdminsSid (Administrators)"
    }
    if (-not $acl.AreAccessRulesProtected) {
        Write-Problem "${Label}: DACL is not protected (inheritance is enabled)"
    }

    $systemFull = $false
    $adminsFull = $false
    $aceSummaries = New-Object System.Collections.Generic.List[string]
    foreach ($rule in $rules) {
        $sid = $null
        try { $sid = $rule.IdentityReference.Value } catch { $sid = $null }
        $sidText = if ($sid) { $sid } else { [string]$rule.IdentityReference }
        $type = [string]$rule.AccessControlType
        $rights = [int64]$rule.FileSystemRights
        $inherited = if ($rule.IsInherited) { ' inherited' } else { '' }
        $aceSummaries.Add("${sidText}:${type}=$($rule.FileSystemRights)$inherited")

        if ($type -ne 'Allow') { continue }

        if ($sid -eq $SystemSid -or $sid -eq $AdminsSid) {
            $isFull = ((($rights -band $FullControlMask) -eq $FullControlMask) -or
                (($rights -band [int64]0x10000000) -ne 0))
            if ($isFull) {
                if ($sid -eq $SystemSid) { $systemFull = $true } else { $adminsFull = $true }
            }
            continue
        }

        if (($rights -band $DangerousMask) -ne 0) {
            Write-Problem "${Label}: non-admin $sidText has write/create/delete/ACL rights ($($rule.FileSystemRights)); admin-only DACL expected"
        }
        else {
            Write-Problem "${Label}: non-admin $sidText has an Allow ACE ($($rule.FileSystemRights)); admin-only DACL expected"
        }
    }

    if (-not $systemFull) {
        Write-Problem "${Label}: SYSTEM FullControl Allow ACE is missing"
    }
    if (-not $adminsFull) {
        Write-Problem "${Label}: Administrators FullControl Allow ACE is missing"
    }

    if ($script:Problems -ne $problemsBefore) {
        return $false
    }
    $summary = if ($aceSummaries.Count -gt 0) { $aceSummaries -join '; ' } else { 'none' }
    Write-Pass "${Label}: owner=$owner protected=True aces=[$summary]"
    return $true
}

try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $elevated) {
        Write-Host 'Note: current session is not an elevated administrator; ACLs that require administrator access will fail with exit code 2.' -ForegroundColor Yellow
    }

    $fullPath = Resolve-CheckedPath $Path
    Write-Host "IPC ACL verification: $fullPath"
    Exit-IfFailed

    Test-AclObject -LiteralPath $fullPath -Label 'directory' -ExpectDirectory $true | Out-Null

    $entries = @(Get-ChildItem -LiteralPath $fullPath -Force -ErrorAction Stop | Sort-Object Name)
    $fileCount = 0
    foreach ($entry in $entries) {
        $label = "file '$($entry.Name)'"
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-Problem "IPC directory contains a reparse point entry: $($entry.Name)"
            continue
        }
        if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
            Write-Problem "unexpected subdirectory in IPC directory: $($entry.Name)"
            continue
        }
        Test-AclObject -LiteralPath $entry.FullName -Label $label -ExpectDirectory $false | Out-Null
        $fileCount++
    }

    $extraTargets = New-Object System.Collections.Generic.List[string]
    $seenExtra = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if (-not [string]::IsNullOrWhiteSpace($InstallDirectory)) {
        try { $installFull = [System.IO.Path]::GetFullPath($InstallDirectory) }
        catch { Stop-Precondition "Invalid install directory: $InstallDirectory" }
        if (-not [System.IO.Directory]::Exists($installFull)) {
            Stop-Precondition "Install directory not found: $installFull"
        }
        foreach ($name in @('unlockserver.ini', 'devices.json', 'Logs')) {
            $candidate = [System.IO.Path]::Combine($installFull, $name)
            if (([System.IO.File]::Exists($candidate) -or [System.IO.Directory]::Exists($candidate)) -and
                $seenExtra.Add($candidate)) {
                $extraTargets.Add($candidate)
            }
        }
    }
    foreach ($extra in @($ExtraPaths)) {
        if ([string]::IsNullOrWhiteSpace($extra)) { continue }
        $extraFull = Resolve-CheckedPath $extra
        if ($seenExtra.Add($extraFull)) { $extraTargets.Add($extraFull) }
    }

    $extraFileCount = 0
    foreach ($extraFull in $extraTargets) {
        $leaf = [System.IO.Path]::GetFileName($extraFull.TrimEnd([char[]]@('\', '/')))
        if ([string]::IsNullOrEmpty($leaf)) { $leaf = $extraFull }
        $attributes = [System.IO.File]::GetAttributes($extraFull)
        $isDirectory = (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0)
        if ($isDirectory) {
            Test-AclObject -LiteralPath $extraFull -Label "extra directory '$leaf'" -ExpectDirectory $true | Out-Null
            foreach ($entry in @(Get-ChildItem -LiteralPath $extraFull -Force -ErrorAction Stop | Sort-Object Name)) {
                $entryLabel = "extra file '$($entry.Name)'"
                if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    Write-Problem "extra directory '$leaf' contains a reparse point entry: $($entry.Name)"
                    continue
                }
                if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                    Write-Problem "unexpected subdirectory in extra directory '$leaf': $($entry.Name)"
                    continue
                }
                Test-AclObject -LiteralPath $entry.FullName -Label $entryLabel -ExpectDirectory $false | Out-Null
                $extraFileCount++
            }
        }
        else {
            Test-AclObject -LiteralPath $extraFull -Label "extra file '$leaf'" -ExpectDirectory $false | Out-Null
            $extraFileCount++
        }
    }

    Exit-IfFailed
    Write-Host ("IPC ACL check passed: directory and {0} file(s) are owner SYSTEM/Administrators with protected admin-only DACLs." -f $fileCount) -ForegroundColor Green
    Write-Host ("Admin-only config/log check passed: {0} extra target(s), {1} file(s) checked." -f $extraTargets.Count, $extraFileCount) -ForegroundColor Green
    exit 0
}
catch [System.UnauthorizedAccessException] {
    Write-Host "Access denied while reading IPC ACLs: $($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host 'Run this script from an elevated administrator PowerShell.' -ForegroundColor Yellow
    exit 2
}
catch {
    Write-Host "IPC ACL check FAILED: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
