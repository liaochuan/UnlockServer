[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'

# Reproducible negative fixtures for scripts/verify-ipc-acl.ps1.
# Runs without elevation against synthetic temp directories; never touches the real
# C:\ProgramData\UnlockServer directory, real credentials, or LogonUI.
# The positive admin-tightened fixture (exit 0) requires an elevated administrator
# and is intentionally not run here; it remains unverified in a Medium session.

$verify = Join-Path $PSScriptRoot 'verify-ipc-acl.ps1'
if (-not (Test-Path -LiteralPath $verify)) {
    Write-Host "Missing verify script: $verify" -ForegroundColor Yellow
    exit 2
}

$base = Join-Path ([System.IO.Path]::GetTempPath()) ('UnlockServer-AclFixtures-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$script:Failures = 0
$script:Cases = 0
$script:Junctions = New-Object System.Collections.Generic.List[string]

function Run-Case {
    param(
        [string]$Name,
        [string]$Path,
        [int]$ExpectedExit,
        [string[]]$ExpectPatterns = @(),
        [string[]]$ExtraArgs = @()
    )
    $script:Cases++
    Write-Host "===== CASE: $Name ====="
    $output = & powershell -NoProfile -ExecutionPolicy Bypass -File $verify -Path $Path @ExtraArgs 2>&1 | Out-String
    $code = $LASTEXITCODE
    Write-Host $output.TrimEnd()
    Write-Host "EXIT=$code EXPECTED=$ExpectedExit"
    if ($code -ne $ExpectedExit) {
        $script:Failures++
        Write-Host "[FAIL] case '$Name': exit $code, expected $ExpectedExit" -ForegroundColor Red
    }
    foreach ($pattern in $ExpectPatterns) {
        if ($output -notmatch $pattern) {
            $script:Failures++
            Write-Host "[FAIL] case '$Name': output did not match /$pattern/" -ForegroundColor Red
        }
    }
}

function New-FixtureDir {
    param([string]$Name)
    $path = Join-Path $base $Name
    New-Item -ItemType Directory -Path $path | Out-Null
    return $path
}

function Add-AclRule {
    param(
        [string]$Path,
        [string]$Sid,
        [string]$Rights,
        [string]$Inheritance = 'None'
    )
    $acl = Get-Acl -LiteralPath $Path
    $sidObject = New-Object System.Security.Principal.SecurityIdentifier($Sid)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $sidObject,
        [System.Security.AccessControl.FileSystemRights]$Rights,
        $Inheritance,
        'None',
        'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function New-FixtureJunction {
    param([string]$Link, [string]$Target)
    & cmd.exe /c mklink /J $Link $Target | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create junction fixture: $Link -> $Target"
    }
    $script:Junctions.Add($Link)
}

try {
    # 1. Default inherited temp directory: untrusted owner/inherited non-admin Allow ACEs.
    $defaultDir = New-FixtureDir 'default-dir'
    Run-Case -Name 'default inherited directory' -Path $defaultDir -ExpectedExit 1 -ExpectPatterns @(
        'directory: DACL is not protected \(inheritance is enabled\)',
        'directory: non-admin S-1-.* has (write/create/delete/ACL rights|an Allow ACE)'
    )

    # 2. Legacy "Users may create files" directory DACL must fail.
    $usersCreate = New-FixtureDir 'users-create'
    Add-AclRule -Path $usersCreate -Sid 'S-1-5-32-545' -Rights 'CreateFiles' -Inheritance 'ContainerInherit,ObjectInherit'
    Run-Case -Name 'Users CreateFiles on directory' -Path $usersCreate -ExpectedExit 1 -ExpectPatterns @(
        'directory: non-admin S-1-5-32-545 has write/create/delete/ACL rights'
    )

    # 3. Broad-group writable IPC/credential files must fail.
    $writableFiles = New-FixtureDir 'writable-files'
    foreach ($name in @('unlock.0.req', 'local.cred', 'provider.log')) {
        Set-Content -LiteralPath (Join-Path $writableFiles $name) -Value 'synthetic-fixture' -Encoding Ascii
    }
    Add-AclRule -Path (Join-Path $writableFiles 'unlock.0.req') -Sid 'S-1-5-32-545' -Rights 'Write'
    Add-AclRule -Path (Join-Path $writableFiles 'local.cred') -Sid 'S-1-1-0' -Rights 'Write'
    Run-Case -Name 'broad-group writable IPC files' -Path $writableFiles -ExpectedExit 1 -ExpectPatterns @(
        "file 'unlock\.0\.req': non-admin S-1-5-32-545 has write/create/delete/ACL rights",
        "file 'local\.cred': non-admin S-1-1-0 has write/create/delete/ACL rights"
    )

    # 4. Read-only non-admin ACEs (Everyone/Authenticated Users, e.g. on provider.log) must fail.
    $readOnlyDir = New-FixtureDir 'readonly-ace'
    $logFile = Join-Path $readOnlyDir 'provider.log'
    Set-Content -LiteralPath $logFile -Value 'synthetic-fixture' -Encoding Ascii
    Add-AclRule -Path $logFile -Sid 'S-1-1-0' -Rights 'Read'
    Add-AclRule -Path $logFile -Sid 'S-1-5-11' -Rights 'Read'
    Run-Case -Name 'non-admin read-only ACE on provider.log' -Path $readOnlyDir -ExpectedExit 1 -ExpectPatterns @(
        "file 'provider\.log': non-admin S-1-1-0 has an Allow ACE",
        "file 'provider\.log': non-admin S-1-5-11 has an Allow ACE"
    )

    # 5. Junction as -Path and junction in parent path chain must fail.
    $junctionTarget = New-FixtureDir 'junction-target'
    New-Item -ItemType Directory -Path (Join-Path $junctionTarget 'child') | Out-Null
    $junctionLink = Join-Path $base 'junction-link'
    New-FixtureJunction -Link $junctionLink -Target $junctionTarget
    Run-Case -Name 'directory junction as -Path' -Path $junctionLink -ExpectedExit 1 -ExpectPatterns @(
        'path chain contains a reparse point:'
    )
    Run-Case -Name 'junction in parent path chain' -Path (Join-Path $junctionLink 'child') -ExpectedExit 1 -ExpectPatterns @(
        'path chain contains a reparse point:'
    )

    # 6. Reparse point entry inside the IPC directory must fail.
    $entryLinkDir = New-FixtureDir 'entry-link-dir'
    New-FixtureJunction -Link (Join-Path $entryLinkDir 'linkdir') -Target $junctionTarget
    Run-Case -Name 'reparse point entry inside directory' -Path $entryLinkDir -ExpectedExit 1 -ExpectPatterns @(
        'IPC directory contains a reparse point entry: linkdir'
    )

    # 7. Missing path exits 2.
    Run-Case -Name 'missing path' -Path (Join-Path $base 'does-not-exist') -ExpectedExit 2 -ExpectPatterns @(
        'IPC path component not found:'
    )

    # 8. Regular file as -Path fails.
    $regularFile = Join-Path $base 'not-a-directory.txt'
    Set-Content -LiteralPath $regularFile -Value 'synthetic-fixture' -Encoding Ascii
    Run-Case -Name 'regular file as -Path' -Path $regularFile -ExpectedExit 1 -ExpectPatterns @(
        'directory: expected a directory'
    )

    # 9. Config/log files and Logs directory readable by non-admin must fail via -ExtraPaths/-InstallDirectory.
    $installFixture = New-FixtureDir 'install-fixture'
    $iniFile = Join-Path $installFixture 'unlockserver.ini'
    $devicesFile = Join-Path $installFixture 'devices.json'
    $logsDir = Join-Path $installFixture 'Logs'
    New-Item -ItemType Directory -Path $logsDir | Out-Null
    Set-Content -LiteralPath $iniFile -Value 'synthetic-fixture' -Encoding Ascii
    Set-Content -LiteralPath $devicesFile -Value '[]' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $logsDir 'log_synthetic.txt') -Value 'synthetic-fixture' -Encoding Ascii
    Add-AclRule -Path $iniFile -Sid 'S-1-5-32-545' -Rights 'Read'
    Add-AclRule -Path $devicesFile -Sid 'S-1-5-11' -Rights 'Read'
    Add-AclRule -Path $logsDir -Sid 'S-1-5-32-545' -Rights 'Read'
    Add-AclRule -Path (Join-Path $logsDir 'log_synthetic.txt') -Sid 'S-1-5-32-545' -Rights 'Read'
    Run-Case -Name 'legacy readable config/log via InstallDirectory' -Path $writableFiles -ExpectedExit 1 -ExpectPatterns @(
        "extra file 'unlockserver\.ini': non-admin S-1-5-32-545 has an Allow ACE",
        "extra file 'devices\.json': non-admin S-1-5-11 has an Allow ACE",
        "extra directory 'Logs': .*non-admin S-1-5-32-545 .*",
        "extra file 'log_synthetic\.txt': non-admin S-1-5-32-545 has an Allow ACE"
    ) -ExtraArgs @('-InstallDirectory', $installFixture)
    Run-Case -Name 'legacy readable config via ExtraPaths' -Path $writableFiles -ExpectedExit 1 -ExpectPatterns @(
        "extra file 'unlockserver\.ini': non-admin S-1-5-32-545 has an Allow ACE"
    ) -ExtraArgs @('-ExtraPaths', $iniFile)
    Run-Case -Name 'legacy readable Logs directory via ExtraPaths' -Path $writableFiles -ExpectedExit 1 -ExpectPatterns @(
        "extra directory 'Logs': non-admin S-1-5-32-545 has an Allow ACE",
        "extra file 'log_synthetic\.txt': non-admin S-1-5-32-545 has an Allow ACE"
    ) -ExtraArgs @('-ExtraPaths', $logsDir)
}
finally {
    foreach ($junction in $script:Junctions) {
        if (Test-Path -LiteralPath $junction) {
            & cmd.exe /c rmdir $junction | Out-Null
        }
    }
    if (Test-Path -LiteralPath $base) {
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($script:Failures -gt 0) {
    Write-Host "IPC ACL negative fixture tests FAILED ($($script:Failures) failure(s) across $($script:Cases) case(s))." -ForegroundColor Red
    exit 1
}
Write-Host "IPC ACL negative fixture tests passed ($($script:Cases) case(s))." -ForegroundColor Green
Write-Host 'UNVERIFIED: positive admin-tightened directory (exit 0) requires an elevated administrator session and was not run by this negative fixture script.'
exit 0
