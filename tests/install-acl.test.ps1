param()
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Negative/positive fixture tests for scripts/install-local.ps1 and scripts/verify-install-acl.ps1.
# Runs without elevation in a Medium session against synthetic temp fixtures. It never writes to
# C:\Program Files\UnlockServer, C:\ProgramData\UnlockServer, the registry, or Task Scheduler.
# Positive administrator install/ACL verification remains unverified in a Medium session.

$root = Split-Path $PSScriptRoot -Parent
$installScript = Join-Path $root 'scripts\install-local.ps1'
$verifyScript = Join-Path $root 'scripts\verify-install-acl.ps1'
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('unlock-install-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $tempRoot | Out-Null

$script:Passed = 0
$script:Failures = New-Object System.Collections.Generic.List[string]
$script:Junctions = New-Object System.Collections.Generic.List[string]
$script:Allowlist = @(
    'UnlockServer.exe',
    'UnlockServer.exe.config',
    'UnlockServer.Provider.dll',
    'InTheHand.Net.Bluetooth.dll',
    'Interop.TaskScheduler.dll',
    'System.Runtime.WindowsRuntime.dll',
    'Windows.winmd'
)
$script:ReadmeName = '使用说明.txt'
$script:ManifestName = 'SHA256SUMS.txt'
$script:SystemSid = 'S-1-5-18'
$script:AdminsSid = 'S-1-5-32-544'
$script:UsersSid = 'S-1-5-32-545'

function Assert-True {
    param([bool]$Condition, [string]$Name, [string]$Detail = '')
    if ($Condition) {
        $script:Passed++
        Write-Host "PASS: $Name"
    } else {
        $script:Failures.Add("$Name :: $Detail")
        Write-Host "FAIL: $Name :: $Detail" -ForegroundColor Red
    }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$Name, [string]$Pattern = '')
    $threw = $false
    $message = ''
    try { & $Action | Out-Null }
    catch { $threw = $true; $message = $_.Exception.Message }
    if (-not $threw) {
        Assert-True $false $Name 'expected an exception but none was thrown'
        return
    }
    if ($Pattern -and ($message -notmatch $Pattern)) {
        Assert-True $false $Name "exception message did not match /$Pattern/: $message"
        return
    }
    Assert-True $true $Name
}

function Assert-NoThrow {
    param([scriptblock]$Action, [string]$Name)
    try { & $Action | Out-Null; Assert-True $true $Name }
    catch { Assert-True $false $Name $_.Exception.Message }
}

function Get-Sha256Hex {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function New-Stage {
    param([string]$Name = ('stage-' + [guid]::NewGuid().ToString('N')), [switch]$NoManifest, [switch]$NoReadme)
    $stage = Join-Path $tempRoot $Name
    New-Item -ItemType Directory -Force $stage | Out-Null
    foreach ($file in $script:Allowlist) {
        [System.IO.File]::WriteAllText((Join-Path $stage $file), "synthetic-$file", [System.Text.Encoding]::UTF8)
    }
    if (-not $NoReadme) {
        [System.IO.File]::WriteAllText((Join-Path $stage $script:ReadmeName), 'synthetic readme', [System.Text.Encoding]::UTF8)
    }
    if (-not $NoManifest) {
        $manifestFiles = @($script:Allowlist)
        if (-not $NoReadme) { $manifestFiles += $script:ReadmeName }
        $lines = foreach ($file in $manifestFiles) {
            "$(Get-Sha256Hex (Join-Path $stage $file))  $file"
        }
        [System.IO.File]::WriteAllText((Join-Path $stage $script:ManifestName),
            (($lines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    }
    return $stage
}

function Write-Manifest {
    param([string]$Stage, [string[]]$Files)
    $lines = foreach ($file in $Files) {
        "$(Get-Sha256Hex (Join-Path $Stage $file))  $file"
    }
    [System.IO.File]::WriteAllText((Join-Path $Stage $script:ManifestName),
        (($lines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
}

function New-Junction {
    param([string]$Link, [string]$Target)
    & cmd.exe /c mklink /J $Link $Target | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to create junction fixture: $Link -> $Target" }
    $script:Junctions.Add($Link)
}

function Invoke-PowerShellFile {
    param([string]$Script, [string[]]$Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Script @Arguments 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return @{ ExitCode = $exitCode; Output = $output }
}

function Invoke-VerifyCore {
    param([string]$FixtureInstall, [string]$FixtureData)
    $env:UNLOCK_VERIFY_TEST_INSTALL = $FixtureInstall
    $env:UNLOCK_VERIFY_TEST_DATA = $FixtureData
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $escaped = $verifyScript.Replace("'", "''")
        $command = "& { . '$escaped' -InstallDir 'x' -DataDir 'x'; " +
            "`$c = Invoke-VerifyInstallAcl -InstallDirPath `$env:UNLOCK_VERIFY_TEST_INSTALL " +
            "-DataDirPath `$env:UNLOCK_VERIFY_TEST_DATA -SkipAdministratorCheck; exit `$c }"
        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $command 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
        Remove-Item Env:UNLOCK_VERIFY_TEST_INSTALL -ErrorAction SilentlyContinue
        Remove-Item Env:UNLOCK_VERIFY_TEST_DATA -ErrorAction SilentlyContinue
    }
    return @{ ExitCode = $exitCode; Output = $output }
}

function Reset-VerifyState {
    $script:Problems = 0
    $script:AccessDenied = $false
}

function New-TestAcl {
    param([bool]$IsDirectory, [bool]$Protected, [object[]]$Rules)
    if ($IsDirectory) { $acl = New-Object System.Security.AccessControl.DirectorySecurity }
    else { $acl = New-Object System.Security.AccessControl.FileSecurity }
    $acl.SetAccessRuleProtection($Protected, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    if ($IsDirectory) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }
    foreach ($spec in $Rules) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($spec[0])),
            [System.Security.AccessControl.FileSystemRights]$spec[1],
            $inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    return $acl
}

try {
    if (-not (Test-Path -LiteralPath $installScript)) { throw "Missing script: $installScript" }
    if (-not (Test-Path -LiteralPath $verifyScript)) { throw "Missing script: $verifyScript" }

    # Dot-source only defines functions; the main body is guarded by InvocationName -ne '.'.
    . $installScript -SourceDir 'dummy'
    . $verifyScript -InstallDir 'dummy' -DataDir 'dummy'

    # --- install-local source validation ---
    $stage = New-Stage -Name 'stage-valid'
    $hashes = $null
    try { $hashes = Install-AssertSource -SourceDir $stage } catch { }
    Assert-True ($null -ne $hashes -and $hashes.Count -eq $script:Allowlist.Count -and $hashes.ContainsKey('UnlockServer.exe')) `
        'Install-AssertSource accepts a valid portable stage with SHA256SUMS.txt' ("hashes=" + $hashes)

    $realStage = Join-Path $root 'dist\UnlockServer-2.5.0.0-portable'
    if (Test-Path -LiteralPath $realStage -PathType Container) {
        $realHashes = $null
        try { $realHashes = Install-AssertSource -SourceDir $realStage } catch { }
        Assert-True ($null -ne $realHashes -and $realHashes.Count -eq $script:Allowlist.Count) `
            'Install-AssertSource accepts the D1 portable stage (root-level layout + SHA256SUMS.txt)' ("stage=$realStage")
    }

    $noManifest = New-Stage -Name 'stage-no-manifest' -NoManifest
    Assert-NoThrow { Install-AssertSource -SourceDir $noManifest } 'Install-AssertSource permits missing optional SHA256SUMS.txt'

    $missing = New-Stage -Name 'stage-missing'
    Remove-Item -LiteralPath (Join-Path $missing 'Windows.winmd') -Force
    Write-Manifest $missing @($script:Allowlist | Where-Object { $_ -ne 'Windows.winmd' })
    Assert-Throws { Install-AssertSource -SourceDir $missing } 'Install-AssertSource rejects missing required allowlist file' 'missing required allowlist file'

    $forbiddenDevices = New-Stage -Name 'stage-devices'
    Set-Content -LiteralPath (Join-Path $forbiddenDevices 'devices.json') -Value '[]' -Encoding ASCII
    Assert-Throws { Install-AssertSource -SourceDir $forbiddenDevices } 'Install-AssertSource rejects devices.json in source' 'forbidden.*devices\.json'

    $forbiddenIni = New-Stage -Name 'stage-ini'
    Set-Content -LiteralPath (Join-Path $forbiddenIni 'unlockserver.ini') -Value 'x' -Encoding ASCII
    Assert-Throws { Install-AssertSource -SourceDir $forbiddenIni } 'Install-AssertSource rejects unlockserver.ini in source' 'forbidden.*unlockserver\.ini'

    $forbiddenLog = New-Stage -Name 'stage-log'
    Set-Content -LiteralPath (Join-Path $forbiddenLog 'provider.log') -Value 'x' -Encoding ASCII
    Assert-Throws { Install-AssertSource -SourceDir $forbiddenLog } 'Install-AssertSource rejects *.log in source' 'forbidden.*provider\.log'

    $forbiddenCred = New-Stage -Name 'stage-cred'
    Set-Content -LiteralPath (Join-Path $forbiddenCred 'local.cred') -Value 'x' -Encoding ASCII
    Assert-Throws { Install-AssertSource -SourceDir $forbiddenCred } 'Install-AssertSource rejects local.cred in source' 'forbidden'

    $tampered = New-Stage -Name 'stage-tampered'
    [System.IO.File]::AppendAllText((Join-Path $tampered 'UnlockServer.exe'), 'tamper')
    Assert-Throws { Install-AssertSource -SourceDir $tampered } 'Install-AssertSource rejects file tampered against SHA256SUMS.txt' 'hash mismatch'

    $manifestMissing = New-Stage -Name 'stage-manifest-missing'
    Write-Manifest $manifestMissing @($script:Allowlist | Where-Object { $_ -ne 'UnlockServer.Provider.dll' })
    Assert-Throws { Install-AssertSource -SourceDir $manifestMissing } 'Install-AssertSource rejects manifest missing a required file' 'missing required file'

    $manifestMalformed = New-Stage -Name 'stage-manifest-malformed'
    $manifestPath = Join-Path $manifestMalformed $script:ManifestName
    $manifestText = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)
    $manifestText = $manifestText -replace '(?m)^[0-9A-F]{64}  UnlockServer\.exe', 'not-a-hash  UnlockServer.exe'
    [System.IO.File]::WriteAllText($manifestPath, $manifestText, (New-Object System.Text.UTF8Encoding($false)))
    Assert-Throws { Install-AssertSource -SourceDir $manifestMalformed } 'Install-AssertSource rejects malformed SHA256SUMS.txt line' 'invalid line'

    $extraFile = New-Stage -Name 'stage-extra'
    Set-Content -LiteralPath (Join-Path $extraFile 'extra.dll') -Value 'x' -Encoding ASCII
    Assert-Throws { Install-AssertSource -SourceDir $extraFile } 'Install-AssertSource rejects unexpected extra file' 'unexpected file'

    $subdirStage = New-Stage -Name 'stage-subdir'
    New-Item -ItemType Directory -Path (Join-Path $subdirStage 'nested') | Out-Null
    Assert-Throws { Install-AssertSource -SourceDir $subdirStage } 'Install-AssertSource rejects subdirectories' 'directories'

    $junctionTarget = New-Stage -Name 'stage-junction-target'
    $junctionSource = Join-Path $tempRoot 'stage-junction-link'
    New-Junction -Link $junctionSource -Target $junctionTarget
    Assert-Throws { Install-AssertSource -SourceDir $junctionSource } 'Install-AssertSource rejects a reparse-point source directory' 'reparse'

    # --- install-local path and ACL helpers ---
    $tempProblem = Install-GetTrustedPathProblem -Path $stage
    Assert-True ($null -ne $tempProblem -and $tempProblem -match 'trusted install root') `
        'Install-GetTrustedPathProblem rejects temp install directory' ("problem=$tempProblem")
    $traversalProblem = Install-GetTrustedPathProblem -Path 'C:\Program Files\UnlockServer\..\..\Users\evil\UnlockServer'
    Assert-True ($null -ne $traversalProblem -and $traversalProblem -match 'trusted install root') `
        'Install-GetTrustedPathProblem rejects traversal out of Program Files' ("problem=$traversalProblem")
    $prefixProblem = Install-GetTrustedPathProblem -Path 'C:\Program Files Evil\UnlockServer'
    Assert-True ($null -ne $prefixProblem) 'Install-GetTrustedPathProblem rejects prefix without separator boundary' ("problem=$prefixProblem")
    $uncProblem = Install-GetTrustedPathProblem -Path '\\localhost\c$\Program Files\UnlockServer'
    Assert-True ($null -ne $uncProblem) 'Install-GetTrustedPathProblem rejects UNC path' ("problem=$uncProblem")
    $defaultProblem = Install-GetTrustedPathProblem -Path (Join-Path $env:ProgramFiles 'UnlockServer')
    Assert-True ($null -eq $defaultProblem) 'Install-GetTrustedPathProblem accepts default Program Files install directory' ("problem=$defaultProblem")

    $programFilesRoot = Install-NormalizePath -Path $env:ProgramFiles -Label 'ProgramFiles'
    $windowsRoot = Install-NormalizePath -Path $env:WINDIR -Label 'Windows'
    $rootProblem = Install-GetTrustedPathProblem -Path $programFilesRoot
    Assert-True ($null -ne $rootProblem -and $rootProblem -match 'trusted root itself') `
        'Install-GetTrustedPathProblem rejects InstallDir equal to Program Files root' ("problem=$rootProblem")
    $winRootProblem = Install-GetTrustedPathProblem -Path $windowsRoot
    Assert-True ($null -ne $winRootProblem -and $winRootProblem -match 'trusted root itself') `
        'Install-GetTrustedPathProblem rejects InstallDir equal to Windows root' ("problem=$winRootProblem")
    $system32Problem = Install-GetTrustedPathProblem -Path (Join-Path $windowsRoot 'System32')
    Assert-True ($null -ne $system32Problem -and $system32Problem -match 'shared Windows') `
        'Install-GetTrustedPathProblem rejects C:\Windows\System32' ("problem=$system32Problem")
    $wow64Problem = Install-GetTrustedPathProblem -Path (Join-Path $windowsRoot 'SysWOW64')
    Assert-True ($null -ne $wow64Problem -and $wow64Problem -match 'shared Windows') `
        'Install-GetTrustedPathProblem rejects C:\Windows\SysWOW64' ("problem=$wow64Problem")
    $commonFilesProblem = Install-GetTrustedPathProblem -Path (Join-Path $programFilesRoot 'Common Files')
    Assert-True ($null -ne $commonFilesProblem -and $commonFilesProblem -match 'shared Program Files') `
        'Install-GetTrustedPathProblem rejects Program Files\Common Files' ("problem=$commonFilesProblem")
    $customSubdirProblem = Install-GetTrustedPathProblem -Path (Join-Path $programFilesRoot 'CustomUnlock')
    Assert-True ($null -eq $customSubdirProblem) 'Install-GetTrustedPathProblem accepts dedicated Program Files subdirectory' ("problem=$customSubdirProblem")

    # --- source staging verification and cleanup helpers (pure temp fixtures) ---
    $stageSource = New-Stage -Name 'stage-source-staging'
    $stageHashes = Install-AssertSource -SourceDir $stageSource
    $stagingDir = Join-Path $tempRoot 'staging-valid'
    New-Item -ItemType Directory -Path $stagingDir | Out-Null
    Assert-NoThrow { Install-StageSourceFiles -SourceFull $stageSource -StagingFull $stagingDir -ExpectedHashes $stageHashes } `
        'Install-StageSourceFiles copies and verifies all allowlist files against baseline hashes'
    Assert-True (@(Get-ChildItem -LiteralPath $stagingDir -Force).Count -eq $script:Allowlist.Count) `
        'Install-StageSourceFiles produced exactly the allowlist files in staging' ''
    Install-RemoveStaging -StagingFull $stagingDir
    Assert-True (-not (Test-Path -LiteralPath $stagingDir)) 'Install-RemoveStaging removes staging directory' ''

    $tamperStageSource = New-Stage -Name 'stage-source-tamper'
    $tamperHashes = Install-AssertSource -SourceDir $tamperStageSource
    [System.IO.File]::AppendAllText((Join-Path $tamperStageSource 'UnlockServer.exe'), 'swapped-after-validation')
    $tamperStaging = Join-Path $tempRoot 'staging-tamper'
    New-Item -ItemType Directory -Path $tamperStaging | Out-Null
    Assert-Throws { Install-StageSourceFiles -SourceFull $tamperStageSource -StagingFull $tamperStaging -ExpectedHashes $tamperHashes } `
        'Install-StageSourceFiles rejects a source file replaced after hash validation' 'Staged hash mismatch'
    Install-RemoveStaging -StagingFull $tamperStaging
    Assert-True (-not (Test-Path -LiteralPath $tamperStaging)) 'Install-RemoveStaging cleans up after staged hash mismatch' ''

    $missingStageSource = New-Stage -Name 'stage-source-missing'
    $missingStageHashes = Install-AssertSource -SourceDir $missingStageSource
    Remove-Item -LiteralPath (Join-Path $missingStageSource 'Windows.winmd') -Force
    $missingStaging = Join-Path $tempRoot 'staging-missing'
    New-Item -ItemType Directory -Path $missingStaging | Out-Null
    Assert-Throws { Install-StageSourceFiles -SourceFull $missingStageSource -StagingFull $missingStaging -ExpectedHashes $missingStageHashes } `
        'Install-StageSourceFiles rejects a missing source file during staging' 'Failed to stage'
    Install-RemoveStaging -StagingFull $missingStaging
    Assert-True (-not (Test-Path -LiteralPath $missingStaging)) 'Install-RemoveStaging cleans up after staging copy failure' ''

    $installAcl = Install-NewInstallDirAcl -Directory 'fixture'
    $rules = @($installAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    $writeReason = Install-GetUntrustedWriteReason -Acl $installAcl
    Assert-True ($installAcl.AreAccessRulesProtected -and $null -eq $writeReason -and $rules.Count -eq 3) `
        'Install-NewInstallDirAcl builds protected SYSTEM/Administrators FullControl + Users ReadAndExecute DACL' ("rules=$($rules.Count) reason=$writeReason")
    Assert-NoThrow {
        Install-TestInstallDirAcl -Acl $installAcl -OwnerSid $script:AdminsSid -IsProtected ([bool]$installAcl.AreAccessRulesProtected) -Label 'fixture'
    } 'Install-TestInstallDirAcl accepts protected admin-write-only directory DACL'
    Assert-Throws {
        Install-TestInstallDirAcl -Acl $installAcl -OwnerSid 'S-1-5-21-1-2-3-1001' -IsProtected ([bool]$installAcl.AreAccessRulesProtected) -Label 'fixture'
    } 'Install-TestInstallDirAcl rejects untrusted directory owner' 'owner is not trusted'
    Assert-Throws {
        Install-TestInstallDirAcl -Acl $installAcl -OwnerSid $script:AdminsSid -IsProtected $false -Label 'fixture'
    } 'Install-TestInstallDirAcl rejects unprotected directory DACL' 'not protected'

    $userWritableAcl = New-TestAcl -IsDirectory $true -Protected $true -Rules @(
        @($script:SystemSid, 'FullControl'),
        @($script:AdminsSid, 'FullControl'),
        @($script:UsersSid, 'Modify'))
    $userWriteReason = Install-GetUntrustedWriteReason -Acl $userWritableAcl
    Assert-True ($null -ne $userWriteReason -and $userWriteReason -match 'S-1-5-32-545') `
        'Install-GetUntrustedWriteReason detects Users write permission' ("reason=$userWriteReason")
    Assert-Throws {
        Install-TestInstallDirAcl -Acl $userWritableAcl -OwnerSid $script:AdminsSid -IsProtected ([bool]$userWritableAcl.AreAccessRulesProtected) -Label 'fixture'
    } 'Install-TestInstallDirAcl rejects directory with Users write permission' 'Users|S-1-5-32-545'

    $adminOnlyAcl = Install-NewAdminOnlyAcl -IsDirectory $false
    Assert-NoThrow {
        Install-TestAdminOnlyAcl -Acl $adminOnlyAcl -OwnerSid $script:AdminsSid -IsProtected ([bool]$adminOnlyAcl.AreAccessRulesProtected) -Label 'fixture'
    } 'Install-TestAdminOnlyAcl accepts protected SYSTEM/Administrators-only DACL'
    Assert-Throws {
        Install-TestAdminOnlyAcl -Acl $installAcl -OwnerSid $script:AdminsSid -IsProtected ([bool]$installAcl.AreAccessRulesProtected) -Label 'fixture'
    } 'Install-TestAdminOnlyAcl rejects Users ReadAndExecute ACE' 'non-administrator SID'

    $runtimeAcl = Install-NewRuntimeFileAcl
    $runtimeWrite = Install-GetUntrustedWriteReason -Acl $runtimeAcl
    Assert-True ($null -eq $runtimeWrite) 'Install-NewRuntimeFileAcl has no non-admin write rights' ("reason=$runtimeWrite")

    # --- install-local normal invocation in Medium session refuses before writing ---
    $targetNotCreated = Join-Path $tempRoot 'must-not-be-created'
    $result = Invoke-PowerShellFile $installScript @('-SourceDir', $stage, '-InstallDir', $targetNotCreated)
    Assert-True ($result.ExitCode -ne 0 -and $result.Output -match 'Administrator privileges are required' -and
        -not (Test-Path -LiteralPath $targetNotCreated)) `
        'install-local.ps1 rejects non-elevated invocation without writing target' ("exit=$($result.ExitCode) output=$($result.Output)")

    # --- verify-install-acl pure path/ACL helpers ---
    $taskOk = Verify-GetSubpathProblem -ActionPath (Join-Path $env:ProgramFiles 'UnlockServer\UnlockServer.exe') `
        -InstallDir (Join-Path $env:ProgramFiles 'UnlockServer') -Label 'task'
    Assert-True ($null -eq $taskOk) 'Verify-GetSubpathProblem accepts action under Program Files InstallDir' ("problem=$taskOk")

    $taskWrongDir = Verify-GetSubpathProblem -ActionPath (Join-Path $env:ProgramFiles 'Other\UnlockServer.exe') `
        -InstallDir (Join-Path $env:ProgramFiles 'UnlockServer') -Label 'task'
    Assert-True ($null -ne $taskWrongDir -and $taskWrongDir -match 'not under InstallDir') `
        'Verify-GetSubpathProblem rejects task action outside InstallDir' ("problem=$taskWrongDir")

    $taskOldDrive = Verify-GetSubpathProblem -ActionPath 'D:\UnlockServer\UnlockServer.exe' -InstallDir 'D:\UnlockServer' -Label 'task'
    Assert-True ($null -ne $taskOldDrive -and $taskOldDrive -match 'trusted') `
        'Verify-GetSubpathProblem rejects legacy D:\ user-writable action path' ("problem=$taskOldDrive")

    $tempFixture = New-Stage -Name 'verify-fixture'
    $taskTemp = Verify-GetSubpathProblem -ActionPath (Join-Path $tempFixture 'UnlockServer.exe') -InstallDir $tempFixture -Label 'task'
    Assert-True ($null -ne $taskTemp -and $taskTemp -match 'trusted') `
        'Verify-GetSubpathProblem rejects temp user-writable task action' ("problem=$taskTemp")

    $taskEnv = Verify-GetSubpathProblem -ActionPath '%TEMP%\UnlockServer.exe' -InstallDir (Join-Path $env:ProgramFiles 'UnlockServer') -Label 'task'
    Assert-True ($null -ne $taskEnv -and $taskEnv -match 'unexpanded environment') `
        'Verify-GetSubpathProblem rejects unexpanded environment path' ("problem=$taskEnv")

    $verifyRootProblems = @(Verify-GetPathProblems -Path $programFilesRoot)
    Assert-True ($verifyRootProblems.Count -gt 0 -and (($verifyRootProblems -join '; ') -match 'trusted root itself')) `
        'Verify-GetPathProblems rejects InstallDir equal to Program Files root' ("problems=$($verifyRootProblems -join '; ')")
    $verifyWinProblems = @(Verify-GetPathProblems -Path $windowsRoot)
    Assert-True ($verifyWinProblems.Count -gt 0 -and (($verifyWinProblems -join '; ') -match 'trusted root itself')) `
        'Verify-GetPathProblems rejects InstallDir equal to Windows root' ("problems=$($verifyWinProblems -join '; ')")
    $verifySystem32Problems = @(Verify-GetPathProblems -Path (Join-Path $windowsRoot 'System32'))
    Assert-True ($verifySystem32Problems.Count -gt 0 -and (($verifySystem32Problems -join '; ') -match 'shared Windows')) `
        'Verify-GetPathProblems rejects C:\Windows\System32' ("problems=$($verifySystem32Problems -join '; ')")
    $verifyDefaultProblems = @(Verify-GetPathProblems -Path (Join-Path $programFilesRoot 'UnlockServer'))
    Assert-True ($verifyDefaultProblems.Count -eq 0) 'Verify-GetPathProblems accepts default Program Files\UnlockServer' ("problems=$($verifyDefaultProblems -join '; ')")

    # --- task query result classification via injected query function ---
    Reset-VerifyState
    Verify-TestTask -InstallFull $tempFixture -TaskQuery { param($name) throw (New-Object System.UnauthorizedAccessException 'denied') }
    Assert-True ($script:AccessDenied -eq $true -and $script:Problems -eq 0) `
        'Verify-TestTask treats permission query error as access-denied (exit 2 path)' "problems=$($script:Problems) denied=$($script:AccessDenied)"
    Reset-VerifyState
    Verify-TestTask -InstallFull $tempFixture -TaskQuery {
        param($name)
        throw (New-Object System.Management.Automation.ErrorRecord(
            (New-Object System.Exception 'task not found'), 'TaskNotFound',
            [System.Management.Automation.ErrorCategory]::ObjectNotFound, $name))
    }
    Assert-True ($script:AccessDenied -eq $false -and $script:Problems -eq 0) `
        'Verify-TestTask distinguishes ObjectNotFound task as absent' "problems=$($script:Problems) denied=$($script:AccessDenied)"
    Reset-VerifyState
    Verify-TestTask -InstallFull $tempFixture -TaskQuery { param($name) throw (New-Object System.InvalidOperationException 'RPC service unavailable') }
    Assert-True ($script:AccessDenied -eq $false -and $script:Problems -eq 1) `
        'Verify-TestTask treats generic/RPC query error as failure (not absent)' "problems=$($script:Problems) denied=$($script:AccessDenied)"
    Reset-VerifyState
    Verify-TestTask -InstallFull $tempFixture -TaskQuery {
        param($name)
        [pscustomobject]@{ Actions = @([pscustomobject]@{ Execute = (Join-Path $tempFixture 'UnlockServer.exe') }) }
    }
    Assert-True ($script:AccessDenied -eq $false -and $script:Problems -eq 1) `
        'Verify-TestTask checks actions returned by query (rejects temp user-writable action)' "problems=$($script:Problems) denied=$($script:AccessDenied)"
    Reset-VerifyState

    $verifyAdminOnly = New-TestAcl -IsDirectory $false -Protected $true -Rules @(
        @($script:SystemSid, 'FullControl'),
        @($script:AdminsSid, 'FullControl'))
    $problems = @(Verify-GetAdminOnlyProblems -Acl $verifyAdminOnly -OwnerSid $script:AdminsSid -IsProtected ([bool]$verifyAdminOnly.AreAccessRulesProtected) -Label 'fixture')
    Assert-True ($problems.Count -eq 0) 'Verify-GetAdminOnlyProblems accepts protected SYSTEM/Administrators-only DACL' ("problems=$($problems -join '; ')")

    $verifyUserRead = New-TestAcl -IsDirectory $false -Protected $true -Rules @(
        @($script:SystemSid, 'FullControl'),
        @($script:AdminsSid, 'FullControl'),
        @($script:UsersSid, 'Read'))
    $problems = @(Verify-GetAdminOnlyProblems -Acl $verifyUserRead -OwnerSid $script:AdminsSid -IsProtected ([bool]$verifyUserRead.AreAccessRulesProtected) -Label 'fixture')
    Assert-True ($problems.Count -gt 0 -and (($problems -join '; ') -match 'non-admin S-1-5-32-545 has an Allow ACE')) `
        'Verify-GetAdminOnlyProblems rejects non-admin read ACE' ("problems=$($problems -join '; ')")

    $verifyUnprotected = New-TestAcl -IsDirectory $false -Protected $false -Rules @(
        @($script:SystemSid, 'FullControl'),
        @($script:AdminsSid, 'FullControl'))
    $problems = @(Verify-GetAdminOnlyProblems -Acl $verifyUnprotected -OwnerSid $script:AdminsSid -IsProtected $false -Label 'fixture')
    Assert-True ($problems.Count -gt 0 -and (($problems -join '; ') -match 'not protected')) `
        'Verify-GetAdminOnlyProblems rejects inherited/unprotected DACL' ("problems=$($problems -join '; ')")

    $problems = @(Verify-GetAdminOnlyProblems -Acl $verifyAdminOnly -OwnerSid $script:UsersSid -IsProtected $true -Label 'fixture')
    Assert-True ($problems.Count -gt 0 -and (($problems -join '; ') -match 'owner is .*expected SYSTEM/Administrators')) `
        'Verify-GetAdminOnlyProblems rejects untrusted owner' ("problems=$($problems -join '; ')")

    $verifyDirAcl = Install-NewInstallDirAcl -Directory 'fixture'
    $problems = @(Verify-GetInstallDirAclProblems -Acl $verifyDirAcl -OwnerSid $script:AdminsSid -IsProtected ([bool]$verifyDirAcl.AreAccessRulesProtected))
    Assert-True ($problems.Count -eq 0) 'Verify-GetInstallDirAclProblems accepts protected SYSTEM/Administrators FullControl + Users ReadAndExecute' ("problems=$($problems -join '; ')")

    $problems = @(Verify-GetInstallDirAclProblems -Acl $userWritableAcl -OwnerSid $script:AdminsSid -IsProtected ([bool]$userWritableAcl.AreAccessRulesProtected))
    Assert-True ($problems.Count -gt 0 -and (($problems -join '; ') -match 'non-admin S-1-5-32-545 has write')) `
        'Verify-GetInstallDirAclProblems rejects Users write permission' ("problems=$($problems -join '; ')")

    $unprotectedDirAcl = New-TestAcl -IsDirectory $true -Protected $false -Rules @(
        @($script:SystemSid, 'FullControl'),
        @($script:AdminsSid, 'FullControl'),
        @($script:UsersSid, 'ReadAndExecute'))
    $problems = @(Verify-GetInstallDirAclProblems -Acl $unprotectedDirAcl -OwnerSid $script:AdminsSid -IsProtected $false)
    Assert-True ($problems.Count -gt 0 -and (($problems -join '; ') -match 'not protected')) `
        'Verify-GetInstallDirAclProblems rejects unprotected directory DACL' ("problems=$($problems -join '; ')")

    # --- verify-install-acl integration on untrusted/permissive fixture ---
    [System.IO.File]::WriteAllText((Join-Path $tempFixture 'unlockserver.ini'), 'synthetic', [System.Text.Encoding]::ASCII)
    [System.IO.File]::WriteAllText((Join-Path $tempFixture 'devices.json'), '[]', [System.Text.Encoding]::ASCII)
    $logsDir = Join-Path $tempFixture 'Logs'
    New-Item -ItemType Directory -Path $logsDir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $logsDir 'log_synthetic.txt'), 'synthetic', [System.Text.Encoding]::ASCII)
    $missingData = Join-Path $tempRoot 'no-data-dir'

    Reset-VerifyState
    $ownerFixture = Join-Path $tempRoot 'owner-fixture.txt'
    [System.IO.File]::WriteAllText($ownerFixture, 'synthetic', [System.Text.Encoding]::ASCII)
    $requiredOut = & { Verify-TestRequiredFile -LiteralPath $ownerFixture -Label "'owner-fixture'" } 6>&1 | Out-String
    Assert-True ($script:Problems -eq 1 -and $requiredOut -match 'owner is not trusted' -and $requiredOut -notmatch '\[PASS\]') `
        'Verify-TestRequiredFile fails closed on untrusted owner and does not print PASS' ("problems=$($script:Problems) output=$requiredOut")
    Reset-VerifyState

    # Non-elevated entry must fail closed with exit 2 (never skip admin-only checks).
    $result = Invoke-PowerShellFile $verifyScript @('-InstallDir', $tempFixture, '-DataDir', $missingData)
    Assert-True ($result.ExitCode -eq 2 -and $result.Output -match 'requires administrator privileges') `
        'verify-install-acl.ps1 entry exits 2 for non-administrator' ("exit=$($result.ExitCode) output=$($result.Output)")

    # Core checks with admin gate bypassed only for Medium fixture tests (internal -SkipAdministratorCheck switch).
    $result = Invoke-VerifyCore -FixtureInstall $tempFixture -FixtureData $missingData
    Assert-True ($result.ExitCode -eq 1) 'verify-install-acl core exits 1 on untrusted fixture with permissive config/logs' ("exit=$($result.ExitCode)")
    Assert-True ($result.Output -match 'not under a trusted install root') 'verify-install-acl core reports untrusted install root'
    Assert-True ($result.Output -match "'unlockserver\.ini': .*non-admin S-1-5-.*has (write/create/delete/ACL rights|an Allow ACE)") 'verify-install-acl core reports permissive unlockserver.ini'
    Assert-True ($result.Output -match "'devices\.json': .*non-admin S-1-5-.*has (write/create/delete/ACL rights|an Allow ACE)") 'verify-install-acl core reports permissive devices.json'
    Assert-True ($result.Output -match "'Logs' directory: .*non-admin S-1-5-.*has (write/create/delete/ACL rights|an Allow ACE)") 'verify-install-acl core reports permissive Logs directory'
    Assert-True ($result.Output -match "'Logs\\log_synthetic\.txt': .*non-admin S-1-5-.*has (write/create/delete/ACL rights|an Allow ACE)") 'verify-install-acl core reports permissive log file'

    # --- verify-install-acl reports reparse point required files ---
    $reparseFixture = New-Stage -Name 'verify-reparse'
    $winmd = Join-Path $reparseFixture 'Windows.winmd'
    Remove-Item -LiteralPath $winmd -Force
    $reparseTarget = Join-Path $tempRoot 'reparse-target'
    New-Item -ItemType Directory -Path $reparseTarget | Out-Null
    New-Junction -Link $winmd -Target $reparseTarget
    $result = Invoke-VerifyCore -FixtureInstall $reparseFixture -FixtureData $missingData
    Assert-True ($result.ExitCode -eq 1 -and $result.Output -match "required file 'Windows\.winmd': reparse point is not allowed") `
        'verify-install-acl core exits 1 and reports reparse-point required file' ("exit=$($result.ExitCode)")
} finally {
    foreach ($junction in $script:Junctions) {
        if (Test-Path -LiteralPath $junction) {
            & cmd.exe /c rmdir $junction | Out-Null
        }
    }
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Passed: $($script:Passed); Failed: $($script:Failures.Count)"
if ($script:Failures.Count -gt 0) {
    foreach ($failure in $script:Failures) { Write-Host "  $failure" -ForegroundColor Red }
    exit 1
}
Write-Host 'UNVERIFIED: elevated positive install-local.ps1 run, Program Files/ProgramData ACL mutation, scheduled task registration and Provider registration runtime tests require an administrator session and were not run by this fixture script.'
exit 0
