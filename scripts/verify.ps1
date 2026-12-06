[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$attachmentExclusion = ':(exclude)attachment_parser_diff.txt'

function Invoke-ReadOnlyGit {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$GitArguments
    )

    $prevPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $rawOutput = @(& git @GitArguments 2>&1)
        $gitExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevPreference
    }
    $output = @(
        $rawOutput |
            ForEach-Object { [string]$_ } |
            Where-Object { $_ -notmatch 'LF will be replaced by CRLF the next time Git touches it' }
    )
    if ($gitExitCode -ne 0) {
        $details = $output -join [Environment]::NewLine
        throw "git $($GitArguments -join ' ') failed with exit code $gitExitCode. $details"
    }

    return $output
}

function Write-WorkingTreeSummary {
    Write-Host ''
    Write-Host '--- Git status (-sb) ---'
    $statusArguments = @('status', '-sb', '--untracked-files=all', '--', '.', $attachmentExclusion)
    $statusLines = @(Invoke-ReadOnlyGit -GitArguments $statusArguments)
    if ($statusLines.Count -eq 0) {
        Write-Host '(clean; protected attachment file excluded)'
    } else {
        $statusLines | ForEach-Object { Write-Host $_ }
    }

    $stagedArguments = @('diff', '--cached', '--name-only', '--', '.', $attachmentExclusion)
    $unstagedArguments = @('diff', '--name-only', '--', '.', $attachmentExclusion)
    $untrackedArguments = @('ls-files', '--others', '--exclude-standard', '--', '.', $attachmentExclusion)
    $staged = @(Invoke-ReadOnlyGit -GitArguments $stagedArguments)
    $unstaged = @(Invoke-ReadOnlyGit -GitArguments $unstagedArguments)
    $untracked = @(Invoke-ReadOnlyGit -GitArguments $untrackedArguments)

    Write-Host ''
    Write-Host '--- Staged files ---'
    if ($staged.Count -eq 0) { Write-Host '(none)' } else { $staged | ForEach-Object { Write-Host $_ } }
    Write-Host '--- Unstaged tracked files ---'
    if ($unstaged.Count -eq 0) { Write-Host '(none)' } else { $unstaged | ForEach-Object { Write-Host $_ } }
    Write-Host '--- Untracked files (protected attachment file excluded) ---'
    if ($untracked.Count -eq 0) { Write-Host '(none)' } else { $untracked | ForEach-Object { Write-Host $_ } }

    $allChangedPaths = @($staged + $unstaged + $untracked | Sort-Object -Unique)
    $protectedPaths = @('AGENTS.md', '.github/workflows/tests.yml', 'README.md', 'src/email_parser.py')
    foreach ($path in $allChangedPaths) {
        if ($protectedPaths -contains $path) {
            Write-Warning "Protected file has a pending Git change: $path"
        }
    }

    $expectedPaths = @('AGENTS.md', '.github/workflows/tests.yml', 'scripts/verify.ps1')
    foreach ($path in $allChangedPaths) {
        if ($expectedPaths -notcontains $path) {
            Write-Warning "Unexpected working-tree change detected: $path"
        }
    }
}

try {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw 'Git was not found on PATH.'
    }

    $currentDirectory = [IO.Path]::GetFullPath((Get-Location).ProviderPath).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $rootOutput = @(Invoke-ReadOnlyGit -GitArguments @('rev-parse', '--show-toplevel'))
    $repositoryRoot = [IO.Path]::GetFullPath($rootOutput[0]).TrimEnd([IO.Path]::DirectorySeparatorChar)
    if ($currentDirectory -ine $repositoryRoot) {
        throw "Run this command from the repository root. Current directory: $currentDirectory; Git root: $repositoryRoot"
    }
    if ([IO.Path]::GetFileName($repositoryRoot) -ine 'Email-Threat' -or
        -not (Test-Path -LiteralPath (Join-Path $repositoryRoot 'src\email_parser.py')) -or
        -not (Test-Path -LiteralPath (Join-Path $repositoryRoot 'tests')) -or
        -not (Test-Path -LiteralPath (Join-Path $repositoryRoot 'requirements.txt'))) {
        throw 'The current Git root does not have the expected Email-Threat project structure.'
    }
    Write-Host "Email-Threat repository root verified: $repositoryRoot" -ForegroundColor Cyan

    $branchOutput = @(Invoke-ReadOnlyGit -GitArguments @('branch', '--show-current'))
    $branch = $branchOutput[0].Trim()
    if ([string]::IsNullOrWhiteSpace($branch)) {
        throw 'Could not determine the current branch (the repository may be in a detached HEAD state).'
    }
    Write-Host "Current branch: $branch" -ForegroundColor Cyan
    if ($branch -ne 'hansika-deployment' -and $branch -ne 'main') {
        Write-Warning "Expected branch hansika-deployment or main; currently on '$branch'."
    }

    $pythonPath = Join-Path $repositoryRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $pythonPath -PathType Leaf)) {
        throw "Project virtual-environment interpreter not found: $pythonPath"
    }
    Write-Host "Using project interpreter: $pythonPath" -ForegroundColor Cyan

    Write-Host ''
    Write-Host 'Running the complete unittest suite...' -ForegroundColor Cyan
    Write-Host 'HF_HUB_OFFLINE is enabled for this test run to prevent model downloads.'
    $previousHubOfflineSetting = [Environment]::GetEnvironmentVariable('HF_HUB_OFFLINE', 'Process')
    $env:HF_HUB_OFFLINE = '1'
    try {
        & $pythonPath -m unittest discover -s tests
        $testExitCode = $LASTEXITCODE
    }
    finally {
        if ($null -eq $previousHubOfflineSetting) {
            Remove-Item Env:HF_HUB_OFFLINE -ErrorAction SilentlyContinue
        } else {
            $env:HF_HUB_OFFLINE = $previousHubOfflineSetting
        }
    }
    if ($testExitCode -ne 0) {
        Write-Error "The unittest suite failed with exit code $testExitCode. Diff check was not run."
        Write-WorkingTreeSummary
        Write-Host 'FINAL FAIL: tests failed.' -ForegroundColor Red
        exit 1
    }
    Write-Host 'Full unittest suite passed.' -ForegroundColor Green

    Write-Host ''
    Write-Host 'Checking tracked changes for whitespace errors...' -ForegroundColor Cyan
    $diffOutput = @(Invoke-ReadOnlyGit -GitArguments @('diff', '--check', '--', '.', $attachmentExclusion))
    if ($diffOutput.Count -gt 0) { $diffOutput | ForEach-Object { Write-Host $_ } }
    Write-Host 'git diff --check passed.' -ForegroundColor Green

    Write-Host ''
    Write-Host 'Checking staged changes for whitespace errors...' -ForegroundColor Cyan
    $cachedDiffOutput = @(Invoke-ReadOnlyGit -GitArguments @('diff', '--cached', '--check', '--', '.', $attachmentExclusion))
    if ($cachedDiffOutput.Count -gt 0) { $cachedDiffOutput | ForEach-Object { Write-Host $_ } }
    Write-Host 'git diff --cached --check passed.' -ForegroundColor Green

    Write-WorkingTreeSummary
    Write-Host ''
    Write-Host 'FINAL PASS: repository verification completed.' -ForegroundColor Green
    exit 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    try { Write-WorkingTreeSummary } catch { Write-Warning "Could not display Git status: $($_.Exception.Message)" }
    Write-Host 'FINAL FAIL: verification could not be completed.' -ForegroundColor Red
    exit 1
}
