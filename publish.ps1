# publish.ps1 - publish umbral-public to GitHub in one run.
#
# What it does, in order:
#   1  asks for a token (or takes -Token), verifies it against the API
#   2  creates the repository if it does not exist yet
#   3  sets the local commit identity
#   4  commits anything still uncommitted
#   5  pushes main with the token in the URL, then puts a clean URL back
#
# The token is never written to .git/config: it is put in the remote URL only for
# the push and removed right after, so a copied repository carries no secret.
#
# Usage:
#   .\publish.ps1                       (asks for the token)
#   .\publish.ps1 -Token ghp_xxx        (token on the command line)
#   .\publish.ps1 -DryRun               (everything except create/push)

[CmdletBinding()]
param(
    [string]$Owner = 'scandicbo7',
    [string]$Repo  = 'umbral',
    [string]$Name  = 'scandicbo7',
    [string]$Email = 'scandicboy@yandex.ru',
    [string]$Token = '',
    [switch]$DryRun,
    [switch]$Private
)

$ErrorActionPreference = 'Stop'

$repoDir = $PSScriptRoot
$description = 'UMBRAL - mapper, kernel driver (22 IOCTL) and layered overlay for ROB RUN. Sources, IL2CPP tooling, Focus and EAC write-ups. Closed because of TPM EK hardware bans.'
$topics = @('windows','kernel-driver','byovd','manual-mapping','d3d11','overlay','il2cpp','reverse-engineering','anti-cheat')

function Step($text) { Write-Host "`n[*] $text" -ForegroundColor Cyan }
function Ok($text)   { Write-Host "    [+] $text" -ForegroundColor Green }
function Warn($text) { Write-Host "    [!] $text" -ForegroundColor Yellow }

# --- 0. sanity -------------------------------------------------------------
Step 'checking the working tree'
if (-not (Test-Path (Join-Path $repoDir 'README.md'))) {
    throw "README.md not found in $repoDir - run this from the repository root"
}
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'git is not installed' }
Push-Location $repoDir
try {
    $fileCount = (Get-ChildItem -Recurse -File | Where-Object { $_.FullName -notmatch '\\\.git\\' }).Count
    Ok "repository root: $repoDir ($fileCount files)"
}
finally { Pop-Location }

# --- 1. token --------------------------------------------------------------
Step 'token'
if ($DryRun) {
    Warn 'dry run: no token needed'
}
else {
    if (-not $Token) {
        Write-Host '    paste a GitHub token with the repo scope (input is hidden):'
        $secure = Read-Host -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try   { $Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    if (-not $Token) { throw 'no token given' }

    $headers = @{
        Authorization          = "token $Token"
        'User-Agent'           = 'umbral-publish'
        Accept                 = 'application/vnd.github+json'
    }
    try {
        $me = Invoke-RestMethod -Uri 'https://api.github.com/user' -Headers $headers -Method Get
        Ok ("token belongs to " + $me.login)
    }
    catch {
        throw "token rejected by GitHub: $($_.Exception.Message)"
    }
}

# --- 2. repository ---------------------------------------------------------
Step "repository $Owner/$Repo"
if ($DryRun) {
    Warn 'dry run: not creating anything'
}
else {
    $repoUri = "https://api.github.com/repos/$Owner/$Repo"
    $exists = $false
    try {
        $null = Invoke-RestMethod -Uri $repoUri -Headers $headers -Method Get
        $exists = $true
        Ok 'repository already exists'
    }
    catch {
        $code = $null
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($code -eq 404) { Ok 'repository does not exist yet, creating' }
        else { throw "cannot query the repository: $($_.Exception.Message)" }
    }

    if (-not $exists) {
        $body = @{
            name        = $Repo
            description = $description
            private     = [bool]$Private
            has_issues  = $true
            has_wiki    = $false
            auto_init   = $false
        } | ConvertTo-Json
        try {
            $created = Invoke-RestMethod -Uri 'https://api.github.com/user/repos' -Headers $headers `
                                         -Method Post -Body $body -ContentType 'application/json'
            Ok ("created " + $created.html_url)
        }
        catch {
            throw "cannot create the repository: $($_.Exception.Message)"
        }

        # topics are a separate endpoint and a failure here must not stop the push
        $topicsBody = @{ names = $topics } | ConvertTo-Json
        try {
            $null = Invoke-RestMethod -Uri "https://api.github.com/repos/$Owner/$Repo/topics" `
                                      -Headers $headers -Method Put -Body $topicsBody -ContentType 'application/json'
            Ok ("topics set: " + ($topics -join ', '))
        }
        catch { Warn 'topics not set (does not matter for the push)' }
    }
}

# --- 3. identity -----------------------------------------------------------
Step 'commit identity'
Push-Location $repoDir
try {
    & git config user.name  $Name
    & git config user.email $Email
    Ok "$Name <$Email>"
}
finally { Pop-Location }

# --- 4. commit -------------------------------------------------------------
Step 'commit'
Push-Location $repoDir
try {
    & git add -A
    $pending = (& git status --porcelain) -join "`n"
    if ($pending.Trim()) {
        $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm'
        & git commit -q -m "Update $stamp"
        if ($LASTEXITCODE -ne 0) { throw 'commit failed' }
        Ok 'new commit made'
    }
    else {
        Ok 'nothing new to commit'
    }
    $head = (& git log -1 --format='%h %s')
    Ok "HEAD: $head"
}
finally { Pop-Location }

# --- 5. push ---------------------------------------------------------------
Step 'push'
Push-Location $repoDir
try {
    $cleanUrl = "https://github.com/$Owner/$Repo.git"
    $tokenUrl = "https://$Owner`:$Token@github.com/$Owner/$Repo.git"

    & git remote remove origin 2>$null | Out-Null
    & git remote add origin $cleanUrl
    & git branch -M main

    if ($DryRun) {
        Warn "dry run: would push to $cleanUrl"
    }
    else {
        & git remote set-url origin $tokenUrl
        & git push -u origin main
        $pushCode = $LASTEXITCODE
        # token out of the config whatever the outcome
        & git remote set-url origin $cleanUrl
        if ($pushCode -ne 0) { throw "push failed (git exit $pushCode)" }
        Ok 'pushed'
    }
}
finally { Pop-Location }

# --- 6. summary ------------------------------------------------------------
Write-Host ''
Write-Host '------------------------------------------------------------' -ForegroundColor DarkGray
if ($DryRun) {
    Write-Host '  dry run complete: nothing was created or pushed' -ForegroundColor Yellow
}
else {
    Write-Host "  repository: https://github.com/$Owner/$Repo" -ForegroundColor Green
    Write-Host '  token was used only for the push and removed from the remote URL' -ForegroundColor Green
}
Write-Host '------------------------------------------------------------' -ForegroundColor DarkGray
