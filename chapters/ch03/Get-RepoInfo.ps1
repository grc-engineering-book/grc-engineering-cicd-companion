<#
.SYNOPSIS
  Print security-relevant metadata for one GitHub repository.
.EXAMPLE
  PS> ./Get-RepoInfo.ps1 -Repository northgate-demo/claims-ingest
.NOTES
  Reads an optional token from $env:GITHUB_TOKEN. Requires PowerShell 7.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [ValidatePattern('^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$')]
  [string]$Repository
)

$ErrorActionPreference = 'Stop'
$api = if ($env:GITHUB_API_URL) { $env:GITHUB_API_URL.TrimEnd('/') } else { 'https://api.github.com' }
$headers = @{
  'Accept'               = 'application/vnd.github+json'
  'X-GitHub-Api-Version' = '2022-11-28'
}
if ($env:GITHUB_TOKEN) { $headers['Authorization'] = "Bearer $($env:GITHUB_TOKEN)" }

try {
  $repo = Invoke-RestMethod -Uri "$api/repos/$Repository" -Headers $headers -TimeoutSec 15
} catch {
  Write-Error "Request for $Repository failed: $($_.Exception.Message)"
  exit 1
}

[pscustomobject]@{
  Repository     = $repo.full_name
  Visibility     = $repo.visibility
  DefaultBranch  = $repo.default_branch
  Archived       = $repo.archived
  LastPush       = $repo.pushed_at
  SecretScanning = $repo.security_and_analysis.secret_scanning.status
  PushProtection = $repo.security_and_analysis.secret_scanning_push_protection.status
}
