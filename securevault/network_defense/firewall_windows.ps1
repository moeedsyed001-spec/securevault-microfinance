<#
.SYNOPSIS
    SecureVault Micro-Finance — Windows Defender Firewall Default-Deny Policy
.DESCRIPTION
    Applies the least-privilege, default-deny inbound firewall rules for the
    SecureVault server (10.0.0.10) on Windows hosts, matching the project's
    3-machine office network architecture.
    Run in an elevated PowerShell prompt with -Apply to execute, or without
    -Apply for a safe dry-run preview.
#>
param(
    [switch]$Apply
)

$Rules = @(
    @{
        DisplayName   = "SecureVault - Allow HTTPS 443/8443 (Office LAN)"
        Direction     = "Inbound"
        Action        = "Allow"
        Protocol      = "TCP"
        LocalPort     = @("443", "8443")
        RemoteAddress = @("10.0.0.0/24", "127.0.0.1")
    },
    @{
        DisplayName   = "SecureVault - Allow SSH 22 (IT Workstation Only)"
        Direction     = "Inbound"
        Action        = "Allow"
        Protocol      = "TCP"
        LocalPort     = "22"
        RemoteAddress = "10.0.0.12"
    },
    @{
        DisplayName   = "SecureVault - Block External Database 5432"
        Direction     = "Inbound"
        Action        = "Block"
        Protocol      = "TCP"
        LocalPort     = "5432"
        RemoteAddress = "Any"
    },
    @{
        DisplayName   = "SecureVault - Block Cleartext HTTP 80"
        Direction     = "Inbound"
        Action        = "Block"
        Protocol      = "TCP"
        LocalPort     = "80"
        RemoteAddress = "Any"
    }
)

if (-not $Apply) {
    Write-Host "[DRY-RUN] Previewing SecureVault Windows Firewall Policy (pass -Apply as Admin to enforce):" -ForegroundColor Cyan
    Write-Host "  Default Inbound Policy: Block (Domain, Private, Public)"
    foreach ($r in $Rules) {
        Write-Host ("  - {0} | {1} | TCP {2} | From: {3}" -f $r.DisplayName, $r.Action, ($r.LocalPort -join ","), ($r.RemoteAddress -join ","))
    }
    exit 0
}

Write-Host "[*] Enforcing default-deny inbound policy across all Windows Firewall profiles..." -ForegroundColor Yellow
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow

foreach ($r in $Rules) {
    Get-NetFirewallRule -DisplayName $r.DisplayName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule `
        -DisplayName $r.DisplayName `
        -Direction $r.Direction `
        -Action $r.Action `
        -Protocol $r.Protocol `
        -LocalPort $r.LocalPort `
        -RemoteAddress $r.RemoteAddress | Out-Null
    Write-Host ("[+] Applied: {0}" -f $r.DisplayName) -ForegroundColor Green
}

Write-Host "[+] SecureVault Windows Firewall policy is active." -ForegroundColor Green
