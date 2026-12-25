<#
.SYNOPSIS
    Append one directory to the persistent User or Machine PATH, keeping the rest intact.

.DESCRIPTION
    Called by the NSIS installers. NSIS strings are limited to 1024 characters and
    ReadRegStr returns an empty string for a longer value, so an installer that edits PATH
    itself replaces a long PATH with its own directory. This script reads the raw
    (unexpanded) value, appends the entry when absent, and writes it back as REG_EXPAND_SZ
    so `%SystemRoot%`-style entries stay unexpanded. The caller broadcasts WM_SETTINGCHANGE.
#>
param(
    [Parameter(Mandatory)][ValidateSet('User', 'Machine')][string]$Scope,
    [Parameter(Mandatory)][string]$Entry
)

$ErrorActionPreference = "Stop"

if ($Scope -eq 'Machine') {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
}
else {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
}
if ($null -eq $key) { throw "Cannot open the $Scope environment registry key" }

try {
    $current = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $target = $Entry.TrimEnd('\')
    $entries = @($current -split ';' | Where-Object { $_ })
    if (-not ($entries | Where-Object { $_.TrimEnd('\') -eq $target })) {
        $new = (@($entries) + $Entry) -join ';'
        $key.SetValue('Path', $new, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    }
}
finally {
    $key.Dispose()
}
