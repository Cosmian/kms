<#
.SYNOPSIS
    Remove one directory from the persistent User or Machine PATH.

.DESCRIPTION
    [Environment]::SetEnvironmentVariable('Path', ..., scope) rewrites the value as
    REG_SZ, freezing `%SystemRoot%`-style entries. This script reads the raw
    (unexpanded) value and writes it back as REG_EXPAND_SZ.

    Called by the NSIS uninstallers; the caller broadcasts WM_SETTINGCHANGE.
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
    if ($current) {
        $target = $Entry.TrimEnd('\')
        $kept = @($current -split ';' | Where-Object {
                $_ -and ($_.TrimEnd('\') -ne $target)
            })
        $new = $kept -join ';'
        if ($new -ne $current) {
            $key.SetValue('Path', $new, [Microsoft.Win32.RegistryValueKind]::ExpandString)
        }
    }
}
finally {
    $key.Dispose()
}
