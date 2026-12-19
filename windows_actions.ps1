param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('Inspect', 'Block', 'Allow', 'DisconnectVpn', 'RecoverVpn', 'CloseGemini', 'RemoveRules')]
    [string]$Action,
    [Parameter(Mandatory=$true)][string]$ConfigPath
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
$group = 'GeminiIpGuard.Local'
$prefix = 'GeminiIpGuard-'
$runtime = Join-Path $PSScriptRoot '.runtime'
$marker = Join-Path $runtime 'adapter-disabled.json'

function Get-GeminiPaths {
    $root = [IO.Path]::GetFullPath([string]$config.gemini_root).TrimEnd([char]92)
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw 'Gemini installation folder is missing.' }
    $paths = @(Get-ChildItem -LiteralPath $root -Filter '*.exe' -File -Recurse |
        Where-Object { $_.FullName.StartsWith($root + [char]92, [StringComparison]::OrdinalIgnoreCase) } |
        Select-Object -ExpandProperty FullName)
    if (-not $paths.Count) { throw 'No Gemini executable found.' }
    return $paths
}

function Get-RuleName([string]$Path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Path.ToLowerInvariant()))
        return $prefix + ([BitConverter]::ToString($bytes).Replace('-', '').Substring(0, 24))
    } finally { $sha.Dispose() }
}

function Set-Gate([bool]$Blocked) {
    # Firewall rules are inert while Windows Firewall is disabled. Enable the
    # standard profiles so the Gemini-only outbound gate can be enforced.
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -ErrorAction Stop | Out-Null
    $policy = New-Object -ComObject HNetCfg.FwPolicy2
    foreach ($profile in @(1, 2, 4)) {
        if (-not $policy.FirewallEnabled($profile)) { throw ('Windows Firewall profile is disabled: ' + $profile) }
    }
    $paths = @(Get-GeminiPaths)
    foreach ($path in $paths) {
        $name = Get-RuleName $path
        $rule = $null
        try { $rule = $policy.Rules.Item($name) } catch {}
        if ($null -eq $rule) {
            $rule = New-Object -ComObject HNetCfg.FWRule
            $rule.Name = $name
            $rule.Description = 'Local Gemini IP guard. Managed by gemini_ip_guard.py.'
            $rule.Grouping = $group
            $rule.ApplicationName = $path
            $rule.Direction = 2
            $rule.Action = 0
            $rule.Protocol = 256
            $rule.Profiles = 2147483647
            $rule.Enabled = $Blocked
            $policy.Rules.Add($rule)
        } else {
            if ($rule.Grouping -ne $group -or $rule.ApplicationName -ne $path -or $rule.Direction -ne 2 -or $rule.Action -ne 0) {
                throw 'A firewall rule with the same name has unexpected settings.'
            }
            $rule.Enabled = $Blocked
        }
        if ([bool]$policy.Rules.Item($name).Enabled -ne $Blocked) { throw 'Firewall rule verification failed.' }
    }
    # Include rules for versions removed since the previous update.
    foreach ($rule in @($policy.Rules)) {
        if ($rule.Grouping -eq $group -and $rule.Name.StartsWith($prefix)) { $rule.Enabled = $Blocked }
    }
    return @{ ok = $true; blocked = $Blocked; executables = $paths.Count }
}

function Get-Adapter {
    return @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { $_.Name -eq [string]$config.vpn_adapter_name })
}

try {
    switch ($Action) {
        'Inspect' {
            $policy = New-Object -ComObject HNetCfg.FwPolicy2
            $rules = @($policy.Rules | Where-Object { $_.Grouping -eq $group })
            $service = Get-Service -Name ([string]$config.vpn_service_name) -ErrorAction SilentlyContinue
            $result = @{
                ok = $true
                gemini_executables = @(Get-GeminiPaths).Count
                firewall_profiles_enabled = @(@(1,2,4) | ForEach-Object { [bool]$policy.FirewallEnabled($_) })
                existing_guard_rules = $rules.Count
                vpn_service_status = [string]$service.Status
                vpn_adapters = @(Get-Adapter | ForEach-Object { @{ name = $_.Name; status = [string]$_.Status } })
            }
        }
        'Block' { $result = Set-Gate $true }
        'Allow' { $result = Set-Gate $false }
        'DisconnectVpn' {
            $warnings = New-Object 'System.Collections.Generic.List[string]'
            $serviceInfo = Get-CimInstance Win32_Service | Where-Object { $_.Name -eq [string]$config.vpn_service_name }
            if (-not $serviceInfo) { throw 'Configured VPN helper service was not found.' }
            $serviceExecutable = [string]$serviceInfo.PathName
            if ($serviceExecutable -match '^\s*"([^"]+\.exe)"') { $serviceExecutable = $Matches[1] }
            elseif ($serviceExecutable -match '^\s*([^\s]+\.exe)') { $serviceExecutable = $Matches[1] }
            if ([IO.Path]::GetFullPath($serviceExecutable) -ne [IO.Path]::GetFullPath([string]$config.vpn_service_exe)) {
                throw ('VPN service executable does not match the configured path: ' + $serviceExecutable)
            }
            $allProcesses = @(Get-CimInstance Win32_Process)
            $ownedIds = New-Object 'System.Collections.Generic.HashSet[uint32]'
            if ($serviceInfo -and $serviceInfo.ProcessId -gt 0) {
                [void]$ownedIds.Add([uint32]$serviceInfo.ProcessId)
                do {
                    $changed = $false
                    foreach ($process in $allProcesses) {
                        if ($ownedIds.Contains([uint32]$process.ParentProcessId) -and -not $ownedIds.Contains([uint32]$process.ProcessId)) {
                            [void]$ownedIds.Add([uint32]$process.ProcessId)
                            $changed = $true
                        }
                    }
                } while ($changed)
            }
            foreach ($process in $allProcesses) {
                if ($process.ExecutablePath -and $process.ExecutablePath -eq [string]$config.vpn_gui_path) {
                    try { Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop }
                    catch { if (Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue) { $warnings.Add($_.Exception.Message) } }
                }
            }
            if ($serviceInfo) {
                try {
                    Stop-Service -Name ([string]$config.vpn_service_name) -Force -ErrorAction Stop
                    (Get-Service -Name ([string]$config.vpn_service_name)).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(5))
                } catch { $warnings.Add('Stop VPN service: ' + $_.Exception.Message) }
            }
            $pendingIds = @($ownedIds)
            while ($pendingIds.Count -gt 0) {
                $leaves = @($pendingIds | Where-Object {
                    $candidate = [uint32]$_
                    -not ($allProcesses | Where-Object { [uint32]$_.ParentProcessId -eq $candidate -and $pendingIds -contains [uint32]$_.ProcessId })
                })
                if ($leaves.Count -eq 0) { $leaves = @($pendingIds) }
                foreach ($ownedId in $leaves) {
                    # Recheck identity to avoid acting on a recycled process ID.
                    $original = $allProcesses | Where-Object { [uint32]$_.ProcessId -eq [uint32]$ownedId } | Select-Object -First 1
                    $current = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $ownedId)
                    if ($current -and $original -and $current.CreationDate -eq $original.CreationDate) {
                        try { Stop-Process -Id $ownedId -Force -ErrorAction Stop } catch { $warnings.Add($_.Exception.Message) }
                    }
                    $pendingIds = @($pendingIds | Where-Object { [uint32]$_ -ne [uint32]$ownedId })
                }
            }
            $service = Get-Service -Name ([string]$config.vpn_service_name) -ErrorAction SilentlyContinue
            $guiLeft = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq [string]$config.vpn_gui_path })
            $coreLeft = @()
            foreach ($ownedId in $ownedIds) {
                $original = $allProcesses | Where-Object { [uint32]$_.ProcessId -eq $ownedId } | Select-Object -First 1
                $current = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $ownedId)
                if ($current -and $original -and $current.CreationDate -eq $original.CreationDate) { $coreLeft += $ownedId }
            }
            $ok = ((!$service -or $service.Status -eq 'Stopped') -and $guiLeft.Count -eq 0 -and $coreLeft.Count -eq 0)
            $result = @{ ok = $ok; vpn_disconnected = $ok; warnings = @($warnings.ToArray()) }
        }
        'CloseGemini' {
            $warnings = New-Object 'System.Collections.Generic.List[string]'
            $root = [IO.Path]::GetFullPath([string]$config.gemini_root).TrimEnd([char]92)
            $targets = @(Get-CimInstance Win32_Process | Where-Object {
                $_.ExecutablePath -and $_.ExecutablePath.StartsWith($root + [char]92, [StringComparison]::OrdinalIgnoreCase)
            })
            foreach ($process in $targets) {
                $current = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $process.ProcessId)
                if ($current -and $current.CreationDate -eq $process.CreationDate) {
                    try { Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop }
                    catch { if (Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue) { $warnings.Add($_.Exception.Message) } }
                }
            }
            Start-Sleep -Milliseconds 250
            $remaining = @(Get-CimInstance Win32_Process | Where-Object {
                $_.ExecutablePath -and $_.ExecutablePath.StartsWith($root + [char]92, [StringComparison]::OrdinalIgnoreCase)
            })
            $result = @{ ok = ($remaining.Count -eq 0); closed = ($remaining.Count -eq 0); remaining = $remaining.Count }
        }
        'RecoverVpn' {
            if (Test-Path -LiteralPath $marker) {
                $saved = Get-Content -LiteralPath $marker -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($saved.name -ne [string]$config.vpn_adapter_name) { throw 'Adapter recovery marker does not match config.' }
                foreach ($adapter in @(Get-Adapter)) { $adapter | Enable-NetAdapter -Confirm:$false -ErrorAction Stop }
                Remove-Item -LiteralPath $marker -Force
            }
            $service = Get-Service -Name ([string]$config.vpn_service_name) -ErrorAction Stop
            if ($service.Status -ne 'Running') {
                Start-Service -Name $service.Name -ErrorAction Stop
                (Get-Service -Name $service.Name).WaitForStatus('Running', [TimeSpan]::FromSeconds(5))
            }
            $result = @{ ok = $true; recovered = $true; message = 'Open your VPN client and reconnect manually. Gemini remains blocked.' }
        }
        'RemoveRules' {
            $policy = New-Object -ComObject HNetCfg.FwPolicy2
            $names = @($policy.Rules | Where-Object { $_.Grouping -eq $group -and $_.Name.StartsWith($prefix) } | ForEach-Object { $_.Name })
            foreach ($name in $names) { $policy.Rules.Remove($name) }
            $result = @{ ok = $true; removed = $names.Count }
        }
    }
    $result | ConvertTo-Json -Depth 6 -Compress
    if (-not $result.ok) { exit 1 }
} catch {
    @{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
}
