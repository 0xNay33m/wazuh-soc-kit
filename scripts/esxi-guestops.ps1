<#
  esxi-guestops.ps1 - drive the lab through ESXi SOAP guest operations.
  This is the ONLY path into the lab from the operator host (the 192.168.30.0/24
  subnet is not routable; ESXi SSH is closed). Verified: login + inventory.
  Guest exec needs the VM POWERED ON and VMware Tools running in the guest.

  Examples:
    .\esxi-guestops.ps1 -Action inventory
    .\esxi-guestops.ps1 -Action poweron -Vm mint-wazuh
    .\esxi-guestops.ps1 -Action exec -Vm mint-wazuh -GuestUser wizard -GuestPass wizard `
        -Cmd 'hostname; wazuh-control status 2>/dev/null | head; ls /var/ossec/etc/rules | wc -l'
#>
param(
  [ValidateSet('inventory','poweron','exec')] [string]$Action = 'inventory',
  [string]$Vm = 'mint-wazuh',
  [string]$GuestUser = 'wizard',
  [string]$GuestPass = 'wizard',
  [string]$Cmd = 'hostname',
  [string]$EsxiHost = '192.168.10.3',
  [string]$EsxiUser = 'root',
  [string]$EsxiPass = 'S0cR&d1#',
  [int]$WaitSec = 3
)
$ErrorActionPreference = 'Stop'
$Sdk = "https://$EsxiHost/sdk"
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
[System.Net.ServicePointManager]::SecurityProtocol = 'Tls12'

function Invoke-Soap([string]$Body) {
  $env = '<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>' + $Body + '</soapenv:Body></soapenv:Envelope>'
  $tmp = [IO.Path]::GetTempFileName()
  [IO.File]::WriteAllText($tmp, $env)      # no BOM -> avoids expat "not well-formed"
  try {
    if ($script:cookie) {
      $r = curl.exe -k -s -X POST -H 'Content-Type: text/xml' -H 'SOAPAction: urn:vim25/7.0' -H "Cookie: $script:cookie" --data-binary "@$tmp" $Sdk --max-time 25
    } else {
      $r = curl.exe -k -s -i -X POST -H 'Content-Type: text/xml' -H 'SOAPAction: urn:vim25/7.0' --data-binary "@$tmp" $Sdk --max-time 25
      $m = ($r | Select-String 'Set-Cookie:\s*(vmware_soap_session="[^"]+")').Matches
      if ($m.Count) { $script:cookie = $m[0].Groups[1].Value }
    }
  } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
  return ($r -join "`n")
}
function Login {
  $body = "<Login xmlns=""urn:vim25""><_this type=""SessionManager"">ha-sessionmgr</_this><userName>$EsxiUser</userName><password>$($EsxiPass -replace '&','&amp;')</password></Login>"
  $resp = Invoke-Soap $body
  if ($resp -match '<LoginResponse') { Write-Host "logged in as $EsxiUser"; return $true }
  Write-Host $resp; return $false
}
function Get-VmMoref([string]$name) {
  $body = "<FindByInventoryPath xmlns=""urn:vim25""><_this type=""SearchIndex"">ha-searchindex</_this><inventoryPath>/ha-datacenter/vm/$name</inventoryPath></FindByInventoryPath>"
  $resp = Invoke-Soap $body
  if ($resp -match '<returnval type="VirtualMachine">(\d+)</returnval>') { return $Matches[1] }
  throw "VM '$name' not found"
}
function Get-VmProp([string]$moref,[string]$path) {
  $body = "<RetrieveProperties xmlns=""urn:vim25""><_this type=""PropertyCollector"">ha-property-collector</_this><specSet><propSet><type>VirtualMachine</type><all>false</all><pathSet>$path</pathSet></propSet><objectSet><obj type=""VirtualMachine"">$moref</obj></objectSet></specSet></RetrieveProperties>"
  $resp = Invoke-Soap $body
  if ($resp -match "<name>$([regex]::Escape($path))</name><val[^>]*>([^<]*)</val>") { return $Matches[1] }
  return $null
}
function Start-LabVm([string]$moref) {
  Invoke-Soap "<PowerOnVM_Task xmlns=""urn:vim25""><_this type=""VirtualMachine"">$moref</_this></PowerOnVM_Task>" | Out-Null
}
function Wait-Tools([string]$moref,[int]$timeoutSec=180) {
  $deadline = (Get-Date).AddSeconds($timeoutSec)
  while ((Get-Date) -lt $deadline) {
    if ((Get-VmProp $moref 'guest.toolsRunningStatus') -eq 'guestToolsRunning') { return $true }
    Start-Sleep 5
  }
  return $false
}
function Esc-Xml([string]$s) { return $s.Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;') }
function Invoke-GuestExec([string]$moref,[string]$command) {
  # run via /bin/bash, capture to a guest temp file, then pull it back
  $esc = $command -replace "'", "'\''"
  $inner = "{ $esc ; }"
  $argstr = Esc-Xml "-c '$inner > /tmp/soc-guest-out.txt 2>&1'"
  $auth = '<auth xsi:type="NamePasswordAuthentication"><interactiveSession>false</interactiveSession><username>' + (Esc-Xml $GuestUser) + '</username><password>' + (Esc-Xml $GuestPass) + '</password></auth>'
  $body = '<StartProgramInGuest xmlns="urn:vim25"><_this type="GuestProcessManager">ha-guest-operations-process-manager</_this><vm type="VirtualMachine">' + $moref + '</vm>' + $auth + '<spec><programPath>/bin/bash</programPath><arguments>' + $argstr + '</arguments></spec></StartProgramInGuest>'
  $r = Invoke-Soap $body
  if ($r -notmatch '<StartProgramInGuestResponse') { Write-Host "StartProgramInGuest failed:"; Write-Host $r; return }
  Start-Sleep $WaitSec
  $body2 = '<InitiateFileTransferFromGuest xmlns="urn:vim25"><_this type="GuestFileManager">ha-guest-operations-file-manager</_this><vm type="VirtualMachine">' + $moref + '</vm>' + $auth + '<guestFilePath>/tmp/soc-guest-out.txt</guestFilePath></InitiateFileTransferFromGuest>'
  $dl = Invoke-Soap $body2
  if ($dl -match '<url>([^<]+)</url>') {
    $url = ($Matches[1] -replace '&amp;','&') -replace '//\*:', "//${EsxiHost}:"
    $txt = curl.exe -k -s -H "Cookie: $script:cookie" $url --max-time 20
    Write-Output ($txt -join "`n")
  } else { Write-Host "no download url:"; Write-Host $dl }
}

# ------------------------------------------------------------------ main -----
if (-not (Login)) { exit 1 }
switch ($Action) {
  'inventory' {
    foreach ($n in 'mint-wazuh','parrot','mint-end') {
      $m = Get-VmMoref $n
      "{0,-12} moref={1,-3} power={2,-11} tools={3,-20} ip={4}" -f $n,$m,(Get-VmProp $m 'runtime.powerState'),(Get-VmProp $m 'guest.toolsRunningStatus'),(Get-VmProp $m 'guest.ipAddress')
    }
  }
  'poweron' {
    $m = Get-VmMoref $Vm
    if ((Get-VmProp $m 'runtime.powerState') -ne 'poweredOn') { Start-LabVm $m; Write-Host "powering on $Vm (moref $m)" }
    if (Wait-Tools $m) { Write-Host "$Vm tools running, ip=$(Get-VmProp $m 'guest.ipAddress')" } else { Write-Host "tools did not come up (is VMware Tools/open-vm-tools installed?)" }
  }
  'exec' {
    $m = Get-VmMoref $Vm
    if ((Get-VmProp $m 'runtime.powerState') -ne 'poweredOn') { Start-LabVm $m }
    if (-not (Wait-Tools $m)) { Write-Host "guest tools not running - cannot exec"; exit 1 }
    Invoke-GuestExec $m $Cmd
  }
}

