# flipper-push.ps1 -Port COM3 -Local <file> -Remote /ext/apps/NFC/bambu_spool.fap [-Launch]   (PowerShell 5.1, no qFlipper)  jd 2026-12-06
param([string]$Port="COM3",[string]$Local,[string]$Remote,[switch]$Launch,[switch]$Info,[string]$Pull,[string]$To)
$p = New-Object System.IO.Ports.SerialPort $Port,230400,None,8,One
$p.DtrEnable = $true; $p.RtsEnable = $true; $p.ReadTimeout = 300; $p.Encoding = [System.Text.Encoding]::GetEncoding(28591)
$p.Open()
function ReadUntil([string]$token,[int]$secs=10){ $buf=""; $t0=Get-Date
  while(((Get-Date)-$t0).TotalSeconds -lt $secs){ try { $buf += $p.ReadExisting() } catch {}; if($buf.Contains($token)){ return $buf }; Start-Sleep -Milliseconds 50 }
  throw "timeout waiting for '$token'; got: $($buf.Substring([Math]::Max(0,$buf.Length-200)))" }
function Cmd([string]$line,[int]$secs=10){ $p.Write("$line`r"); $out = ReadUntil "`r`n>: " $secs; return ($out -replace [regex]::Escape("$line`r`n"),"") -replace "`r`n>: ","" }
$ok=$false; for($k=0; $k -lt 6 -and -not $ok; $k++){ try { $p.Write("`r"); [void](ReadUntil ">: " 2); $ok=$true } catch { $p.DiscardInBuffer() } }
if(-not $ok){ throw "Flipper CLI not answering on $Port (is qFlipper open?)" }
if($Info){ Cmd "device_info" | Select-String "firmware_version|firmware_branch|hardware_name|radio_stack" | ForEach-Object { $_.Line.Trim() } }
if($Local){
  $bytes = [System.IO.File]::ReadAllBytes($Local); $dir = Split-Path $Remote -Parent
  [void](Cmd "storage mkdir $($dir -replace '\\','/')"); [void](Cmd "storage remove $Remote")
  $chunk = 4096
  for($i=0; $i -lt $bytes.Length; $i += $chunk){ $n=[Math]::Min($chunk,$bytes.Length-$i)
    $p.Write("storage write_chunk $Remote $n`r"); [void](ReadUntil "Ready" 10)
    $p.Write($bytes,$i,$n); [void](ReadUntil "`r`n>: " 20) }
  $st = Cmd "storage stat $Remote"; "pushed $($bytes.Length) bytes -> $Remote : $st"
}
if($Launch){ "launch: " + (Cmd "loader open $Remote" 10) }
if($Pull){
  $chunk = 512; $p.Write("storage read_chunks $Pull $chunk`r"); $buf = ReadUntil "Size: " 10
  while(-not ($buf -match "Size: (\d+)")){ $buf += $p.ReadExisting(); Start-Sleep -Milliseconds 50 }
  $size = [int]$Matches[1]; $buf = $buf.Substring($buf.IndexOf("Size: ")); $data = ""
  $buf = $buf -replace "Size: \d+\r\n",""
  while($data.Length -lt $size){
    while(-not $buf.Contains("Ready?")){ $buf += $p.ReadExisting(); Start-Sleep -Milliseconds 30 }
    $buf = $buf.Substring($buf.IndexOf("Ready?")+6); $p.Write("y")
    while($buf.Length -lt 2){ $buf += $p.ReadExisting(); Start-Sleep -Milliseconds 20 }
    if($buf.StartsWith("`r`n")){ $buf = $buf.Substring(2) }
    $need = [Math]::Min($chunk, $size - $data.Length)
    while($buf.Length -lt $need){ $buf += $p.ReadExisting(); Start-Sleep -Milliseconds 20 }
    $data += $buf.Substring(0,$need); $buf = $buf.Substring($need)
  }
  Start-Sleep -Milliseconds 300; $p.DiscardInBuffer()
  [System.IO.File]::WriteAllBytes($To, [System.Text.Encoding]::GetEncoding(28591).GetBytes($data)); "pulled $size bytes -> $To"
}
$p.Close()
