# Installs the offline signer as an app on an Android phone - over a USB cable, the phone stays offline.
# Why: Chrome on Android gives a locally opened HTML file no camera access. A page from
# http://localhost (through the USB cable) gets it. The installed app then runs without any server.
#
# Steps:
#   1. Phone: enable USB debugging, connect the cable, allow the prompt on the phone.
#   2. Run (after 'node build.mjs'):  powershell -ExecutionPolicy Bypass -File .\install-app-usb.ps1
#   3. Phone: open http://localhost:8788 in Chrome -> menu (three dots) -> "Install app" /
#      "Add to home screen". Open the app once and let it load.
#   4. Press Enter here: the script cleans up (port forwarding removed, adb stopped, server off).
#   5. Phone: turn USB debugging off again and revoke USB debugging authorizations.
param([int]$Port = 8788, [string]$Adb = "$env:USERPROFILE\Android\platform-tools\adb.exe")

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'dist\app'))
if (-not (Test-Path -LiteralPath (Join-Path $root 'index.html'))) { throw "dist\app\index.html missing - run 'node build.mjs' first." }
if (-not (Test-Path -LiteralPath $Adb)) { throw "adb not found: $Adb (pass -Adb <path to adb.exe>)" }

$mime = @{ '.html' = 'text/html; charset=utf-8'; '.js' = 'text/javascript; charset=utf-8'
           '.webmanifest' = 'application/manifest+json'; '.png' = 'image/png' }
$files = @{}
foreach ($f in Get-ChildItem -LiteralPath $root -File) { $files['/' + $f.Name] = $f.FullName }
$files['/'] = Join-Path $root 'index.html'

$job = $null
try {
& $Adb start-server | Out-Null
$devices = (& $Adb devices) -match "`tdevice$"
if (-not $devices) { throw "No phone found. USB debugging on? Prompt on the phone allowed?" }
& $Adb reverse "tcp:$Port" "tcp:$Port" | Out-Null

# Server in a background job so this window can wait for Enter
$job = Start-Job -ArgumentList $Port, $files, $mime -ScriptBlock {
  param($Port, $files, $mime)
  $l = New-Object Net.HttpListener
  $l.Prefixes.Add("http://localhost:$Port/")
  $l.Start()
  while ($l.IsListening) {
    $ctx = $l.GetContext()
    $p = $ctx.Request.Url.AbsolutePath
    $r = $ctx.Response
    if ($files.ContainsKey($p)) {
      $b = [IO.File]::ReadAllBytes($files[$p])
      $r.ContentType = $mime[[IO.Path]::GetExtension($files[$p])]
      $r.Headers['Cache-Control'] = 'no-cache'
      $r.Headers['X-Content-Type-Options'] = 'nosniff'
      $r.ContentLength64 = $b.Length
      $r.OutputStream.Write($b, 0, $b.Length)
    } else { $r.StatusCode = 404 }
    $r.OutputStream.Close()
  }
}

Write-Host ""
Write-Host "Ready. On the phone open in Chrome:  http://localhost:$Port" -ForegroundColor Green
Write-Host "Then menu (three dots) -> 'Install app', open the app once and let it load."
Read-Host "Done? Press Enter to clean up"
} finally {
  # Clean up also after an error or abort
  $ErrorActionPreference = 'Continue'
  try { & $Adb reverse --remove-all 2>&1 | Out-Null } catch {}
  try { & $Adb kill-server 2>&1 | Out-Null } catch {}
  if ($job) { Stop-Job $job; Remove-Job $job -Force }
}
Write-Host "Cleaned up. Now turn USB debugging off on the phone and revoke the authorizations." -ForegroundColor Yellow
