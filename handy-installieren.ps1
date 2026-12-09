# Installiert den Offline-Signierer als App auf dem Handy - per USB-Kabel, ohne Internet am Handy.
# Warum: Eine lokal geoeffnete HTML-Datei bekommt in Chrome auf Android keine Kamera. Von
# http://localhost (ueber das USB-Kabel) schon. Die installierte App laeuft danach ganz ohne Server.
#
# Ablauf:
#   1. Am Handy USB-Debugging einschalten, Handy per Kabel anschliessen, Abfrage am Handy erlauben.
#   2. Dieses Skript starten:  powershell -ExecutionPolicy Bypass -File .\handy-installieren.ps1
#   3. Am Handy in Chrome http://localhost:8788 oeffnen -> Menue (drei Punkte) -> "App installieren" /
#      "Zum Startbildschirm hinzufuegen". Die App einmal oeffnen und warten, bis sie geladen ist.
#   4. Hier Enter druecken: Skript raeumt auf (Weiterleitung weg, adb beendet, Server aus).
#   5. Am Handy USB-Debugging wieder ausschalten und die USB-Debugging-Autorisierungen widerrufen.
param([int]$Port = 8788, [string]$Adb = "$env:USERPROFILE\Android\platform-tools\adb.exe")

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'dist\app'))
if (-not (Test-Path -LiteralPath (Join-Path $root 'index.html'))) { throw "dist\app\index.html fehlt - zuerst 'node build.mjs' ausfuehren." }
if (-not (Test-Path -LiteralPath $Adb)) { throw "adb nicht gefunden: $Adb" }

$mime = @{ '.html' = 'text/html; charset=utf-8'; '.js' = 'text/javascript; charset=utf-8'
           '.webmanifest' = 'application/manifest+json'; '.png' = 'image/png' }
$files = @{}
foreach ($f in Get-ChildItem -LiteralPath $root -File) { $files['/' + $f.Name] = $f.FullName }
$files['/'] = Join-Path $root 'index.html'

$job = $null
try {
& $Adb start-server | Out-Null
$devices = (& $Adb devices) -match "`tdevice$"
if (-not $devices) { throw "Kein Handy gefunden. USB-Debugging an? Abfrage am Handy erlaubt?" }
& $Adb reverse "tcp:$Port" "tcp:$Port" | Out-Null

# Server in einem Hintergrund-Job, damit dieses Fenster auf Enter warten kann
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
Write-Host "Bereit. Am Handy in Chrome oeffnen:  http://localhost:$Port" -ForegroundColor Green
Write-Host "Dann Menue (drei Punkte) -> 'App installieren', App einmal oeffnen und laden lassen."
Read-Host "Fertig? Enter druecken zum Aufraeumen"
} finally {
  # Auch bei Fehler oder Abbruch aufraeumen
  $ErrorActionPreference = 'Continue'
  try { & $Adb reverse --remove-all 2>&1 | Out-Null } catch {}
  try { & $Adb kill-server 2>&1 | Out-Null } catch {}
  if ($job) { Stop-Job $job; Remove-Job $job -Force }
}
Write-Host "Aufgeraeumt. Bitte am Handy USB-Debugging ausschalten und die Autorisierungen widerrufen." -ForegroundColor Yellow
