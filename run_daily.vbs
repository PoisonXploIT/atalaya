' run_daily.vbs - lanza la pasada diaria SIN que aparezca ninguna ventana de consola.
' La tarea programada llama a este script (wscript.exe), no a powershell.exe: asi el arranque
' no abre ni un parpadeo de consola. La salida va al log de run_daily.ps1.
Option Explicit

Dim fso, shell, root, ps1, py, cmd

Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
root = fso.GetParentFolderName(WScript.ScriptFullName)
ps1 = root & "\run_daily.ps1"

If Not fso.FileExists(ps1) Then
  WScript.Quit 1
End If

shell.CurrentDirectory = root

' -WindowStyle Hidden + CreateNoWindow: el host de PowerShell arranca sin consola visible.
cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """"

' Argumentos opcionales, para poder probar la pasada sin esperar 90 s:
'   wscript run_daily.vbs -Seconds 8 -Day 2026-12-12-prueba
Dim i
For i = 0 To WScript.Arguments.Count - 1
  cmd = cmd & " " & WScript.Arguments(i)
Next

shell.Run cmd, 0, False
