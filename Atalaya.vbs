' Atalaya.vbs - arranca el panel en segundo plano (sin consola) y abre el navegador.
' Si ya hay un Atalaya vivo, solo abre la pestana.
Option Explicit

Dim fso, shell, root, py, url, yaCorre, svc, q, logf, logpath

Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

root = fso.GetParentFolderName(WScript.ScriptFullName)
url = "http://127.0.0.1:8780/"
logpath = root & "\runs\_atalaya_launch.log"

' Interprete: mismo criterio que run_daily.ps1 (no fiarse de PATH).
py = ""
Dim cands, i
cands = Array( _
  shell.ExpandEnvironmentStrings("%NETWATCH_PYTHON%"), _
  shell.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\Python\Python312\pythonw.exe"), _
  shell.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\Python\Python312\python.exe"), _
  shell.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\Python\Python311\pythonw.exe"))
' python.txt lo escribe el instalador: el Python con el que se instalo.
If fso.FileExists(root & "\python.txt") Then
  On Error Resume Next
  py = Trim(fso.OpenTextFile(root & "\python.txt", 1).ReadLine)
  On Error GoTo 0
  If Not fso.FileExists(py) Then py = ""
End If
For i = 0 To UBound(cands)
  If py <> "" Then Exit For
  If cands(i) <> "" And fso.FileExists(cands(i)) Then
    py = cands(i)
    Exit For
  End If
Next

If py = "" Then
  MsgBox "No encuentro Python. Define NETWATCH_PYTHON o instala Python 3.11/3.12.", 48, "Atalaya"
  WScript.Quit 1
End If

' Ya corriendo? Se mira el proceso, no el puerto: el sondeo HTTP daba falsos positivos.
yaCorre = False
On Error Resume Next
Set svc = GetObject("winmgmts:\\.\root\cimv2")
Set q = svc.ExecQuery("SELECT ProcessId FROM Win32_Process WHERE Name LIKE 'python%' AND CommandLine LIKE '%atalaya.py%'")
yaCorre = (q.Count > 0)
Err.Clear
On Error GoTo 0

Set logf = fso.OpenTextFile(logpath, 8, True)
logf.WriteLine Now & "  yaCorre=" & yaCorre & "  py=" & py

Dim cmd, rc, intento
If Not yaCorre Then
  cmd = Chr(34) & py & Chr(34) & " " & Chr(34) & root & "\atalaya.py" & Chr(34) & " --port 8780"
  logf.WriteLine "  cmd=" & cmd
  shell.CurrentDirectory = root
  On Error Resume Next
  rc = shell.Run(cmd, 0, False)
  logf.WriteLine "  rc=" & rc & "  err=" & Err.Number & " " & Err.Description
  Err.Clear
  On Error GoTo 0
  For intento = 1 To 16
    WScript.Sleep 500
    On Error Resume Next
    Set q = svc.ExecQuery("SELECT ProcessId FROM Win32_Process WHERE Name LIKE 'python%' AND CommandLine LIKE '%atalaya.py%'")
    yaCorre = (q.Count > 0)
    Err.Clear
    On Error GoTo 0
    If yaCorre Then Exit For
  Next
  logf.WriteLine "  arrancado=" & yaCorre & " tras " & (intento * 0.5) & " s"
End If
logf.Close

' /silencio: arranque con Windows. Vigila, pero no abre el navegador.
If WScript.Arguments.Count = 0 Then shell.Run url, 1, False
