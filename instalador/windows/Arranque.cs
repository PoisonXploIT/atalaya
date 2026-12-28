// El .exe del instalador de Atalaya para Windows. Lleva dentro el programa entero (carga.zip): busca Python, se
// descomprime en una carpeta temporal y abre el asistente. Se compila con el csc.exe que ya trae Windows (C# 5).
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Instalador de Atalaya")]
[assembly: AssemblyProduct("Atalaya")]

static class Arranque
{
    [STAThread]
    static int Main(string[] args)
    {
        Application.EnableVisualStyles();
        string py = Python();
        if (py == null)
        {
            var r = MessageBox.Show("Atalaya necesita Python, un programa gratuito de python.org.\n\n¿Lo instalo ahora? Se descarga de la tienda de paquetes de Windows (winget), "
                + "solo para tu usuario, y con eso aceptas su licencia. Tarda un par de minutos.", "Atalaya", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (r != DialogResult.Yes) return 1;
            Instalar();
            py = Python();
            if (py == null)
            {
                if (MessageBox.Show("No se pudo instalar Python. ¿Abro su página para que lo instales tú? Después, abre este instalador otra vez.", "Atalaya",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes) Process.Start("https://www.python.org/downloads/windows/");
                return 1;
            }
        }
        string d = Path.Combine(Path.GetTempPath(), "atalaya-instalador-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        try
        {
            Directory.CreateDirectory(d);
            string zip = Path.Combine(d, "carga.zip");
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("carga.zip"))
            using (var f = File.Create(zip)) s.CopyTo(f);
            ZipFile.ExtractToDirectory(zip, d);
            File.Delete(zip);
            var orden = new StringBuilder("-B \"" + Path.Combine(d, "instalador", "instalar.py") + "\"");
            foreach (string a in args) orden.Append(" \"" + a.TrimEnd('\\').Replace("\"", "") + "\"");
            string exe = Path.Combine(Path.GetDirectoryName(py), "pythonw.exe");
            var i = new ProcessStartInfo(args.Length == 0 && File.Exists(exe) ? exe : py, orden.ToString());
            i.UseShellExecute = false;
            i.CreateNoWindow = true;
            i.WorkingDirectory = d;
            using (var p = Process.Start(i)) { p.WaitForExit(); return p.ExitCode; }
        }
        catch (Exception e)
        {
            MessageBox.Show("No se pudo abrir el asistente: " + e.Message, "Atalaya", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        finally
        {
            try { Directory.Delete(d, true); } catch (Exception) { }
        }
    }

    // El python.exe mas nuevo que sirva (3.10 o mas): registro primero, despues las carpetas habituales.
    static string Python()
    {
        string mejor = null;
        var v = new Version(3, 9, 99);
        foreach (var raiz in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
            foreach (var vista in new[] { RegistryView.Registry64, RegistryView.Registry32 })
                try
                {
                    using (var k = RegistryKey.OpenBaseKey(raiz, vista).OpenSubKey(@"Software\Python\PythonCore"))
                    {
                        if (k == null) continue;
                        foreach (string n in k.GetSubKeyNames())
                        {
                            Version x;
                            if (!Version.TryParse(n.Split('-')[0], out x) || x <= v) continue;
                            using (var c = k.OpenSubKey(n + @"\InstallPath"))
                            {
                                string carpeta = c == null ? null : c.GetValue(null) as string;
                                if (carpeta == null) continue;
                                string exe = Path.Combine(carpeta, "python.exe");
                                if (File.Exists(exe) && Sirve(exe)) { mejor = exe; v = x; }
                            }
                        }
                    }
                }
                catch (Exception) { }
        return mejor;
    }

    static bool Sirve(string exe)
    {
        try
        {
            var i = new ProcessStartInfo(exe, "-c \"import sys,sqlite3,http.server;sys.exit(sys.version_info<(3,10))\"");
            i.UseShellExecute = false;
            i.CreateNoWindow = true;
            using (var p = Process.Start(i)) return p.WaitForExit(20000) && p.ExitCode == 0;
        }
        catch (Exception) { return false; }
    }

    static void Instalar()
    {
        try
        {
            var i = new ProcessStartInfo("winget", "install --id Python.Python.3.12 -e --source winget --scope user --silent --accept-package-agreements --accept-source-agreements");
            i.UseShellExecute = false;
            using (var p = Process.Start(i)) p.WaitForExit(900000);
        }
        catch (Exception) { }
    }
}
