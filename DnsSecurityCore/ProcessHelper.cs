using System;
using System.Diagnostics;

namespace DnsSecurityCore
{
    public static class ProcessHelper
    {
        public static string ResolveProcessName(int pid, string defaultName)
        {
            if (pid <= 0)
            {
                return !string.IsNullOrEmpty(defaultName) ? CleanName(defaultName) : "unknown";
            }

            try
            {
                var proc = Process.GetProcessById(pid);
                string name = proc.ProcessName;
                if (!string.IsNullOrEmpty(name))
                {
                    return CleanName(name);
                }
            }
            catch
            {
                // El proceso puede haber terminado o no tener permisos de acceso
            }

            if (!string.IsNullOrEmpty(defaultName))
            {
                return CleanName(defaultName);
            }

            return "unknown";
        }

        private static string CleanName(string name)
        {
            if (string.IsNullOrEmpty(name)) return "unknown";
            
            if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                name = name.Substring(0, name.Length - 4);
            }

            return name.ToLower();
        }
    }
}
