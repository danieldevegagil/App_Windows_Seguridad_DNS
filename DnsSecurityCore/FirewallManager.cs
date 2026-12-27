using System;
using System.Diagnostics;

namespace DnsSecurityCore
{
    public static class FirewallManager
    {
        public static bool BlockDomainOrIp(string identifier, string ruleName)
        {
            try
            {
                // Usar el nombre de regla proporcionado (ya viene formateado o generado aquí)
                var startInfo = new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = $"advfirewall firewall add rule name=\"{ruleName}\" dir=out action=block remoteip={identifier}",
                    Verb = "runas", // Requiere privilegios de administrador
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                using var process = Process.Start(startInfo);
                process?.WaitForExit();
                return process?.ExitCode == 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error creating firewall rule: {ex.Message}");
                return false;
            }
        }

        /// <summary>
        /// Elimina una regla de Firewall existente por su nombre
        /// </summary>
        public static bool UnblockDomainOrIp(string ruleName)
        {
            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = $"advfirewall firewall delete rule name=\"{ruleName}\"",
                    Verb = "runas", // Requiere privilegios de administrador
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                using var process = Process.Start(startInfo);
                process?.WaitForExit();
                return process?.ExitCode == 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error deleting firewall rule: {ex.Message}");
                return false;
            }
        }
    }
}
