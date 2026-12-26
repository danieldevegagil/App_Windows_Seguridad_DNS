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
                // Ejemplo usando netsh para bloquear tráfico saliente a una IP o regla descriptiva
                // Nota: Para dominios se suele bloquear la IP resuelta o crear regla de bloqueo.
                var startInfo = new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = $"advfirewall firewall add rule name=\"DNS_Sec_Block_{ruleName}\" dir=out action=block remoteip={identifier}",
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
    }
}
