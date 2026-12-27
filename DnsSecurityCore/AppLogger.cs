using System;
using System.IO;

namespace DnsSecurityCore
{
    public static class AppLogger
    {
        private static readonly string LogFile = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "debug_app.log");
        private static readonly object _lock = new object();

        public static void Log(string message)
        {
            try
            {
                lock (_lock)
                {
                    string logLine = $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss.fff} [ZULU] {message}{Environment.NewLine}";
                    File.AppendAllText(LogFile, logLine);
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Error writing log: {ex.Message}");
            }
        }
    }
}
