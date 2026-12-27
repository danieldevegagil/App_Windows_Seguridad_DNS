using System;
using System.Collections.Concurrent;
using System.Threading;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace DnsSecurityCore
{
    public class DnsEtwMonitor
    {
        private readonly DatabaseManager _db;
        private TraceEventSession? _session;
        private Thread? _sessionThread;
        private bool _isRunning;

        // Caché de deduplicación en memoria: clave (domain_pid) -> último tick
        private static readonly ConcurrentDictionary<string, long> _recentQueries = new();
        private static readonly TimeSpan DeduplicationWindow = TimeSpan.FromSeconds(45);

        // Microsoft-Windows-DNS-Client GUID: {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
        private static readonly Guid DnsClientGuid = new Guid("{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}");

        // Lista configurable de prefijos/dominios a excluir (ruidos de VPN, Tuxler, etc.)
        private static readonly HashSet<string> _excludedDomains = new(StringComparer.OrdinalIgnoreCase)
        {
            "wpad",
            "localhost",
            "127.0.0.1",
            "::1",
            // Extensiones de red internas
            ".local",
            ".arpa",
            // Nombres de host de una sola etiqueta (NetBIOS / mDNS locales)
            // Estos suelen ser nombres de computadora sin dominio
        };

        // Prefijos de sistemas/VPN que deben ser excluibles configurables
        private static readonly HashSet<string> _excludedPrefixes = new(StringComparer.OrdinalIgnoreCase)
        {
            "tuxler",
            "vpn",
            "dns",
            "webservice",
            "connectivity",
            "msconnect",
            // Marcos de Windows
            "system",
            "svc",
        };

        public DnsEtwMonitor(DatabaseManager db)
        {
            _db = db;
            // Cargar exclusiones personalizadas desde config si existen
            LoadCustomExclusions();
        }

        private void LoadCustomExclusions()
        {
            try
            {
                // Intentar leer configuración de exclusiones guardadas
                string? customExclusions = _db.GetSetting("ExcludedDomains");
                if (!string.IsNullOrEmpty(customExclusions))
                {
                    foreach (string item in customExclusions.Split(';'))
                    {
                        if (!string.IsNullOrWhiteSpace(item))
                        {
                            _excludedDomains.Add(item.Trim());
                        }
                    }
                    AppLogger.Log($"DnsEtwMonitor: Cargadas {_excludedDomains.Count} exclusiones de dominio personalizadas.");
                }

                string? customPrefixes = _db.GetSetting("ExcludedPrefixes");
                if (!string.IsNullOrEmpty(customPrefixes))
                {
                    foreach (string item in customPrefixes.Split(';'))
                    {
                        if (!string.IsNullOrWhiteSpace(item))
                        {
                            _excludedPrefixes.Add(item.Trim());
                        }
                    }
                    AppLogger.Log($"DnsEtwMonitor: Cargadas {_excludedPrefixes.Count} exclusiones de prefijo personalizadas.");
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"DnsEtwMonitor ERROR cargando exclusiones personalizadas: {ex.Message}");
            }
        }

        /// <summary>
        /// Agrega un dominio a la lista de exclusión permanente
        /// </summary>
        public void AddExcludedDomain(string domain)
        {
            if (!string.IsNullOrEmpty(domain))
            {
                _excludedDomains.Add(domain.Trim());
                try
                {
                    _db.SetSetting("ExcludedDomains", string.Join(";", _excludedDomains));
                }
                catch { }
                AppLogger.Log($"DnsEtwMonitor: Agregado '{domain.Trim()}' a exclusiones permanentes.");
            }
        }

        /// <summary>
        /// Agrega un prefijo a la lista de exclusión permanente
        /// </queryName>.
        /// </summary>
        public void AddExcludedPrefix(string prefix)
        {
            if (!string.IsNullOrEmpty(prefix))
            {
                _excludedPrefixes.Add(prefix.Trim());
                try
                {
                    _db.SetSetting("ExcludedPrefixes", string.Join(";", _excludedPrefixes));
                }
                catch { }
                AppLogger.Log($"DnsEtwMonitor: Agregado prefijo '{prefix.Trim()}' a exclusiones permanentes.");
            }
        }

        public void Start()
        {
            if (_isRunning) return;

            if (!IsAdministrator())
            {
                throw new UnauthorizedAccessException("El monitoreo ETW en tiempo real requiere permisos de Administrador. Ejecuta la aplicación como Administrador.");
            }

            AppLogger.Log("DnsEtwMonitor: Intentando iniciar TraceEventSession para Microsoft-Windows-DNS-Client");

            _sessionThread = new Thread(() =>
            {
                try
                {
                    string sessionName = "DnsSecurityMonitor_ETW_Session_" + Guid.NewGuid().ToString("N");

                    using (_session = new TraceEventSession(sessionName))
                    {
                        _session.EnableProvider(DnsClientGuid, TraceEventLevel.Informational);

                        _session.Source.Dynamic.All += (TraceEvent data) =>
                        {
                            try
                            {
                                // Filtrar exclusivamente Event ID 3008 (Resolución de cliente DNS)
                                if ((int)data.ID == 3008)
                                {
                                    string? queryName = data.PayloadByName("QueryName") as string;
                                    string? rawProcessName = data.PayloadByName("ProcessName") as string;

                                    int pid = 0;
                                    // Leer ProcessID real del evento ETW (data.ProcessID o payload PID)
                                    if (data.ProcessID > 0)
                                    {
                                        pid = data.ProcessID;
                                    }
                                    else
                                    {
                                        object pidObj = data.PayloadByName("PID") ?? data.PayloadByName("ProcessID");
                                        if (pidObj != null) int.TryParse(pidObj.ToString(), out pid);
                                    }

                                    if (!string.IsNullOrEmpty(queryName))
                                    {
                                        // Normalización: minúsculas, trim, quitar punto final si existe
                                        queryName = queryName.Trim().ToLower();
                                        if (queryName.EndsWith("."))
                                        {
                                            queryName = queryName.Substring(0, queryName.Length - 1);
                                        }

                                        // Prefiltro estricto para excluir ruido e internos
                                        if (ShouldFilterOut(queryName))
                                        {
                                            return;
                                        }

                                        // Resolver ProcessName de forma segura. Si el proceso terminó o PID es 0, usar "UNKNOWN" sin inventar "System / Browser"
                                        string processName = ProcessHelper.ResolveProcessName(pid, rawProcessName ?? string.Empty);

                                        // Deduplicación por ventana de tiempo (ej. 45s para mismo dominio y PID)
                                        string dedupKey = $"{queryName}_{pid}";
                                        long nowTicks = DateTime.UtcNow.Ticks;
                                        long windowTicks = DeduplicationWindow.Ticks;

                                        if (_recentQueries.TryGetValue(dedupKey, out long lastTicks))
                                        {
                                            if (nowTicks - lastTicks < windowTicks)
                                            {
                                                // Duplicado reciente, ignorar
                                                return;
                                            }
                                        }
                                        _recentQueries[dedupKey] = nowTicks;

                                        AppLogger.Log($"ETW Event ID 3008 -> Dominio: {queryName} | Proceso: {processName} (PID: {pid})");
                                        _db.LogQuery(queryName, processName, pid);
                                    }
                                }
                            }
                            catch (Exception ex)
                            {
                                AppLogger.Log($"DnsEtwMonitor Error procesando evento individual: {ex.Message}");
                            }
                        };

                        _isRunning = true;
                                        AppLogger.Log("DnsEtwMonitor: TraceEventSession iniciada correctamente. Procesando bucle...");
                        _session.Source.Process();
                    }
                }
                catch (Exception ex)
                {
                    AppLogger.Log($"DnsEtwMonitor TraceEventSession EXCEPTION: {ex.Message} | StackTrace: {ex.StackTrace}");
                    _isRunning = false;
                    throw;
                }
            })
            {
                IsBackground = true,
                Name = "DnsETW_ListenerThread"
            };

            _sessionThread.Start();
            _isRunning = true;
        }

        private bool ShouldFilterOut(string domain)
        {
            if (string.IsNullOrEmpty(domain)) return true;

            // Excluir dominios en la lista negra configurada
            if (_excludedDomains.Contains(domain))
            {
                return true;
            }

            // Excluir extensiones .local o .arpa (aunque ya vienen en _excludedDomains, doble seguridad)
            if (domain.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                domain.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Excluir nombres de una sola etiqueta sin punto (NetBIOS / mDNS / hostnames locales)
            if (!domain.Contains('.'))
            {
                return true;
            }

            // Verificar prefijos excluidos (VPN, Tuxler, etc.)
            foreach (string prefix in _excludedPrefixes)
            {
                if (domain.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        public void Stop()
        {
            if (!_isRunning) return;
            try
            {
                AppLogger.Log("DnsEtwMonitor: Solicitando detención de TraceEventSession...");
                _session?.Stop();
                _session?.Dispose();
                _session = null;
            }
            catch (Exception ex)
            {
                AppLogger.Log($"DnsEtwMonitor ERROR al detener sesión: {ex.Message}");
            }
            _isRunning = false;
            AppLogger.Log("DnsEtwMonitor: Detenido.");
        }

        private bool IsAdministrator()
        {
            try
            {
                using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
                var principal = new System.Security.Principal.WindowsPrincipal(identity);
                return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }
    }
}