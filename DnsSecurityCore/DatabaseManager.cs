using System;
using System.Collections.Concurrent;
using System.IO;
using System.Threading;
using Microsoft.Data.Sqlite;

namespace DnsSecurityCore
{
    public partial class DatabaseManager
    {
        private readonly string _connectionString;
        private readonly string _dbPath;

        public string ConnectionString => _connectionString;

        // Nueva caché en memoria para batch insertion
        private readonly ConcurrentQueue<DbQueryEntry> _queryQueue = new();
        private readonly object _flushLock = new();
        private volatile bool _disposed = false;

        // Tiempo y contador para flush automático
        private int _queriesSinceLastFlush = 0;
        private DateTime _lastFlushTime = DateTime.UtcNow;

        public DatabaseManager(string dbPath = "dns_security.db")
        {
            _dbPath = Path.GetFullPath(dbPath);
            _connectionString = $"Data Source={_dbPath}";
            AppLogger.Log($"DatabaseManager: Inicializando base de datos en ruta: {_dbPath}");
            InitializeDatabase();

            // Iniciar tarea de flush automático en segundo plano
            _ = Task.Run(async () => await BatchFlushLoopAsync());
        }

        private async System.Threading.Tasks.Task BatchFlushLoopAsync()
        {
            while (!_disposed)
            {
                try
                {
                    await Task.Delay(3000).ConfigureAwait(false); // Cada 3 segundos

                    // Si hay 20 o más queries o pasaron 5 segundos, hacer flush
                    if (_queryQueue.Count >= 20 || (DateTime.UtcNow - _lastFlushTime).TotalSeconds >= 5)
                    {
                        FlushBatchInternal();
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    AppLogger.Log($"DatabaseManager BatchFlushLoop error: {ex.Message}");
                }
            }
        }

        private void FlushBatchInternal()
        {
            List<DbQueryEntry> batch;
            lock (_flushLock)
            {
                // Drenar la cola completamente
                batch = _queryQueue.ToList();
                _queryQueue.Clear();
                _queriesSinceLastFlush = 0;
                _lastFlushTime = DateTime.UtcNow;
            }

            if (batch.Count == 0) return;

            AppLogger.Log($"DatabaseManager: FlushBatch interno: {batch.Count} eventos en una sola transacción.");

            try
            {
                using var connection = new SqliteConnection(_connectionString);
                connection.Open();

                using var transaction = connection.BeginTransaction();

                var command = connection.CreateCommand();
                command.CommandText = @"
                    INSERT INTO DnsQueries (Domain, ProcessName, ProcessId, Timestamp, Status, RiskLevel, Category)
                    VALUES ($domain, $processName, $processId, $timestamp, 'Pending', 'unknown', 'unknown');
                ";

                foreach (var entry in batch)
                {
                    command.Parameters.Clear();
                    command.Parameters.AddWithValue("$domain", entry.Domain);
                    command.Parameters.AddWithValue("$processName", (object)entry.ProcessName ?? DBNull.Value);
                    command.Parameters.AddWithValue("$processId", entry.ProcessId);
                    command.Parameters.AddWithValue("$timestamp", entry.Timestamp);
                    command.ExecuteNonQuery();
                }

                transaction.Commit();
                AppLogger.Log($"DatabaseManager: Transacción completada: {batch.Count} inserciones.");
            }
            catch (Exception ex)
            {
                AppLogger.Log($"DatabaseManager ERROR en FlushBatch transacción: {ex.Message}");
                // Intento de rollback no necesario ya que abortamos la transacción
            }
        }

        /// <summary>
        /// Inserta una consulta en la cola en memoria. Llado rápido, no bloqueante.
        /// </summary>
        public void LogQuery(string domain, string processName, int processId)
        {
            try
            {
                var entry = new DbQueryEntry
                {
                    Domain = domain,
                    ProcessName = processName,
                    ProcessId = processId,
                    Timestamp = DateTime.UtcNow.ToString("o")
                };

                _queryQueue.Enqueue(entry);
                _queriesSinceLastFlush++;

                // Forzar flush inmediato si llegamos a 100 queries sin pause
                if (_queriesSinceLastFlush >= 100)
                {
                    FlushBatchInternal();
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"DatabaseManager ERROR en LogQuery: {ex.Message}");
            }
        }

        /// <summary>
        /// Fuerza un flush manual de la cola (útil antes del análisis IA)
        /// </summary>
        public new void FlushBatch()
        {
            FlushBatchInternal();
        }

        private void InitializeDatabase()
        {
            try
            {
                using var connection = new SqliteConnection(_connectionString);
                connection.Open();

                var command = connection.CreateCommand();
                command.CommandText = @"
                    CREATE TABLE IF NOT EXISTS DnsQueries (
                        Id INTEGER PRIMARY KEY AUTOINCREMENT,
                        Domain TEXT NOT NULL,
                        ProcessName TEXT,
                        ProcessId INTEGER,
                        Timestamp TEXT NOT NULL,
                        Status TEXT DEFAULT 'Pending',
                        AnalysisReason TEXT,
                        RiskLevel TEXT DEFAULT 'unknown',
                        Category TEXT DEFAULT 'unknown',
                        FirewallRuleName TEXT DEFAULT '',   -- Nombre de la regla de FW (para borrar después)
                        IsFirewallBlocked INTEGER DEFAULT 0 -- 0=no bloqueado, 1=bloqueado
                    );

                    CREATE TABLE IF NOT EXISTS Settings (
                        Key TEXT PRIMARY KEY,
                        Value TEXT NOT NULL
                    );
                ";
                command.ExecuteNonQuery();
                AppLogger.Log("DatabaseManager: Tablas inicializadas correctamente.");
            }
            catch (Exception ex)
            {
                AppLogger.Log($"DatabaseManager ERROR inicializando DB: {ex.Message}");
            }
        }

        public string GetSetting(string key)
        {
            try
            {
                using var connection = new SqliteConnection(_connectionString);
                connection.Open();

                var command = connection.CreateCommand();
                command.CommandText = "SELECT Value FROM Settings WHERE Key = $key;";
                command.Parameters.AddWithValue("$key", key);

                var result = command.ExecuteScalar();
                return result?.ToString();
            }
            catch (Exception ex)
            {
                AppLogger.Log($"DatabaseManager ERROR GetSetting({key}): {ex.Message}");
                return null;
            }
        }

        public void SetSetting(string key, string value)
        {
            try
            {
                using var connection = new SqliteConnection(_connectionString);
                connection.Open();

                var command = connection.CreateCommand();
                command.CommandText = @"
                    INSERT INTO Settings (Key, Value) VALUES ($key, $value)
                    ON CONFLICT(Key) DO UPDATE SET Value = $value;
                ";
                command.Parameters.AddWithValue("$key", key);
                command.Parameters.AddWithValue("$value", value);
                command.ExecuteNonQuery();
                AppLogger.Log($"DatabaseManager: Setting '{key}' guardado correctamente.");
            }
            catch (Exception ex)
            {
                AppLogger.Log($"DatabaseManager ERROR SetSetting({key}): {ex.Message}");
            }
        }

        // Nuevos métodos para actualizar la clasificación tras IA
        public void UpdateQueryClassification(string domain, string riskLevel, string category)
        {
            try
            {
                using var connection = new SqliteConnection(_connectionString);
                connection.Open();
                var command = connection.CreateCommand();
                command.CommandText = @"
                    UPDATE DnsQueries 
                    SET RiskLevel = $riskLevel, Category = $category 
                    WHERE Domain = $domain;
                ";
                command.Parameters.AddWithValue("$riskLevel", riskLevel);
                command.Parameters.AddWithValue("$category", category);
                command.Parameters.AddWithValue("$domain", domain);
                command.ExecuteNonQuery();
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error updating query classification in DB: {ex.Message}");
            }
        }

        public void UpdateFirewallStatus(string domain, string ruleName, int isBlocked)
        {
            try
            {
                using var connection = new SqliteConnection(_connectionString);
                connection.Open();
                var command = connection.CreateCommand();
                command.CommandText = @"
                    UPDATE DnsQueries 
                    SET FirewallRuleName = $ruleName, IsFirewallBlocked = $isBlocked 
                    WHERE Domain = $domain;
                ";
                command.Parameters.AddWithValue("$ruleName", ruleName);
                command.Parameters.AddWithValue("$isBlocked", isBlocked);
                command.Parameters.AddWithValue("$domain", domain);
                command.ExecuteNonQuery();
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error updating firewall status in DB: {ex.Message}");
            }
        }

        /// <summary>
        /// Inyección idempotente de dominios seguros desde un fichero de texto plano
        /// hacia SQLite. Los dominios se marcan con origen 'user_whitelist' y riesgo 'safe'
        /// para que no se envíen a la IA y no se sobrescriban clasificaciones manuales.
        /// </summary>
        /// <param name="filePath">Ruta al fichero .txt (un dominio por línea, # para comentarios)</param>
        /// <param name="source">Origen a registrar: 'user_whitelist' o 'default'</param>
        /// <returns>Número de dominios insertados (no cuenta los ya existentes)</returns>
        public int ImportSafeDomainsFromFile(string filePath, string source = "user_whitelist")
        {
            if (!File.Exists(filePath))
            {
                AppLogger.Log($"DatabaseManager: No se encontró el fichero de dominios seguros: {filePath}");
                return 0;
            }

            int inserted = 0;
            int skipped = 0;

            try
            {
                var lines = File.ReadAllLines(filePath);
                foreach (var rawLine in lines)
                {
                    var line = rawLine.Trim();

                    // Saltar comentarios y líneas vacías
                    if (string.IsNullOrEmpty(line) || line.StartsWith("#"))
                        continue;

                    // Normalizar: minúsculas, sin espacios, sin punto final
                    var domain = line.TrimEnd('.').ToLowerInvariant();
                    if (string.IsNullOrWhiteSpace(domain))
                        continue;

                    // Comprobar si ya existe en la base de datos (por dominio)
                    bool exists = false;
                    using (var connCheck = new SqliteConnection(_connectionString))
                    {
                        connCheck.Open();
                        var cmdCheck = connCheck.CreateCommand();
                        cmdCheck.CommandText = "SELECT COUNT(*) FROM DnsQueries WHERE Domain = $domain;";
                        cmdCheck.Parameters.AddWithValue("$domain", domain);
                        var result = cmdCheck.ExecuteScalar();
                        exists = result != null && Convert.ToInt32(result) > 0;
                    }

                    if (exists)
                    {
                        skipped++;
                        continue;
                    }

                    // Insertar como consulta segura (no pendiente, no enviada a IA)
                    using var conn = new SqliteConnection(_connectionString);
                    conn.Open();
                    var cmd = conn.CreateCommand();
                    cmd.CommandText = @"
                        INSERT INTO DnsQueries (Domain, ProcessName, ProcessId, Timestamp, Status, RiskLevel, Category)
                        VALUES ($domain, $processName, $processId, $timestamp, 'Trusted', 'safe', $category);
                    ";
                    cmd.Parameters.AddWithValue("$domain", domain);
                    cmd.Parameters.AddWithValue("$processName", "safe_domains_import");
                    cmd.Parameters.AddWithValue("$processId", 0);
                    cmd.Parameters.AddWithValue("$timestamp", DateTime.UtcNow.ToString("o"));
                    cmd.Parameters.AddWithValue("$category", "default");
                    cmd.ExecuteNonQuery();
                    inserted++;

                    AppLogger.Log($"DatabaseManager: Dominio seguro inyectado '{domain}' (origen={source})");
                }

                AppLogger.Log($"DatabaseManager: Inyección completada. Insertados={inserted}, Omitidos (ya existían)={skipped}");
            }
            catch (Exception ex)
            {
                AppLogger.Log($"DatabaseManager ERROR en ImportSafeDomainsFromFile: {ex.Message}");
            }

            return inserted;
        }

        // Clase interna para la caché de entrada de BD
        private class DbQueryEntry
        {
            public string Domain { get; set; } = string.Empty;
            public string? ProcessName { get; set; }
            public int ProcessId { get; set; }
            public string Timestamp { get; set; } = string.Empty;
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                if (disposing)
                {
                    _disposed = true;
                    // Flush final antes de cerrar
                    FlushBatchInternal();
                }
            }
        }

        ~DatabaseManager()
        {
            Dispose(disposing: false);
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }
    }
}