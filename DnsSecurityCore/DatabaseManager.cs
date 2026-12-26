using System;
using System.IO;
using Microsoft.Data.Sqlite;

namespace DnsSecurityCore
{
    public class DatabaseManager
    {
        private readonly string _connectionString;

        public DatabaseManager(string dbPath = "dns_security.db")
        {
            _connectionString = $"Data Source={dbPath}";
            InitializeDatabase();
        }

        private void InitializeDatabase()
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
                    Status TEXT DEFAULT 'Pending', -- Pending, Trusted, Suspicious, Blocked
                    AnalysisReason TEXT
                );

                CREATE TABLE IF NOT EXISTS Settings (
                    Key TEXT PRIMARY KEY,
                    Value TEXT NOT NULL
                );
            ";
            command.ExecuteNonQuery();
        }

        public void LogQuery(string domain, string processName, int processId)
        {
            try
            {
                using var connection = new SqliteConnection(_connectionString);
                connection.Open();

                var command = connection.CreateCommand();
                command.CommandText = @"
                    INSERT INTO DnsQueries (Domain, ProcessName, ProcessId, Timestamp, Status)
                    VALUES ($domain, $processName, $processId, $timestamp, 'Pending');
                ";
                command.Parameters.AddWithValue("$domain", domain);
                command.Parameters.AddWithValue("$processName", (object)processName ?? DBNull.Value);
                command.Parameters.AddWithValue("$processId", processId);
                command.Parameters.AddWithValue("$timestamp", DateTime.UtcNow.ToString("o"));
                command.ExecuteNonQuery();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error logging DNS query: {ex.Message}");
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
            catch
            {
                return null;
            }
        }

        public void SetSetting(string key, string value)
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
        }
    }
}
