using System;
using System.Collections.Generic;
using Microsoft.Data.Sqlite;

namespace DnsSecurityCore
{
    public class QuerySummaryItem
    {
        public string Domain { get; set; } = string.Empty;
        public string ProcessName { get; set; } = string.Empty;
        public long Count { get; set; }
        public string LastTimestamp { get; set; } = string.Empty;
        public string RiskLevel { get; set; } = "unknown";
        public string Category { get; set; } = "unknown";
        public string FirewallRuleName { get; set; } = "";
        public int IsFirewallBlocked { get; set; } = 0;
    }

    public partial class DatabaseManager
    {
        public List<QuerySummaryItem> GetTodayQueriesSummary()
        {
            var list = new List<QuerySummaryItem>();
            try
            {
                using var connection = new SqliteConnection(_connectionString);
                connection.Open();

                var command = connection.CreateCommand();
                string todayPrefix = DateTime.UtcNow.ToString("yyyy-MM-dd");

                command.CommandText = @"
                    SELECT Domain, ProcessName, COUNT(*) as QueryCount, MAX(Timestamp) as LastTime, RiskLevel, Category, FirewallRuleName, IsFirewallBlocked
                    FROM DnsQueries
                    WHERE Timestamp LIKE $today || '%'
                    GROUP BY Domain, ProcessName
                    ORDER BY LastTime DESC;
                ";
                command.Parameters.AddWithValue("$today", todayPrefix);

                using var reader = command.ExecuteReader();
                while (reader.Read())
                {
                    list.Add(new QuerySummaryItem
                    {
                        Domain = reader.GetString(0),
                        ProcessName = reader.IsDBNull(1) ? "Desconocido" : reader.GetString(1),
                        Count = reader.GetInt64(2),
                        LastTimestamp = reader.GetString(3),
                        RiskLevel = reader.IsDBNull(4) ? "unknown" : reader.GetString(4),
                        Category = reader.IsDBNull(5) ? "unknown" : reader.GetString(5),
                        FirewallRuleName = reader.IsDBNull(6) ? "" : reader.GetString(6),
                        IsFirewallBlocked = reader.IsDBNull(7) ? 0 : reader.GetInt32(7)
                    });
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error getting summary: {ex.Message}");
            }
            return list;
        }
    }
}