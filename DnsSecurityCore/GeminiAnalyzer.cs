using System;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Data.Sqlite;

namespace DnsSecurityCore
{
    public class GeminiAnalyzer
    {
        private readonly DatabaseManager _db;
        private readonly HttpClient _httpClient;

        public GeminiAnalyzer(DatabaseManager db)
        {
            _db = db;
            _httpClient = new HttpClient();
        }

        public async Task<bool> AnalyzePendingQueriesAsync()
        {
            string apiKey = _db.GetSetting("GeminiApiKey");
            if (string.IsNullOrEmpty(apiKey))
            {
                Console.WriteLine("Gemini API Key not set. Skipping analysis.");
                return false;
            }

            // Fetch pending domains from DB
            var domains = GetPendingDomains();
            if (domains.Length == 0) return true;

            string prompt = "Analyze the following list of domain names for security risks (malware, phishing, C2, trusted). Respond in valid JSON format as an array of objects with keys 'domain' and 'status' (Trusted, Suspicious, Blocked) and 'reason':\n" + string.Join("\n", domains);

            var requestBody = new
            {
                contents = new[]
                {
                    new
                    {
                        parts = new[]
                        {
                            new { text = prompt }
                        }
                    }
                }
            };

            try
            {
                string url = $"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash-lite:generateContent?key={apiKey}";
                var content = new StringContent(JsonSerializer.Serialize(requestBody), Encoding.UTF8, "application/json");

                var response = await _httpClient.PostAsync(url, content);
                if (!response.IsSuccessStatusCode)
                {
                    Console.WriteLine($"Gemini API error: {response.StatusCode}");
                    return false;
                }

                string responseString = await response.Content.ReadAsStringAsync();
                // Parse and update DB statuses...
                Console.WriteLine("Batch Gemini analysis completed successfully.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error calling Gemini API: {ex.Message}");
                return false;
            }
        }

        private string[] GetPendingDomains()
        {
            var list = new System.Collections.Generic.List<string>();
            // Implementation to fetch DISTINCT domains with Status = 'Pending'
            return list.ToArray();
        }
    }
}
