using System;
using System.Collections.Generic;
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

        public async Task<(bool success, string message)> AnalyzePendingQueriesAsync()
        {
            string provider = _db.GetSetting("AiProvider") ?? "Gemini";
            string apiKey = _db.GetSetting("AiApiKey") ?? _db.GetSetting("GeminiApiKey");
            string endpoint = _db.GetSetting("AiEndpoint");
            string modelName = _db.GetSetting("AiModel");

            if (string.IsNullOrEmpty(apiKey))
            {
                return (false, "La API Key de IA no está configurada. Configúrala en el menú superior.");
            }

            var domains = GetPendingDomains();
            if (domains.Length == 0)
            {
                return (true, "No hay dominios pendientes de clasificación en este momento.");
            }

            // Configurar valores por defecto según proveedor si no están especificados
            if (string.IsNullOrEmpty(modelName))
            {
                modelName = provider.Equals("OpenRouter", StringComparison.OrdinalIgnoreCase) ? "google/gemini-flash-1.5" :
                            provider.Equals("NvidiaNIM", StringComparison.OrdinalIgnoreCase) ? "meta/llama-3.1-70b-instruct" :
                            "gemini-3.5-flash-lite";
            }

            if (string.IsNullOrEmpty(endpoint))
            {
                endpoint = provider.Equals("OpenRouter", StringComparison.OrdinalIgnoreCase) ? "https://openrouter.ai/api/v1/chat/completions" :
                           provider.Equals("NvidiaNIM", StringComparison.OrdinalIgnoreCase) ? "https://integrate.api.nvidia.com/v1/chat/completions" :
                           $"https://generativelanguage.googleapis.com/v1beta/models/{modelName}:generateContent";
            }

            AppLogger.Log($"GeminiAnalyzer: Usando proveedor '{provider}', modelo '{modelName}', endpoint '{endpoint}'");
            AppLogger.Log($"GeminiAnalyzer: Dominios pendientes enviados a IA: {domains.Length}");

            string prompt = "Analyze the following list of domain names for security risks (malware, phishing, C2, trusted). Respond ONLY in valid JSON format as an array of objects with keys: 'domain', 'status' (Trusted, Suspicious, Blocked), 'reason', 'risk_level' (safe, low, medium, high, unknown), and 'category' (ads, sports, finance, news, application, unknown):\n" + string.Join("\n", domains);

            try
            {
                HttpResponseMessage response;
                string responseString = string.Empty;

                if (provider.Equals("OpenRouter", StringComparison.OrdinalIgnoreCase) || provider.Equals("NvidiaNIM", StringComparison.OrdinalIgnoreCase))
                {
                    // OpenAI-like Chat Completions API format
                    var chatBody = new
                    {
                        model = modelName,
                        messages = new[]
                        {
                            new { role = "user", content = prompt }
                        },
                        temperature = 0.1
                    };

                    _httpClient.DefaultRequestHeaders.Clear();
                    _httpClient.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiKey);

                    var httpContent = new StringContent(JsonSerializer.Serialize(chatBody), Encoding.UTF8, "application/json");
                    response = await _httpClient.PostAsync(endpoint, httpContent);
                    responseString = await response.Content.ReadAsStringAsync();

                    if (!response.IsSuccessStatusCode)
                    {
                        AppLogger.Log($"AI API Error ({provider}) [{response.StatusCode}]: {responseString}");
                        return (false, $"Error de API ({response.StatusCode}): {GeminiAnalyzer.SubstringSafe(responseString, 200)}");
                    }

                    AppLogger.Log($"AI API ({provider}) respuesta HTTP {(int)response.StatusCode}: {GeminiAnalyzer.SubstringSafe(responseString, 300)}");
                    ProcessOpenAIStyleResponse(responseString);
                }
                else
                {
                    // Gemini Google Native GenerateContent API format
                    var geminiBody = new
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

                    _httpClient.DefaultRequestHeaders.Clear();
                    string finalUrl = endpoint.Contains("?key=") ? endpoint : $"{endpoint}?key={apiKey}";

                    var httpContent = new StringContent(JsonSerializer.Serialize(geminiBody), Encoding.UTF8, "application/json");
                    response = await _httpClient.PostAsync(finalUrl, httpContent);
                    responseString = await response.Content.ReadAsStringAsync();

                    if (!response.IsSuccessStatusCode)
                    {
                        AppLogger.Log($"Gemini API Error [{response.StatusCode}]: {responseString}");
                        return (false, $"Error de API Gemini ({response.StatusCode}): {GeminiAnalyzer.SubstringSafe(responseString, 200)}");
                    }

                    AppLogger.Log($"Gemini API respuesta HTTP {(int)response.StatusCode}: {GeminiAnalyzer.SubstringSafe(responseString, 300)}");
                    ProcessGeminiResponse(responseString);
                }

                // Contar cuántos dominios fueron actualizados realmente
                int updated = CountUpdatedDomains();
                return (true, $"¡Análisis completado con éxito! Se evaluaron {domains.Length} dominios, {updated} actualizados en la base de datos.");
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error calling AI API: {ex.Message}");
                return (false, $"Excepción al conectar con la IA: {ex.Message}");
            }
        }

        /// <summary>
        /// Helper to safely substring with ellipsis for logging
        /// </summary>
        private static string SubstringSafe(string s, int maxLength)
        {
            if (s.Length <= maxLength) return s;
            return s.Substring(0, maxLength) + "...";
        }

        /// <summary>
        /// Schema validation: comprueba que el JSON tenga las claves esperadas (domain, status, risk_level, category)
        /// </summary>
        private static bool ValidateJsonSchema(string jsonText)
        {
            if (string.IsNullOrEmpty(jsonText)) return false;
            try
            {
                using var doc = JsonDocument.Parse(jsonText);
                if (doc.RootElement.ValueKind != JsonValueKind.Array) return false;
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    if (!item.TryGetProperty("domain", out _) ||
                        !item.TryGetProperty("status", out _) ||
                        !item.TryGetProperty("risk_level", out _) ||
                        !item.TryGetProperty("category", out _))
                    {
                        return false;
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        public async Task<(bool success, string diagnosticInfo)> RunDiagnosticAsync()
        {
            string provider = _db.GetSetting("AiProvider") ?? "Gemini";
            string apiKey = _db.GetSetting("AiApiKey") ?? _db.GetSetting("GeminiApiKey");

            if (string.IsNullOrEmpty(apiKey))
            {
                return (false, "API Key no configurada.");
            }

            try
            {
                if (provider.Equals("Gemini", StringComparison.OrdinalIgnoreCase))
                {
                    // Comprobar modelos disponibles con ListModels de Gemini
                    string url = $"https://generativelanguage.googleapis.com/v1beta/models?key={apiKey}";
                    _httpClient.DefaultRequestHeaders.Clear();
                    var res = await _httpClient.GetAsync(url);
                    string body = await res.Content.ReadAsStringAsync();

                    if (res.IsSuccessStatusCode)
                    {
                        return (true, $"Modelos Gemini disponibles:\n{body}");
                    }
                    else
                    {
                        return (false, $"Error ListModels [{res.StatusCode}]: {GeminiAnalyzer.SubstringSafe(body, 200)}");
                    }
                }
                else
                {
                    return (true, $"Diagnóstico no requerido para proveedor {provider}.");
                }
            }
            catch (Exception ex)
            {
                return (false, $"Excepción en diagnóstico: {ex.Message}");
            }
        }

        private string[] GetPendingDomains()
        {
            var list = new List<string>();
            try
            {
                using var connection = new SqliteConnection(_db.ConnectionString);
                connection.Open();
                var command = connection.CreateCommand();
                command.CommandText = "SELECT DISTINCT Domain FROM DnsQueries WHERE Status = 'Pending' LIMIT 50;";
                using var reader = command.ExecuteReader();
                while (reader.Read())
                {
                    list.Add(reader.GetString(0));
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error getting pending domains: {ex.Message}");
            }
            return list.ToArray();
        }

        private void ProcessGeminiResponse(string jsonResponse)
        {
            try
            {
                // Limpiar posibles marcas de código markdown que la IA pueda haber incluido
                string cleaned = jsonResponse.Replace("```json", "").Replace("```", "").Trim();

                using var doc = JsonDocument.Parse(cleaned);
                var root = doc.RootElement;
                if (root.TryGetProperty("candidates", out var candidates) && candidates.GetArrayLength() > 0)
                {
                    var text = candidates[0].GetProperty("content").GetProperty("parts")[0].GetProperty("text").GetString();
                    if (!string.IsNullOrEmpty(text))
                    {
                        ParseAndApplyJson(text);
                    }
                    else
                    {
                        AppLogger.Log("GeminiAnalyzer: Respuesta de Gemini con texto nulo en candidates[0].content.parts[0].text");
                        AppLogger.Log($"GeminiAnalyzer: Respuesta completa: {GeminiAnalyzer.SubstringSafe(jsonResponse, 500)}");
                    }
                }
                else
                {
                    // Intentar parsear directamente como array si no tiene la estructura candidates
                    AppLogger.Log("GeminiAnalyzer: Respuesta no tiene estructura 'candidates', intentando parsear directo como array");
                    ParseAndApplyJson(cleaned);
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error parsing Gemini JSON response: {ex.Message}");
                AppLogger.Log($"Respuesta problemática: {GeminiAnalyzer.SubstringSafe(jsonResponse, 500)}");
            }
        }

        private void ProcessOpenAIStyleResponse(string jsonResponse)
        {
            try
            {
                // Limpiar posibles marcas de código markdown
                string cleaned = jsonResponse.Replace("```json", "").Replace("```", "").Trim();

                using var doc = JsonDocument.Parse(cleaned);
                var root = doc.RootElement;
                if (root.TryGetProperty("choices", out var choices) && choices.GetArrayLength() > 0)
                {
                    var text = choices[0].GetProperty("message").GetProperty("content").GetString();
                    if (!string.IsNullOrEmpty(text))
                    {
                        ParseAndApplyJson(text);
                    }
                    else
                    {
                        AppLogger.Log("GeminiAnalyzer: Respuesta OpenAI con texto nulo en choices[0].message.content");
                    }
                }
                else
                {
                    // Intentar parsear directamente como array si no tiene la estructura choices
                    AppLogger.Log("GeminiAnalyzer: Respuesta OpenAI no tiene estructura 'choices', intentando parsear directo como array");
                    ParseAndApplyJson(cleaned);
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error parsing OpenAI-style JSON response: {ex.Message}");
                AppLogger.Log($"Respuesta problemática: {GeminiAnalyzer.SubstringSafe(jsonResponse, 500)}");
            }
        }

        private void ParseAndApplyJson(string? text)
        {
            if (string.IsNullOrEmpty(text)) return;

            // Extraer la porción JSON (quitar posibles textos explicativos antes/después)
            text = text.Replace("```json", "").Replace("```", "").Trim();

            int jsonStart = text.IndexOf('[');
            int jsonEnd = text.LastIndexOf(']');
            if (jsonStart >= 0 && jsonEnd > jsonStart)
            {
                text = text.Substring(jsonStart, jsonEnd - jsonStart + 1);
            }
            else
            {
                AppLogger.Log("GeminiAnalyzer: No se encontró array JSON en la respuesta (no hay '[' y ']' final)");
                AppLogger.Log($"GeminiAnalyzer: Respuesta completa: {GeminiAnalyzer.SubstringSafe(text, 500)}");
                return;
            }

            // Validar esquema antes de aplicar
            if (!ValidateJsonSchema(text))
            {
                AppLogger.Log("GeminiAnalyzer: El JSON no pasa validación de esquema (faltan claves domain, status, risk_level o category)");
                AppLogger.Log($"GeminiAnalyzer: Contexto: {GeminiAnalyzer.SubstringSafe(text, 500)}");
                return;
            }

            try
            {
                using var innerDoc = JsonDocument.Parse(text);
                if (innerDoc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    int updated = 0;
                    foreach (var item in innerDoc.RootElement.EnumerateArray())
                    {
                        string domain = item.GetProperty("domain").GetString() ?? string.Empty;
                        string status = item.GetProperty("status").GetString() ?? "Trusted";
                        string reason = item.GetProperty("reason").GetString() ?? "Sin motivo";
                        string riskLevel = item.GetProperty("risk_level").GetString() ?? "unknown";
                        string category = item.GetProperty("category").GetString() ?? "unknown";

                        UpdateDomainStatus(domain, status, reason, riskLevel, category);
                        updated++;
                    }
                    AppLogger.Log($"GeminiParser: Procesados {updated} dominios del JSON IA.");
                }
                else
                {
                    AppLogger.Log("GeminiAnalyzer: JSON parseado pero la raíz no es un array.");
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error parsing JSON inner content: {ex.Message}");
                AppLogger.Log($"Contexto problemático: {GeminiAnalyzer.SubstringSafe(text, 500)}");
            }
        }

        private void UpdateDomainStatus(string domain, string status, string reason, string riskLevel, string category)
        {
            try
            {
                using var connection = new SqliteConnection(_db.ConnectionString);
                connection.Open();
                var command = connection.CreateCommand();
                command.CommandText = @"
                    UPDATE DnsQueries 
                    SET Status = $status, AnalysisReason = $reason, RiskLevel = $riskLevel, Category = $category 
                    WHERE Domain = $domain;
                ";
                command.Parameters.AddWithValue("$status", status);
                command.Parameters.AddWithValue("$reason", reason);
                command.Parameters.AddWithValue("$riskLevel", riskLevel);
                command.Parameters.AddWithValue("$category", category);
                command.Parameters.AddWithValue("$domain", domain);
                command.ExecuteNonQuery();
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error updating domain status in DB: {ex.Message}");
            }
        }

        private int CountUpdatedDomains()
        {
            int count = 0;
            try
            {
                using var connection = new SqliteConnection(_db.ConnectionString);
                connection.Open();
                var command = connection.CreateCommand();
                command.CommandText = "SELECT COUNT(*) FROM DnsQueries WHERE RiskLevel != 'unknown' AND RiskLevel IS NOT NULL;";
                count = Convert.ToInt32(command.ExecuteScalar());
            }
            catch { }
            return count;
        }
    }
}